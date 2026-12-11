#!/usr/bin/env python3
"""
============================================================
 JS / JSON Secret & Leak Scanner - Python Edition (v1)
============================================================

Native Windows / Linux / Mac port of jsleak.sh, rewritten with
asyncio + aiohttp for high-concurrency downloads (thousands of
URLs), which is significantly faster than bash+curl+xargs.

Usage:
    python jsleak.py js_files.txt

Optional environment variables (or CLI flags, see --help):
    THREADS=100 python jsleak.py js_files.txt

Requirements:
    pip install aiohttp

============================================================
"""

import argparse
import asyncio
import hashlib
import math
import os
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

try:
    import aiohttp
except ImportError:
    print("[-] Missing dependency 'aiohttp'. Install it with:\n    pip install aiohttp")
    sys.exit(1)


# ============================================================
# Colors (Windows-safe via colorama fallback)
# ============================================================

class C:
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[1;33m"
    BLUE = "\033[0;34m"
    CYAN = "\033[0;36m"
    NC = "\033[0m"


def _enable_windows_ansi():
    if os.name == "nt":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
        except Exception:
            # Fall back to no colors if it fails
            for attr in ("RED", "GREEN", "YELLOW", "BLUE", "CYAN", "NC"):
                setattr(C, attr, "")


def info(msg):
    print(f"{C.BLUE}[*]{C.NC} {msg}")


def success(msg):
    print(f"{C.GREEN}[+]{C.NC} {msg}")


def warning(msg):
    print(f"{C.YELLOW}[!]{C.NC} {msg}")


def error(msg):
    print(f"{C.RED}[-]{C.NC} {msg}")


# ============================================================
# Secret patterns (type, severity, regex)
# ============================================================

PATTERNS = [
    ("PRIVATE_KEY", "CRITICAL", r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("AWS_ACCESS_KEY", "HIGH", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GITHUB_TOKEN", "HIGH", r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    ("GOOGLE_API_KEY", "HIGH", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("SLACK_TOKEN", "HIGH", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ("JWT", "HIGH", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("BEARER_TOKEN", "HIGH", r"(Bearer|bearer)[ \t]+[A-Za-z0-9._~+/=-]{25,}"),
    ("DATABASE_URL", "HIGH", r"(mysql|postgres|postgresql|mongodb(\+srv)?|redis|mssql)://[^\s\"']+"),
    ("BASIC_AUTH_URL", "HIGH", r"https?://[^\s/:@]+:[^\s/@]+@"),
    ("CLIENT_SECRET", "HIGH", r"(client[_-]?secret|clientSecret)[ \t]*[:=][ \t]*[\"'][A-Za-z0-9._+/=-]{12,}[\"']"),
    ("ACCESS_TOKEN", "HIGH", r"(access[_-]?token|accessToken)[ \t]*[:=][ \t]*[\"'][A-Za-z0-9._+/=-]{16,}[\"']"),
    ("REFRESH_TOKEN", "HIGH", r"(refresh[_-]?token|refreshToken)[ \t]*[:=][ \t]*[\"'][A-Za-z0-9._+/=-]{16,}[\"']"),
    ("API_KEY", "MEDIUM", r"(api[_-]?key|apikey)[ \t]*[:=][ \t]*[\"'][A-Za-z0-9._+/=-]{16,}[\"']"),
    ("PASSWORD", "MEDIUM", r"(password|passwd|pwd)[ \t]*[:=][ \t]*[\"'][^\"']{6,}[\"']"),
    ("SECRET", "MEDIUM", r"(^|[^A-Za-z])(secret|app_secret|application_secret)[ \t]*[:=][ \t]*[\"'][A-Za-z0-9._+/=-]{12,}[\"']"),
    ("PRIVATE_IP", "LOW", r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"),
    ("INTERNAL_HOSTNAME", "LOW", r"\b[A-Za-z0-9._-]+\.(internal|intranet|corp|local|lan)\b"),
]

COMPILED_PATTERNS = [(t, s, re.compile(r, re.IGNORECASE)) for t, s, r in PATTERNS]

SECRET_CONTEXT_RE = re.compile(
    r"(api[_-]?key|secret|token|password|authorization|credential|private[_-]?key|client[_-]?secret|access[_-]?token)",
    re.IGNORECASE,
)

ENTROPY_CANDIDATE_RE = re.compile(r"[\"']([A-Za-z0-9_+/=.-]{28,})[\"']")

FALSE_POSITIVE_RE = re.compile(
    r"example[_-]?(key|token|secret)|your[_-]?(api|key|token)|placeholder|changeme|change[_-]me|"
    r"dummy|sample|test[_-]key|xxxxxxxx|00000000",
    re.IGNORECASE,
)

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$")
HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
PLACEHOLDER_RE = re.compile(r"^(example|sample|dummy|placeholder|changeme)", re.IGNORECASE)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# ============================================================
# Data classes
# ============================================================

@dataclass
class DownloadResult:
    url: str
    status: str
    final_url: str = "-"
    content_type: str = "-"
    size: int = 0
    duration: float = 0.0
    url_hash: str = ""
    body_path: Path = None
    ok: bool = False
    reason: str = ""


@dataclass
class Finding:
    severity: str
    ftype: str
    url: str
    line: int
    value: str


@dataclass
class Stats:
    downloaded: int = 0
    failed: int = 0
    failure_reasons: Counter = field(default_factory=Counter)


# ============================================================
# Downloading
# ============================================================

async def download_one(session, url, files_dir, timeout, retries, retry_delay, max_size, sem, stats):
    url_hash = hashlib.sha256(url.encode("utf-8", "ignore")).hexdigest()
    body_path = files_dir / f"{url_hash}.body"

    attempt = 0
    while attempt <= retries:
        try:
            async with sem:
                start = time.time()
                async with session.get(url, timeout=timeout, allow_redirects=True) as resp:
                    status = resp.status
                    final_url = str(resp.url)
                    content_type = resp.headers.get("Content-Type", "-")

                    if status in (200, 206):
                        data = await resp.content.read(max_size + 1)
                        if len(data) > max_size:
                            # too big, treat as failure
                            stats.failed += 1
                            stats.failure_reasons["MAX_SIZE"] += 1
                            return DownloadResult(url, "MAX_SIZE", ok=False, reason="MAX_SIZE")
                        if data:
                            body_path.write_bytes(data)
                            duration = time.time() - start
                            stats.downloaded += 1
                            return DownloadResult(
                                url, str(status), final_url, content_type,
                                len(data), duration, url_hash, body_path, ok=True,
                            )
                    if status == 429 or 500 <= status < 600:
                        if attempt < retries:
                            attempt += 1
                            await asyncio.sleep(retry_delay)
                            continue
                    stats.failed += 1
                    stats.failure_reasons[f"HTTP_{status}"] += 1
                    return DownloadResult(url, str(status), final_url, content_type, ok=False, reason=f"HTTP_{status}")

        except asyncio.TimeoutError:
            reason = "TIMEOUT"
        except aiohttp.ClientConnectorError:
            reason = "CONNECTION_ERROR"
        except aiohttp.ClientSSLError:
            reason = "TLS_ERROR"
        except aiohttp.ClientResponseError:
            reason = "CLIENT_RESPONSE_ERROR"
        except (aiohttp.ClientError, OSError) as e:
            msg = str(e).lower()
            if "name or service not known" in msg or "getaddrinfo failed" in msg or "resolve" in msg:
                reason = "DNS_ERROR"
            else:
                reason = "CONNECTION_ERROR"
        except Exception:
            reason = "UNKNOWN_ERROR"

        if attempt < retries:
            attempt += 1
            await asyncio.sleep(retry_delay)
            continue

        stats.failed += 1
        stats.failure_reasons[reason] += 1
        return DownloadResult(url, reason, ok=False, reason=reason)

    stats.failed += 1
    stats.failure_reasons["UNKNOWN_ERROR"] += 1
    return DownloadResult(url, "UNKNOWN_ERROR", ok=False, reason="UNKNOWN_ERROR")


async def download_all(urls, files_dir, threads, timeout, retries, retry_delay, max_size, user_agent):
    sem = asyncio.Semaphore(threads)
    stats = Stats()
    connector = aiohttp.TCPConnector(limit=threads, ssl=False)
    timeout_cfg = aiohttp.ClientTimeout(total=timeout)
    headers = {"User-Agent": user_agent}

    results = []
    async with aiohttp.ClientSession(connector=connector, timeout=timeout_cfg, headers=headers) as session:
        tasks = [
            download_one(session, url, files_dir, timeout, retries, retry_delay, max_size, sem, stats)
            for url in urls
        ]
        done_count = 0
        for coro in asyncio.as_completed(tasks):
            res = await coro
            results.append(res)
            done_count += 1
            if done_count % 100 == 0 or done_count == len(tasks):
                print(f"\r    progress: {done_count}/{len(tasks)}", end="", flush=True)
        print()
    return results, stats


# ============================================================
# Scanning
# ============================================================

def scan_file(url: str, body_path: Path):
    findings = []
    try:
        text = body_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings, []

    lines = text.splitlines()

    # Pattern-based scan (line by line, like grep -n)
    for ftype, severity, regex in COMPILED_PATTERNS:
        for i, line in enumerate(lines, start=1):
            m = regex.search(line)
            if m:
                value = line.strip().replace("\t", " ")[:400]
                findings.append(Finding(severity, ftype, url, i, value))

    # Entropy candidates
    entropy_hits = []
    for m in ENTROPY_CANDIDATE_RE.finditer(text):
        s = m.group(1)
        if PLACEHOLDER_RE.match(s):
            continue
        if UUID_RE.match(s) or HASH_RE.match(s):
            continue
        upper = any(c.isupper() for c in s)
        lower = any(c.islower() for c in s)
        digit = any(c.isdigit() for c in s)
        symbol = any(not c.isalnum() for c in s)
        classes = sum([upper, lower, digit, symbol])
        if len(s) >= 28 and classes >= 3:
            e = shannon_entropy(s)
            if e >= 4.0:
                entropy_hits.append((e, s))

    has_secret_context = bool(SECRET_CONTEXT_RE.search(text))

    return findings, (entropy_hits if has_secret_context else []), entropy_hits


# ============================================================
# Main
# ============================================================

async def main_async(args):
    _enable_windows_ansi()

    input_path = Path(args.input)
    if not input_path.is_file():
        error(f"File not found: {input_path}")
        sys.exit(1)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_dir = Path(f"js_leaks_{timestamp}")
    files_dir = output_dir / "raw" / "files"
    results_dir = output_dir / "results"
    files_dir.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)

    print()
    print(f"{C.CYAN}{'=' * 60}{C.NC}")
    print(f"{C.CYAN}       JS / JSON Secret Scanner - Python Edition{C.NC}")
    print(f"{C.CYAN}{'=' * 60}{C.NC}")
    print()

    info(f"Input         : {input_path}")
    info(f"Threads       : {args.threads}")
    info(f"Retries       : {args.retries}")
    info(f"Timeout       : {args.timeout}s")
    info(f"Max file size : {args.max_size} bytes")
    info(f"Output        : {output_dir}")

    # ---- Load & normalize URLs ----
    info("Normalizing URLs...")
    urls = []
    seen = set()
    with input_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            u = line.strip()
            if u.startswith("http://") or u.startswith("https://"):
                if u not in seen:
                    seen.add(u)
                    urls.append(u)
    urls.sort()

    success(f"URLs loaded: {len(urls)}")
    if not urls:
        error("No valid HTTP/HTTPS URLs found.")
        sys.exit(1)

    # ---- Download ----
    print()
    info("Downloading files...")
    results, stats = await download_all(
        urls, files_dir, args.threads, args.timeout, args.retries,
        args.retry_delay, args.max_size, args.user_agent,
    )

    print()
    success(f"Downloaded successfully : {stats.downloaded}")
    warning(f"Failed downloads       : {stats.failed}")

    # Write raw tsv logs (kept for parity / debugging)
    with (output_dir / "raw" / "downloaded.tsv").open("w", encoding="utf-8") as f:
        for r in results:
            if r.ok:
                f.write(f"{r.url}\t{r.status}\t{r.final_url}\t{r.content_type}\t{r.size}\t{r.duration:.3f}\t{r.url_hash}\n")

    with (output_dir / "raw" / "download_failures.tsv").open("w", encoding="utf-8") as f:
        for r in results:
            if not r.ok:
                f.write(f"{r.url}\t{r.status}\t-\t-\t-\t{r.reason}\t{r.url_hash}\n")

    failure_summary_path = results_dir / "failure_summary.tsv"
    with failure_summary_path.open("w", encoding="utf-8") as f:
        for reason, count in stats.failure_reasons.most_common():
            f.write(f"{count}\t{reason}\n")

    # ---- Scan ----
    info("Scanning downloaded files for secrets...")
    all_findings = []
    entropy_candidates = []  # (hash/url, entropy, value)
    entropy_context = []     # (url, entropy, value)

    ok_results = [r for r in results if r.ok]
    for i, r in enumerate(ok_results, 1):
        findings, ctx_hits, raw_hits = scan_file(r.url, r.body_path)
        all_findings.extend(findings)
        for e, v in raw_hits:
            entropy_candidates.append((r.url, e, v))
        for e, v in ctx_hits:
            entropy_context.append((r.url, e, v))
        if i % 200 == 0 or i == len(ok_results):
            print(f"\r    scanned: {i}/{len(ok_results)}", end="", flush=True)
    print()

    # ---- Filter false positives ----
    filtered = [f for f in all_findings if not FALSE_POSITIVE_RE.search(f.value)]

    # Dedup
    seen_f = set()
    unique_filtered = []
    for f in filtered:
        key = (f.severity, f.ftype, f.url, f.line, f.value)
        if key not in seen_f:
            seen_f.add(key)
            unique_filtered.append(f)
    unique_filtered.sort(key=lambda f: (f.severity, f.ftype, f.url, f.line))

    by_severity = defaultdict(list)
    for f in unique_filtered:
        by_severity[f.severity].append(f)

    # Write results
    findings_path = results_dir / "findings_filtered.tsv"
    with findings_path.open("w", encoding="utf-8") as f:
        for fnd in unique_filtered:
            f.write(f"{fnd.severity}\t{fnd.ftype}\t{fnd.url}\t{fnd.line}\t{fnd.value}\n")

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        with (results_dir / f"{sev.lower()}.tsv").open("w", encoding="utf-8") as f:
            for fnd in by_severity.get(sev, []):
                f.write(f"{fnd.severity}\t{fnd.ftype}\t{fnd.url}\t{fnd.line}\t{fnd.value}\n")

    entropy_candidates = sorted(set(entropy_candidates))
    entropy_context = sorted(set(entropy_context))

    with (results_dir / "entropy_candidates.tsv").open("w", encoding="utf-8") as f:
        for url, e, v in entropy_candidates:
            f.write(f"{url}\t{e:.2f}\t{v}\n")

    with (results_dir / "high_entropy_context.tsv").open("w", encoding="utf-8") as f:
        for url, e, v in entropy_context:
            f.write(f"HIGH_CANDIDATE\t{url}\t{e:.2f}\t{v}\n")

    # ---- Report ----
    report_path = results_dir / "report.txt"
    with report_path.open("w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write("JS / JSON SECRET SCANNER REPORT (Python Edition)\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"Generated: {datetime.now()}\n\n")
        f.write(f"URLs scanned : {len(urls)}\n")
        f.write(f"Downloaded   : {stats.downloaded}\n")
        f.write(f"Failed       : {stats.failed}\n\n")
        f.write("=" * 60 + "\nDOWNLOAD FAILURE SUMMARY\n" + "=" * 60 + "\n")
        for reason, count in stats.failure_reasons.most_common():
            f.write(f"{count}\t{reason}\n")
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            f.write(f"\n{'=' * 60}\n{sev}\n{'=' * 60}\n")
            for fnd in by_severity.get(sev, []):
                f.write(f"{fnd.severity}\t{fnd.ftype}\t{fnd.url}\t{fnd.line}\t{fnd.value}\n")
        f.write(f"\n{'=' * 60}\nHIGH ENTROPY + SECRET CONTEXT\n{'=' * 60}\n")
        for url, e, v in entropy_context:
            f.write(f"HIGH_CANDIDATE\t{url}\t{e:.2f}\t{v}\n")

    # ---- Summary ----
    print()
    print(f"{C.CYAN}{'=' * 60}{C.NC}")
    print(f"{C.GREEN}[OK] Scan completed{C.NC}")
    print(f"{C.CYAN}{'=' * 60}{C.NC}")
    print()
    print(f"{C.BLUE}Scan{C.NC}")
    print(f"  URLs scanned             : {len(urls)}")
    print(f"  Files downloaded         : {stats.downloaded}")
    print(f"  Failed downloads         : {stats.failed}")
    print()
    print(f"{C.BLUE}Findings{C.NC}")
    print(f"  {C.RED}Critical                 : {len(by_severity.get('CRITICAL', []))}{C.NC}")
    print(f"  {C.RED}High                     : {len(by_severity.get('HIGH', []))}{C.NC}")
    print(f"  {C.YELLOW}Medium                   : {len(by_severity.get('MEDIUM', []))}{C.NC}")
    print(f"  {C.BLUE}Low                      : {len(by_severity.get('LOW', []))}{C.NC}")
    print()
    print(f"{C.BLUE}Entropy{C.NC}")
    print(f"  Raw candidates           : {len(entropy_candidates)}")
    print(f"  Secret-context candidates: {len(entropy_context)}")
    print()
    print(f"{C.BLUE}Files{C.NC}")
    print(f"  Full report              : {report_path}")
    print(f"  Findings                 : {findings_path}")
    print()
    print(f"{C.YELLOW}[!] Findings are candidates and require manual validation.{C.NC}")
    print(f"{C.YELLOW}[!] Test credentials only on systems you are authorized to assess.{C.NC}")
    print()
    print(f"{C.CYAN}{'=' * 60}{C.NC}")


def parse_args():
    p = argparse.ArgumentParser(description="JS/JSON Secret & Leak Scanner (Python, Windows-native)")
    p.add_argument("input", help="Text file with one JS/JSON URL per line")
    p.add_argument("--threads", type=int, default=int(os.environ.get("THREADS", 100)),
                   help="Max concurrent downloads (default 100; can go much higher than bash version)")
    p.add_argument("--timeout", type=int, default=int(os.environ.get("TIMEOUT", 20)))
    p.add_argument("--retries", type=int, default=int(os.environ.get("RETRIES", 2)))
    p.add_argument("--retry-delay", type=float, default=float(os.environ.get("RETRY_DELAY", 2)))
    p.add_argument("--max-size", type=int, default=int(os.environ.get("MAX_SIZE", 20 * 1024 * 1024)))
    p.add_argument("--user-agent", default=os.environ.get(
        "USER_AGENT",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36",
    ))
    return p.parse_args()


def main():
    args = parse_args()
    if os.name == "nt":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(main_async(args))


if __name__ == "__main__":
    main()