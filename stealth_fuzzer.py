#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
polite_fuzz.py 2.0 - ffuf-style content discovery tool, polite by design.

Principle: it avoids WAF bans by respecting the target (rate limiting,
backoff, honest identity) rather than by hiding from it.

Features:
  * All HTTP methods: GET / POST / PUT / DELETE / HEAD / PATCH / OPTIONS ...
    (default GET, or the method from the request file; force with -X)
  * -d / --data for a request body; the FUZZ keyword may appear anywhere
  * --request FILE: load a raw Burp request (Copy to file / Save item) and
    replace FUZZ in the path, any header, or the body - all FUZZ spots are
    replaced with the same word
  * Rate limiting with light jitter, exponential backoff on 429/503,
    always honors the Retry-After header
  * Block-pattern detection (identical 403/503 responses across different
    words) -> graceful stop with saved progress; resume later with --resume
  * Automatic wildcard (soft-404) filtering with a single probe request
  * JSON export and resumable state files (one per request template +
    wordlist combination)

What the tool deliberately does NOT do (banned by most bug bounty policies):
  browser fingerprint impersonation, proxy rotation, or any identity-hiding
  mechanism.

Examples:
  python polite_fuzz.py https://example.com/FUZZ -w common.txt
  python polite_fuzz.py https://example.com/login -w users.txt -X POST -d "user=FUZZ&pass=x"
  python polite_fuzz.py https://example.com/FUZZ -w ids.txt -X PUT
  python polite_fuzz.py --request burp_req.txt -w payloads.txt --request-proto https
  python polite_fuzz.py https://example.com/FUZZ -w common.txt --resume

Exit codes: 0 = wordlist completed, 2 = graceful early stop (blocked/network
errors) - resume later with --resume.
"""

import argparse
import hashlib
import json
import os
import random
import sys
import time

try:
    import requests
except ImportError:
    sys.exit("Missing dependency: pip install requests")

TOOL_NAME = "polite-fuzz"
TOOL_VERSION = "2.0"
FUZZ = "FUZZ"
BASE_UA = f"{TOOL_NAME}/{TOOL_VERSION} (bug-bounty testing; polite by design)"

EXIT_OK = 0
EXIT_STOPPED = 2


class StopScan(Exception):
    """Graceful early stop: persistent block, repeated network errors, or ^C."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


# ---------------- colored output (auto-disabled outside a terminal) ----------------
def _c(text, code):
    return f"\033[{code}m{text}\033[0m" if sys.stdout.isatty() else str(text)


def status_color(status):
    if 200 <= status < 300:
        return "32"  # green
    if 300 <= status < 400:
        return "36"  # cyan
    if 400 <= status < 500:
        return "33"  # yellow
    return "31"  # red


def emit(line):
    """Print a finding on its own line (clearing the progress line on a tty)."""
    prefix = "\n" if sys.stdout.isatty() else ""
    print(prefix + line)


# ---------------- rate limiter: one request per interval with light jitter ----------------
class RateLimiter:
    def __init__(self, rate_per_sec, jitter_ratio=0.15):
        self.interval = (1.0 / rate_per_sec) if rate_per_sec > 0 else 0.0
        self.jitter_ratio = jitter_ratio
        self._next_at = 0.0

    def wait(self):
        now = time.monotonic()
        if now < self._next_at:
            time.sleep(self._next_at - now)
        # light load smoothing instead of a perfectly constant pulse
        # (standard politeness policy in every respectable crawler)
        jitter = self.interval * self.jitter_ratio * random.uniform(-1, 1)
        self._next_at = time.monotonic() + max(0.0, self.interval + jitter)


# ---------------- block-pattern detector ----------------
# A single blocked path (403 with a unique size) counts as a finding worth
# reviewing, but three identical-length 403/503 responses across different
# words usually mean the WAF is blocking US - a signal to slow down or stop,
# not a result.
class BlockDetector:
    def __init__(self, threshold=3):
        self.threshold = threshold
        self._last_sig = None
        self._run = 0

    def update(self, status, length):
        sig = (status, length)
        if status in (403, 503):
            self._run = self._run + 1 if sig == self._last_sig else 1
        else:
            self._run = 0
        self._last_sig = sig
        return self._run >= self.threshold


# ---------------- request template: holds all FUZZ spots and builds requests ----------------
class RequestTemplate:
    def __init__(self, method, url, headers, data, source):
        self.method = method          # GET / POST / PUT / ...
        self.url = url                # may contain FUZZ
        self.headers = headers        # dict - values may contain FUZZ
        self.data = data              # bytes or None - may contain FUZZ
        self.source = source          # "command line" or request file path

    def fuzz_locations(self):
        locs = []
        if FUZZ in self.url:
            locs.append("path")
        for k, v in self.headers.items():
            if FUZZ in v:
                locs.append(f"header:{k}")
        if self.data and FUZZ.encode() in self.data:
            locs.append("body")
        return locs

    def build(self, word):
        """Replace every FUZZ spot with the same word; return (url, headers, data)."""
        url = self.url.replace(FUZZ, word)
        headers = {k: v.replace(FUZZ, word) for k, v in self.headers.items()}
        data = self.data.replace(FUZZ.encode(), word.encode()) if self.data is not None else None
        return url, headers, data


def parse_raw_request(path, proto):
    """Parse a raw Burp-style request (request line + headers + blank line + body).

    Returns (method, url, headers, data). Headers managed by the HTTP library
    itself (Host / Content-Length / Connection / Accept-Encoding /
    Transfer-Encoding) are dropped because the body length changes with every
    FUZZ word.
    """
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        sys.exit(f"[x] Cannot read request file: {exc}")

    if b"\r\n\r\n" in raw:
        head, _, body = raw.partition(b"\r\n\r\n")
    elif b"\n\n" in raw:
        head, _, body = raw.partition(b"\n\n")
    else:
        head, body = raw, b""

    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        sys.exit("[x] Request file is empty or malformed")

    try:
        method, target, _version = lines[0].decode("latin-1").split(None, 2)
    except ValueError:
        sys.exit(f"[x] Malformed request line: {lines[0].decode('latin-1', 'replace')!r}")

    headers = {}
    for line in lines[1:]:
        if not line.strip() or b":" not in line:
            continue
        k, v = line.decode("latin-1").split(":", 1)
        headers[k.strip()] = v.strip()  # on duplicates: last one wins

    host = headers.pop("Host", None)
    for managed in ("Content-Length", "Connection", "Accept-Encoding",
                    "Transfer-Encoding", "Keep-Alive", "Upgrade"):
        headers.pop(managed, None)

    if target.lower().startswith(("http://", "https://")):
        url = target
    else:
        if not host:
            sys.exit("[x] Request file must include a Host header (or an absolute URL)")
        url = f"{proto}://{host}{target}"

    data = body if body else None
    return method.upper(), url, headers, data


# ---------------- helpers ----------------
def parse_codes(csv):
    out = set()
    for part in (csv or "").split(","):
        part = part.strip()
        if part:
            try:
                out.add(int(part))
            except ValueError:
                sys.exit(f"[x] Invalid status code or size: {part}")
    return out


def parse_headers(items):
    headers = {}
    for item in items or []:
        if ":" not in item:
            sys.exit(f"[x] Invalid header (expected 'Name: Value'): {item}")
        k, v = item.split(":", 1)
        headers[k.strip()] = v.strip()
    return headers


def load_wordlist(path):
    words, seen = [], set()
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                w = line.strip()
                if not w or w.startswith("#") or w in seen:
                    continue
                seen.add(w)
                words.append(w)
    except OSError as exc:
        sys.exit(f"[x] Cannot read wordlist: {exc}")
    return words


def response_size(resp, method):
    """Response size; for HEAD the body is empty so read Content-Length."""
    if method == "HEAD":
        cl = resp.headers.get("Content-Length", "")
        return int(cl) if cl.isdigit() else 0
    return len(resp.content)


def default_state_path(template, wordlist):
    sig = (f"{template.method}|{template.url}|{sorted(template.headers.items())}|"
           f"{template.data!r}|{os.path.abspath(wordlist)}")
    digest = hashlib.sha1(sig.encode()).hexdigest()[:10]
    return f".{TOOL_NAME}_{digest}.state.json"


def fresh_state(template):
    return {"url": template.url, "method": template.method,
            "tested": [], "findings": [], "stopped_reason": None}


def load_state(path, template):
    if not os.path.exists(path):
        return fresh_state(template)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (json.JSONDecodeError, OSError):
        return fresh_state(template)
    # state belongs to a different request template -> start fresh
    if data.get("url") != template.url or data.get("method") != template.method:
        return fresh_state(template)
    return data


def save_json_atomic(path, payload):
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def parse_args():
    p = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="A polite, ffuf-style discovery tool. Fuzz the path, any header "
                    "or the body of a raw Burp request. It avoids WAF bans by "
                    "respecting the target (rate limit, backoff, honest identity) "
                    "rather than by hiding from it.",
        epilog="Check the bug bounty program policy before running any automation.",
    )
    p.add_argument("url", nargs="?", default=None,
                   help="Target URL containing FUZZ, e.g. https://example.com/FUZZ "
                        "(omit it when using --request)")
    p.add_argument("-w", "--wordlist", required=True, help="Wordlist file (one word per line)")
    p.add_argument("-X", "--method", default=None,
                   help="HTTP method: GET/POST/PUT/DELETE/HEAD/PATCH/OPTIONS "
                        "(default: GET, or the method inside the request file)")
    p.add_argument("-d", "--data", default=None,
                   help="Request body for URL mode; may contain FUZZ "
                        "(switches to POST automatically, like curl -d)")
    p.add_argument("--request", default=None,
                   help="Raw HTTP request file (Burp 'Copy to file'). FUZZ may appear "
                        "in the path, any header or the body - all occurrences are "
                        "replaced with the same word")
    p.add_argument("--request-proto", choices=("http", "https"), default="https",
                   help="Scheme used with the Host header of the request file (default: https)")
    p.add_argument("-r", "--rate", type=float, default=1.0,
                   help="Max requests per second (default: 1.0)")
    p.add_argument("-mc", "--match-codes",
                   default="200,201,202,204,301,302,307,308,401,403,405,500",
                   help="Comma-separated status codes to report")
    p.add_argument("-fc", "--filter-codes", default="", help="Status codes to hide")
    p.add_argument("-fs", "--filter-sizes", default="", help="Response sizes in bytes to hide")
    p.add_argument("-o", "--output", help="Export findings to a JSON file")
    p.add_argument("-H", "--header", action="append", default=None,
                   help="Extra/override header 'Name: Value' (repeatable)")
    p.add_argument("--contact", default=None,
                   help="Your handle or e-mail, appended to the User-Agent so the "
                        "program owner can identify you (good standing)")
    p.add_argument("-t", "--timeout", type=float, default=10.0,
                   help="Per-request timeout in seconds (default: 10)")
    p.add_argument("--backoff-base", type=float, default=20.0,
                   help="First backoff delay in seconds on 429/503/block pattern (default: 20)")
    p.add_argument("--max-retries", type=int, default=3,
                   help="Backoff retries per word before a graceful stop (default: 3)")
    p.add_argument("--no-auto-filter", action="store_true",
                   help="Disable automatic wildcard (soft-404) filtering")
    p.add_argument("--resume", action="store_true",
                   help="Skip words already tested in a previous run")
    p.add_argument("--state", default=None,
                   help="State file path (default: auto per request template + wordlist)")
    return p.parse_args()


def main():
    args = parse_args()

    # ---------------- build the request template ----------------
    cli_headers = parse_headers(args.header)

    if args.request:
        if args.url:
            sys.exit("[x] Provide either a target URL or --request, not both")
        method, url, headers, data = parse_raw_request(args.request, args.request_proto)
        headers.update(cli_headers)  # -H wins over the request file
        source = args.request
    else:
        if not args.url:
            sys.exit("[x] Missing target URL (or use --request FILE)")
        if not args.url.lower().startswith(("http://", "https://")):
            sys.exit("[x] URL must start with http:// or https://")
        # like curl: -d without -X means POST
        method = args.method or ("POST" if args.data is not None else "GET")
        url = args.url
        headers = cli_headers
        data = args.data.encode() if args.data is not None else None
        source = "command line"

    if args.method:  # an explicit -X always wins, in both modes
        method = args.method.upper()

    # sensible default Content-Type for a body in URL mode unless the user set one
    if data is not None and args.request is None and \
            not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    template = RequestTemplate(method, url, headers, data, source)
    fuzz_locations = template.fuzz_locations()
    if not fuzz_locations:
        sys.exit(f"[x] No {FUZZ} keyword found in the request. Put {FUZZ} where the "
                 f"wordlist word should go (path, any header, or the body).")

    match_codes = parse_codes(args.match_codes)
    filter_codes = parse_codes(args.filter_codes)
    filter_sizes = parse_codes(args.filter_sizes)

    words = load_wordlist(args.wordlist)
    if not words:
        sys.exit("[x] Wordlist is empty")

    state_path = args.state or default_state_path(template, args.wordlist)
    state = load_state(state_path, template)
    tested = set(state.get("tested", []))

    if args.resume:
        queue = [w for w in words if w not in tested]
        skipped = len(words) - len(queue)
    else:
        queue = list(words)
        skipped = 0
        state = fresh_state(template)
        tested = set()  # a fresh campaign must not inherit stale bookkeeping

    findings = state.get("findings", [])

    # one session with keep-alive: gentler on the server than a connection per request
    session = requests.Session()
    ua = BASE_UA + (f" contact: {args.contact}" if args.contact else "")
    session.headers.update({"User-Agent": ua, "Accept": "*/*"})

    # if the request file carries a User-Agent (your captured browser
    # fingerprint) it wins over the tool identity - with a notice.
    # --contact is appended to it either way.
    if "User-Agent" in template.headers:
        if args.contact:
            template.headers["User-Agent"] += f" contact: {args.contact}"
    effective_ua = template.headers.get("User-Agent", ua)

    limiter = RateLimiter(args.rate)
    detector = BlockDetector(threshold=3)
    counters = {"sent": 0, "net_errors": 0}

    print("=" * 68)
    print(f"  {TOOL_NAME} {TOOL_VERSION} - polite ffuf-style discovery (any method)")
    print("=" * 68)
    print(f"  Method     : {template.method}")
    print(f"  Target     : {template.url}")
    print(f"  Template   : {source}")
    print(f"  Fuzz spots : {', '.join(fuzz_locations)}")
    if template.data is not None:
        preview = template.data.decode("latin-1")[:70]
        more = "..." if len(template.data) > 70 else ""
        print(f"  Body       : {preview}{more}")
    print(f"  Wordlist   : {args.wordlist} ({len(words)} words)")
    if args.resume:
        print(f"  Resume     : skipping {skipped} already-tested words")
    print(f"  Rate       : {args.rate} req/s (polite by default)")
    print(f"  Identity   : {effective_ua}")
    if "User-Agent" in template.headers:
        print("  [i] Using the User-Agent from your request file; consider identifying")
        print("      your tool instead: -H 'User-Agent: polite-fuzz/2.0' or --contact")
    print(f"  State      : {state_path}")
    print("-" * 68)
    print("  Reminder: make sure the target is IN SCOPE and the program policy")
    print("  allows automated testing.")
    print("=" * 68)
    if args.rate > 5:
        print("  [!] Rate above 5 req/s raises ban risk; programs rarely need it.")

    if not queue:
        print("  [*] Nothing to test (all words already scanned).")
        sys.exit(EXIT_OK)

    # wildcard check: one request with a near-impossible word to learn the
    # generic response shape
    baseline = None
    if not args.no_auto_filter:
        probe = f"{TOOL_NAME}-probe-{random.randrange(16 ** 8):08x}"
        try:
            limiter.wait()
            p_url, p_headers, p_data = template.build(probe)
            r = session.request(template.method, p_url, headers=p_headers,
                                data=p_data, allow_redirects=False, timeout=args.timeout)
            counters["sent"] += 1
            size = response_size(r, template.method)
            if r.status_code in (403, 429, 503):
                print(f"  [!] Wildcard check returned {r.status_code}; the target is "
                      "already challenging us. The backoff logic will handle it.")
            else:
                baseline = (r.status_code, size)
                print(f"  [*] Wildcard check ({probe[:26]}...) -> {r.status_code} "
                      f"(size={size}); identical responses will be hidden.")
        except requests.RequestException as exc:
            sys.exit(f"[x] Target unreachable ({type(exc).__name__}). Check the URL/protocol.")

    def fetch(req):
        """Send the request and handle backoff; return the final response or stop safely."""
        url, headers, data = req
        retries = 0
        while True:
            limiter.wait()
            try:
                resp = session.request(template.method, url, headers=headers,
                                       data=data, allow_redirects=False,
                                       timeout=args.timeout)
            except requests.RequestException as exc:
                counters["net_errors"] += 1
                if counters["net_errors"] >= 5:
                    raise StopScan(f"5 consecutive network errors ({type(exc).__name__})")
                time.sleep(min(2 ** counters["net_errors"], 30))
                continue
            counters["net_errors"] = 0
            counters["sent"] += 1

            status = resp.status_code
            size = response_size(resp, template.method)
            blocked = (
                status in (429, 503)                # the server explicitly says slow down
                or detector.update(status, size)    # repeated block pattern
            )
            if not blocked:
                return resp

            retries += 1
            if retries > args.max_retries:
                raise StopScan(f"target insists on blocking us (status={status}); "
                               "stopping politely. Resume later with --resume")
            delay = args.backoff_base * (2 ** (retries - 1))
            retry_after = resp.headers.get("Retry-After", "")
            if retry_after.isdigit():
                delay = max(delay, int(retry_after))  # the server's word is always binding
            print(f"\n  [!] {status} on {url} -> backing off {delay:.0f}s "
                  f"(retry {retries}/{args.max_retries})")
            time.sleep(delay)

    started = time.time()
    noise = 0
    stop_reason = None

    try:
        for i, word in enumerate(queue, 1):
            req = template.build(word)
            try:
                resp = fetch(req)
            except StopScan as stop:
                stop_reason = stop.reason
                break

            status = resp.status_code
            size = response_size(resp, template.method)
            words_n = 0 if template.method == "HEAD" else len(resp.text.split())
            full_url = req[0]

            tested.add(word)
            is_match = (status in match_codes
                        and status not in filter_codes
                        and size not in filter_sizes)

            # hide wildcard noise (a response identical to the probe)
            if baseline and (status, size) == baseline and not args.no_auto_filter:
                noise += 1
                is_match = False

            if is_match:
                line = (f"{_c(f'[Status: {status}]', status_color(status))} "
                        f"[Size: {size}] [Words: {words_n}] [FUZZ: {word}]  {full_url}")
                location = resp.headers.get("Location")
                if location:
                    line += f"  ->  {location}"
                emit(line)
                findings.append({
                    "method": template.method,
                    "word": word,
                    "url": full_url,
                    "status": status,
                    "size": size,
                    "words": words_n,
                    "location": location,
                })
            elif sys.stdout.isatty():
                sys.stdout.write(f"\r[{i}/{len(queue)}] testing: {word:<32}")
                sys.stdout.flush()
            elif i % 25 == 0:
                print(f"[*] progress: {i}/{len(queue)}")

            # periodic progress save every 10 words
            if i % 10 == 0:
                state["tested"] = sorted(tested)
                state["findings"] = findings
                save_json_atomic(state_path, state)

    except KeyboardInterrupt:
        stop_reason = "interrupted by user (^C)"

    if sys.stdout.isatty():
        sys.stdout.write("\n")

    elapsed = time.time() - started

    # final state save
    state["url"] = template.url
    state["method"] = template.method
    state["tested"] = sorted(tested)
    state["findings"] = findings
    state["stopped_reason"] = stop_reason
    save_json_atomic(state_path, state)

    print("=" * 68)
    if stop_reason:
        print(f"  STOPPED EARLY : {stop_reason}")
    print(f"  Scanned       : {len(tested)}/{len(words)} words "
          f"({skipped} skipped from a previous run)")
    print(f"  Requests      : {counters['sent']} in {elapsed:.1f}s "
          f"(effective {counters['sent'] / max(elapsed, 0.001):.2f} req/s)")
    print(f"  Found         : {len(findings)} interesting responses "
          f"({noise} wildcard/noise hidden)")
    print(f"  State file    : {state_path}")
    if args.output:
        export = {
            "tool": f"{TOOL_NAME} {TOOL_VERSION}",
            "target": template.url,
            "method": template.method,
            "fuzz_locations": fuzz_locations,
            "when": time.strftime("%Y-%m-%d %H:%M:%S"),
            "requests": counters["sent"],
            "elapsed_seconds": round(elapsed, 1),
            "stopped_reason": stop_reason,
            "findings": findings,
        }
        save_json_atomic(args.output, export)
        print(f"  Results file  : {args.output}")
    print("=" * 68)

    sys.exit(EXIT_STOPPED if stop_reason else EXIT_OK)


if __name__ == "__main__":
    main()
