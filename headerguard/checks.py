"""Pure security checks on an HTTP response. No network here, so every rule is unit-testable."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from http.cookies import SimpleCookie


@dataclass
class Check:
    name: str
    status: str        # "pass" | "warn" | "fail" | "info"
    detail: str
    fix: str = ""
    weight: int = 0    # points lost when not passing


@dataclass
class ScanInput:
    url: str                       # final URL after redirects
    headers: dict[str, str]        # lower-case names
    set_cookies: list[str] = field(default_factory=list)
    http_redirects_to_https: bool | None = None   # None = not tested
    tls_version: str = ""
    cert_days_left: int | None = None


@dataclass
class Result:
    url: str
    score: int
    grade: str
    checks: list[Check]


def _grade(score: int) -> str:
    for cutoff, g in ((90, "A"), (80, "B"), (65, "C"), (50, "D"), (35, "E")):
        if score >= cutoff:
            return g
    return "F"


def check_hsts(h: dict) -> Check:
    v = h.get("strict-transport-security")
    if not v:
        return Check("Strict-Transport-Security", "fail", "Missing. Browsers may still connect over plain HTTP.",
                     "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains", 15)
    m = re.search(r"max-age\s*=\s*(\d+)", v, re.I)
    age = int(m.group(1)) if m else 0
    if age < 15552000:  # 180 days
        return Check("Strict-Transport-Security", "warn", f"max-age is {age} seconds (under 180 days).",
                     "Raise max-age to at least 31536000 (1 year).", 7)
    return Check("Strict-Transport-Security", "pass", f"Enabled with max-age={age}.")


def _csp_directives(v: str) -> dict[str, list[str]]:
    out = {}
    for part in v.split(";"):
        tokens = part.strip().split()
        if tokens:
            out[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return out


def check_csp(h: dict) -> Check:
    v = h.get("content-security-policy")
    if not v:
        return Check("Content-Security-Policy", "fail", "Missing. Nothing limits where scripts can load from (XSS risk).",
                     "Start with: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'", 20)
    d = _csp_directives(v)
    sources = d.get("script-src", d.get("default-src"))
    if sources is None:
        return Check("Content-Security-Policy", "warn", "Present but sets no script-src or default-src, so scripts are not limited.",
                     "Add default-src 'self' (or a specific script-src).", 8)
    weak = [label for token, label in (("'unsafe-inline'", "'unsafe-inline'"), ("'unsafe-eval'", "'unsafe-eval'"),
                                       ("*", "wildcard *"), ("http:", "any http: source"), ("data:", "data: URLs"))
            if token in sources]
    if weak:
        return Check("Content-Security-Policy", "warn", f"Present but script sources allow {', '.join(weak)}.",
                     "Use nonces or hashes for scripts and remove unsafe sources.", 8)
    return Check("Content-Security-Policy", "pass", "Present, with no unsafe script sources.")


def check_framing(h: dict) -> Check:
    xfo = h.get("x-frame-options", "").upper()
    csp = h.get("content-security-policy", "")
    if "frame-ancestors" in csp or xfo in ("DENY", "SAMEORIGIN"):
        return Check("Clickjacking protection", "pass", "frame-ancestors or X-Frame-Options is set.")
    return Check("Clickjacking protection", "fail", "The page can be embedded in another site's frame (clickjacking).",
                 "Add: X-Frame-Options: DENY (or CSP frame-ancestors 'self').", 10)


def check_nosniff(h: dict) -> Check:
    if h.get("x-content-type-options", "").lower() == "nosniff":
        return Check("X-Content-Type-Options", "pass", "nosniff is set.")
    return Check("X-Content-Type-Options", "fail", "Missing. Browsers may guess file types (MIME sniffing).",
                 "Add: X-Content-Type-Options: nosniff", 8)


def check_referrer(h: dict) -> Check:
    v = h.get("referrer-policy", "").lower()
    if not v:
        return Check("Referrer-Policy", "warn", "Missing. Full URLs may leak to other sites.",
                     "Add: Referrer-Policy: strict-origin-when-cross-origin", 5)
    if v.strip() in ("unsafe-url", "no-referrer-when-downgrade"):
        return Check("Referrer-Policy", "warn", f"'{v}' leaks full URLs.", "Use strict-origin-when-cross-origin.", 5)
    return Check("Referrer-Policy", "pass", f"Set to '{v}'.")


def check_permissions(h: dict) -> Check:
    if h.get("permissions-policy"):
        return Check("Permissions-Policy", "pass", "Set.")
    return Check("Permissions-Policy", "warn", "Missing. Camera, microphone and location access are not restricted.",
                 "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()", 4)


def check_disclosure(h: dict) -> Check:
    leaks = []
    server = h.get("server", "")
    if re.search(r"\d", server):
        leaks.append(f"Server: {server}")
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if h.get(name):
            leaks.append(f"{name}: {h[name]}")
    if leaks:
        return Check("Version disclosure", "warn", "Reveals software versions: " + "; ".join(leaks) + ".",
                     "Hide version numbers so attackers cannot match known exploits.", 5)
    return Check("Version disclosure", "pass", "No software versions exposed.")


def check_cookies(set_cookies: list[str]) -> Check:
    if not set_cookies:
        return Check("Cookie flags", "info", "No cookies set on this page.")
    problems = []
    for raw in set_cookies:
        name = raw.split("=", 1)[0].strip()
        attrs = raw.lower()
        missing = [flag for flag, token in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite"))
                   if not re.search(rf";\s*{token}\b", attrs)]
        if missing:
            problems.append(f"{name} (missing {', '.join(missing)})")
    if problems:
        return Check("Cookie flags", "fail", "Unprotected cookies: " + "; ".join(problems) + ".",
                     "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.", 10)
    return Check("Cookie flags", "pass", f"All {len(set_cookies)} cookie(s) use Secure, HttpOnly and SameSite.")


def check_https(inp: ScanInput) -> list[Check]:
    out = []
    if not inp.url.lower().startswith("https://"):
        out.append(Check("HTTPS", "fail", "The site is served over plain HTTP.", "Serve the site over HTTPS only.", 25))
    else:
        out.append(Check("HTTPS", "pass", f"Served over HTTPS{f' ({inp.tls_version})' if inp.tls_version else ''}."))
    if inp.http_redirects_to_https is False:
        out.append(Check("HTTP → HTTPS redirect", "fail", "http:// does not redirect to https://.",
                         "Redirect all HTTP requests to HTTPS with a 301.", 8))
    elif inp.http_redirects_to_https:
        out.append(Check("HTTP → HTTPS redirect", "pass", "http:// redirects to https://."))
    if inp.tls_version in ("TLSv1", "TLSv1.1"):
        out.append(Check("TLS version", "fail", f"Outdated {inp.tls_version}.", "Allow TLS 1.2 and 1.3 only.", 15))
    if inp.cert_days_left is not None:
        if inp.cert_days_left < 0:
            out.append(Check("Certificate", "fail", "The certificate has expired.", "Renew the certificate now.", 25))
        elif inp.cert_days_left < 14:
            out.append(Check("Certificate", "warn", f"Expires in {inp.cert_days_left} days.", "Renew soon or enable auto-renewal.", 5))
        else:
            out.append(Check("Certificate", "pass", f"Valid for another {inp.cert_days_left} days."))
    return out


def evaluate(inp: ScanInput) -> Result:
    h = {k.lower(): v for k, v in inp.headers.items()}
    checks = check_https(inp) + [
        check_hsts(h) if inp.url.lower().startswith("https://") else
        Check("Strict-Transport-Security", "info", "Not applicable over plain HTTP."),
        check_csp(h), check_framing(h), check_nosniff(h), check_referrer(h), check_permissions(h),
        check_disclosure(h), check_cookies(inp.set_cookies),
    ]
    score = max(0, 100 - sum(c.weight for c in checks if c.status in ("fail", "warn")))
    order = {"fail": 0, "warn": 1, "pass": 2, "info": 3}
    checks.sort(key=lambda c: (order[c.status], -c.weight))
    return Result(inp.url, score, _grade(score), checks)
