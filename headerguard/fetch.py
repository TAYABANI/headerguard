"""Network layer: one normal GET request (like a browser visit), plus a TLS certificate read.

HeaderGuard is a passive checker. It does not probe, fuzz or send attack payloads.
"""

from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

from .checks import ScanInput

try:  # Optional: use the operating system's certificate store (fixes some Windows setups)
    import truststore
    truststore.inject_into_ssl()
except ImportError:
    pass

UA = "HeaderGuard/1.0 (passive security header checker)"
TIMEOUT = 10


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _get(url: str, follow: bool = True):
    handlers = [] if follow else [_NoRedirect()]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
    try:
        return opener.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:   # 3xx when not following, or 4xx/5xx: headers still useful
        return exc


def _tls_info(host: str, port: int = 443) -> tuple[str, int | None]:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            version = tls.version() or ""
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
    return version, (expires - datetime.now(timezone.utc)).days


def collect(url: str) -> ScanInput:
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Give a website address, for example https://example.com")

    resp = _get(url)
    final_url = resp.geturl() if hasattr(resp, "geturl") else url
    headers = {k.lower(): v for k, v in resp.headers.items()}
    cookies = resp.headers.get_all("Set-Cookie") or []

    # Does plain http:// redirect to https://?
    redirects = None
    try:
        plain = _get(f"http://{parsed.hostname}/", follow=False)
        location = plain.headers.get("Location", "")
        redirects = plain.status in (301, 302, 307, 308) and location.lower().startswith("https://")
    except (urllib.error.URLError, OSError):
        redirects = None   # port 80 closed is fine; do not penalise

    tls_version, days_left = "", None
    final = urlparse(final_url)
    if final.scheme == "https":
        try:
            tls_version, days_left = _tls_info(final.hostname, final.port or 443)
        except (OSError, ssl.SSLError):
            pass

    return ScanInput(final_url, headers, cookies, redirects, tls_version, days_left)
