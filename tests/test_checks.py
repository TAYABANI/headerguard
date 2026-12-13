"""HeaderGuard tests (offline: no network). Run: python -m unittest -v"""
import unittest

from headerguard import ScanInput, evaluate
from headerguard.checks import check_cookies, check_csp, check_disclosure

STRONG = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
    "Server": "nginx",
}


def status(result, name):
    return next(c.status for c in result.checks if c.name == name)


class Grading(unittest.TestCase):
    def test_strong_site_gets_a(self):
        r = evaluate(ScanInput("https://good.example", STRONG, ["sid=1; Path=/; Secure; HttpOnly; SameSite=Lax"], True, "TLSv1.3", 80))
        self.assertEqual((r.grade, r.score), ("A", 100))

    def test_bare_site_gets_f(self):
        r = evaluate(ScanInput("http://bare.example", {"Server": "Apache/2.4.1", "X-Powered-By": "PHP/7.2"}, ["sid=1"], False))
        self.assertEqual(r.grade, "F")
        self.assertEqual(status(r, "HTTPS"), "fail")
        self.assertEqual(r.checks[0].status, "fail")   # failures listed first

    def test_short_hsts_is_warning(self):
        h = dict(STRONG, **{"Strict-Transport-Security": "max-age=3600"})
        self.assertEqual(status(evaluate(ScanInput("https://x.example", h)), "Strict-Transport-Security"), "warn")

    def test_expired_and_old_tls(self):
        r = evaluate(ScanInput("https://x.example", STRONG, tls_version="TLSv1.1", cert_days_left=-3))
        self.assertEqual(status(r, "Certificate"), "fail")
        self.assertEqual(status(r, "TLS version"), "fail")


class Rules(unittest.TestCase):
    def test_csp_unsafe_inline_warns(self):
        self.assertEqual(check_csp({"content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'"}).status, "warn")

    def test_csp_inline_in_style_only_passes(self):
        self.assertEqual(check_csp({"content-security-policy": "default-src 'self'; style-src 'self' 'unsafe-inline'"}).status, "pass")

    def test_csp_without_script_rules_warns(self):
        self.assertEqual(check_csp({"content-security-policy": "frame-ancestors 'none'"}).status, "warn")

    def test_frame_ancestors_counts_as_clickjacking_protection(self):
        h = dict(STRONG)
        r = evaluate(ScanInput("https://x.example", h))
        self.assertEqual(status(r, "Clickjacking protection"), "pass")

    def test_cookie_flags(self):
        self.assertEqual(check_cookies(["a=1; Secure; HttpOnly; SameSite=Strict"]).status, "pass")
        c = check_cookies(["session=abc; Path=/; HttpOnly"])
        self.assertEqual(c.status, "fail")
        self.assertIn("Secure", c.detail)
        self.assertIn("SameSite", c.detail)

    def test_version_disclosure(self):
        self.assertEqual(check_disclosure({"server": "nginx"}).status, "pass")
        self.assertEqual(check_disclosure({"server": "nginx/1.18.0"}).status, "warn")


if __name__ == "__main__":
    unittest.main()
