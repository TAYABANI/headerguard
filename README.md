# HeaderGuard

A passive website security checker. Give it a web address and it grades the site's
HTTP security headers, cookies and HTTPS setup from **A** to **F**, then tells you how to fix each problem.

It sends one normal GET request (the same as opening the page in a browser) and reads the TLS certificate.
It does **not** probe, fuzz or attack anything.

## What it checks

| Check | Why it matters | Points |
|---|---|---|
| HTTPS in use | Traffic can't be read or changed in transit | 25 |
| Valid certificate / days to expiry | Expired certs break trust and the site | 25 |
| Content-Security-Policy | Main defence against XSS (flags `unsafe-inline`, `unsafe-eval`, wildcards) | 20 |
| Strict-Transport-Security | Stops HTTPS downgrade; warns if max-age < 180 days | 15 |
| Old TLS (1.0 / 1.1) | Known-weak protocol versions | 15 |
| Clickjacking protection | `X-Frame-Options` or CSP `frame-ancestors` | 10 |
| Cookie flags | `Secure`, `HttpOnly`, `SameSite` on every cookie | 10 |
| X-Content-Type-Options | `nosniff` stops MIME-type confusion | 8 |
| HTTP → HTTPS redirect | Plain http:// visitors get moved to https:// | 8 |
| Referrer-Policy | Stops full URLs leaking to other sites | 5 |
| Server version disclosure | `Server` / `X-Powered-By` with version numbers helps attackers | 5 |
| Permissions-Policy | Limits camera, mic, location etc. | 4 |

Score is out of 100. Grades: A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, E ≥ 35, F below.

## Usage

Needs Python 3.10+. No required packages.

```bash
python cli.py example.com
python cli.py site1.com site2.com          # several sites at once
python cli.py https://example.com --json   # machine-readable output
```

Exit code is `1` if any site grades below C, so it can fail a CI pipeline.

Example output:

```
https://my-site.netlify.app
Grade D  (53/100)

  ✘ Content-Security-Policy: Missing. Nothing limits where scripts can load from (XSS risk).
      fix: Start with: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'
  ✘ Clickjacking protection: The page can be embedded in another site's frame (clickjacking).
      fix: Add: X-Frame-Options: DENY (or CSP frame-ancestors 'self').
  ✘ X-Content-Type-Options: Missing. Browsers may guess file types (MIME sniffing).
      fix: Add: X-Content-Type-Options: nosniff
  ! Referrer-Policy: Missing. Full URLs may leak to other sites.
  ! Permissions-Policy: Missing. Camera, microphone and location access are not restricted.
  ✔ HTTPS: Served over HTTPS (TLSv1.3).
  ✔ HTTP → HTTPS redirect: http:// redirects to https://.
  ✔ Certificate: Valid for another 96 days.
  ✔ Strict-Transport-Security: Enabled with max-age=31536000.
  ✔ Version disclosure: No software versions exposed.
  · Cookie flags: No cookies set on this page.
```

If you see `CERTIFICATE_VERIFY_FAILED` on Windows, your Python can't find the root certificates.
`pip install truststore` fixes it; HeaderGuard uses it automatically when installed.

## Tests

```bash
python -m unittest discover -s tests -v
```

The checks are pure functions (`headerguard/checks.py`), so the tests run offline against sample headers.

## Project layout

```
cli.py                  command line
headerguard/checks.py   scoring rules (no network)
headerguard/fetch.py    one GET request + TLS certificate read
tests/test_checks.py    unit tests
```

## Only scan sites you own or have permission to test.
