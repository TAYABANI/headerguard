"""HeaderGuard command line.

    python cli.py example.com
    python cli.py https://example.com --json
    python cli.py site1.com site2.com site3.com
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
from dataclasses import asdict

from headerguard import scan

ICON = {"pass": "✔", "warn": "!", "fail": "✘", "info": "·"}
COLOR = {"pass": "\033[92m", "warn": "\033[93m", "fail": "\033[91m", "info": "\033[90m"}
GRADE_COLOR = {"A": "\033[92m", "B": "\033[92m", "C": "\033[93m", "D": "\033[93m", "E": "\033[91m", "F": "\033[91m"}
RESET = "\033[0m"


def show(result, color: bool) -> None:
    c = (lambda d, k: d[k]) if color else (lambda d, k: "")
    r = RESET if color else ""
    print(f"\n{result.url}")
    print(f"Grade {c(GRADE_COLOR, result.grade)}{result.grade}{r}  ({result.score}/100)\n")
    for ch in result.checks:
        print(f"  {c(COLOR, ch.status)}{ICON[ch.status]} {ch.name}{r}: {ch.detail}")
        if ch.fix and ch.status in ("fail", "warn"):
            print(f"      fix: {ch.fix}")


def main() -> int:
    p = argparse.ArgumentParser(description="Grade a website's security headers, cookies and HTTPS.")
    p.add_argument("urls", nargs="+")
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-color", action="store_true")
    a = p.parse_args()

    color = not a.no_color and sys.stdout.isatty()
    results, worst = [], "A"
    for url in a.urls:
        try:
            res = scan(url)
        except (ValueError, urllib.error.URLError, OSError) as exc:
            reason = str(getattr(exc, "reason", exc))
            print(f"\n{url}: could not scan ({reason})", file=sys.stderr)
            if "CERTIFICATE_VERIFY_FAILED" in reason:
                print("  hint: your Python cannot find trusted root certificates. "
                      "Run: pip install truststore", file=sys.stderr)
            worst = "F"
            continue
        results.append(res)
        worst = max(worst, res.grade)
        if not a.json:
            show(res, color)
    if a.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    return 0 if worst in "ABC" else 1


if __name__ == "__main__":
    sys.exit(main())
