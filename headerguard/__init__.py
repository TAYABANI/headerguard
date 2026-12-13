"""HeaderGuard: grade a website's HTTP security headers, cookies and HTTPS setup from A to F."""

from .checks import Check, Result, ScanInput, evaluate


def scan(url: str) -> Result:
    from .fetch import collect
    return evaluate(collect(url))


__all__ = ["Check", "Result", "ScanInput", "evaluate", "scan"]
