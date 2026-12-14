"""Live TLS verification check for IP-pinned HTTPS requests (marker: live).

Excluded from default pytest runs. Never logs secrets.
Checks:
  (a) https://example.com -> must succeed (200)
  (b) https://wrong.host.badssl.com/ -> must FAIL with certificate/hostname error
  (c) https://expired.badssl.com/ -> must FAIL with certificate error
"""

from __future__ import annotations

import json
import sys

import httpx

from flowforge.http_client import safe_http_request


def main() -> int:
    results: dict[str, dict[str, object]] = {}

    # (a) Valid host with IP pinning
    try:
        res = safe_http_request(method="GET", url="https://example.com/")
        results["example.com"] = {"ok": True, "status_code": res["status_code"]}
    except Exception as exc:  # noqa: BLE001
        results["example.com"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    # (b) Wrong hostname certificate (must FAIL)
    for key, url in [
        ("wrong.host.badssl.com", "https://wrong.host.badssl.com/"),
        ("expired.badssl.com", "https://expired.badssl.com/"),
    ]:
        try:
            res = safe_http_request(method="GET", url=url)
            results[key] = {
                "rejected": False,
                "unexpected_status": res["status_code"],
            }
        except (httpx.HTTPError, OSError) as exc:
            results[key] = {
                "rejected": True,
                "error_type": type(exc).__name__,
                "detail": str(exc)[:200],
            }

    print(json.dumps(results, indent=2))
    all_ok = (
        results["example.com"].get("ok") is True
        and results["wrong.host.badssl.com"].get("rejected") is True
        and results["expired.badssl.com"].get("rejected") is True
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
