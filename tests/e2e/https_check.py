"""Fetches one HTTPS URL with a given CA bundle, and once more with the default trust (CI only).

Shows that a stand-in is reachable under its name and trusted through the job's own
certificate authority only. Prints one JSON object: the HTTP status and the JSON
``issuer`` of the answer with the bundle, and what happened without it.

Usage: python -I https_check.py <url> <ca bundle>
"""

from __future__ import annotations

import json
import ssl
import sys
import urllib.error
import urllib.request


def _fetch(url: str, context: ssl.SSLContext) -> dict[str, object]:
    try:
        with urllib.request.urlopen(url, context=context, timeout=15) as response:  # noqa: S310 - https URL given by the job
            body = json.loads(response.read().decode("utf-8"))
            return {"status": response.status, "issuer": body.get("issuer")}
    except (OSError, ValueError, urllib.error.URLError) as exc:
        reason = getattr(exc, "reason", None)
        return {"error": type(reason or exc).__name__, "detail": str(reason or exc)[:200]}


def main() -> int:
    url, bundle = sys.argv[1], sys.argv[2]
    if not url.startswith("https://"):
        print("https_check: the URL must start with https://", file=sys.stderr)
        return 2
    result = {
        "with_bundle": _fetch(url, ssl.create_default_context(cafile=bundle)),
        "default_trust": _fetch(url, ssl.create_default_context()),
    }
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
