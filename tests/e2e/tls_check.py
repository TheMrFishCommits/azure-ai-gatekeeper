"""Checks, with the installed package, that ``proxy.ca_bundle`` makes the stand-in trusted.

Run with the interpreter of the installed service environment:

    python -I tls_check.py <config.toml>

Loads the configuration the way the service does (including the permission
checks), builds the TLS context the service uses for its gateway connections
and calls ``/_standin/ping`` on ``proxy.upstream_base_url``. Then repeats the
call with a context that does not know the private certificate authority and
requires that one to fail verification. Prints one JSON object.
"""

from __future__ import annotations

import http.client
import json
import ssl
import sys
from urllib.parse import urlsplit

from azure_ai_gatekeeper.config import load_trusted_config
from azure_ai_gatekeeper.proxy_service import _build_ssl_context


def _ping(host: str, port: int, context: ssl.SSLContext) -> int:
    conn = http.client.HTTPSConnection(host, port, timeout=10, context=context)
    try:
        conn.request("GET", "/_standin/ping")
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def main() -> int:
    cfg = load_trusted_config(sys.argv[1])
    parts = urlsplit(cfg.proxy.upstream_base_url)
    host, port = parts.hostname or "", parts.port or 443
    result: dict[str, object] = {"ca_bundle": cfg.proxy.ca_bundle}

    context = _build_ssl_context(cfg)
    result["verify_mode_required"] = context.verify_mode == ssl.CERT_REQUIRED
    result["check_hostname"] = context.check_hostname
    result["with_ca_bundle_status"] = _ping(host, port, context)

    try:
        _ping(host, port, ssl.create_default_context())
        result["without_ca_bundle"] = "accepted"
    except ssl.SSLCertVerificationError as exc:
        result["without_ca_bundle"] = "refused"
        result["without_ca_bundle_reason"] = exc.verify_message

    print(json.dumps(result))
    ok = (
        bool(cfg.proxy.ca_bundle)
        and result["verify_mode_required"] is True
        and result["check_hostname"] is True
        and result["with_ca_bundle_status"] == 200
        and result["without_ca_bundle"] == "refused"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
