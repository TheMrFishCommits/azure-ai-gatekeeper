"""Stand-in HTTPS gateway for the end-to-end install test (CI only).

Listens on a loopback port with a certificate created in the CI job and
records every request it receives, one JSON object per line: method, path,
the names of the query parameters and headers, and for the credential headers
(``Authorization``, ``Ocp-Apim-Subscription-Key``, ``api-key``, ``x-api-key``,
``x-goog-api-key``) the SHA-256 of the value instead of the value. For a bearer
token it also records the identity and time claims of its payload (``sub``,
``oid``, ``preferred_username``, ``tid``, ``aud``, ``iat``, ``exp``); the job's tokens
are made up and carry no secret in their claims. Bodies are never recorded.

``/_standin/ping`` is the only path the test itself calls; anything else that
arrives was forwarded by the proxy and is recorded with ``"forwarded": true``.

Forwarded requests may carry test headers, which the proxy passes on like any
other header:

* ``X-E2E-Caller``      recorded, so the job knows which account sent the request;
* ``X-E2E-Session``     recorded (as ``caller_session``): the Windows session the
                        sending process said it runs in;
* ``X-E2E-Request-Id``  recorded; attempts with the same id are counted;
* ``X-E2E-Mode``        ``sse``: answer with a server-sent event stream, one event
                        per second, and record when each was sent;
                        ``401-once``: answer the first attempt of a request id with
                        401 and a claims challenge, later attempts normally;
                        ``401-always``: answer every attempt with that 401.

Usage: python -I standin_gateway.py --port 18443 --cert server.pem --key server.key --log requests.jsonl
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import threading
import time
from typing import Any
from urllib.parse import parse_qsl, urlsplit

_LOCK = threading.Lock()
_ATTEMPTS: dict[str, int] = {}
_CREDENTIAL_HEADERS = (
    "authorization",
    "ocp-apim-subscription-key",
    "api-key",
    "x-api-key",
    "x-goog-api-key",
)
_IDENTITY_CLAIMS = ("sub", "oid", "preferred_username", "tid", "aud", "iat", "exp")
_SSE_EVENTS = 5
_SSE_INTERVAL_SECONDS = 1.0


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _token_claims(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    return {k: payload.get(k) for k in _IDENTITY_CLAIMS}


def _credentials(headers: Any) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for name in _CREDENTIAL_HEADERS:
        values = headers.get_all(name) or []
        if not values:
            continue
        described: list[dict[str, Any]] = []
        for value in values:
            item: dict[str, Any] = {"sha256": _sha256(value)}
            if name == "authorization":
                scheme, _, credential = value.partition(" ")
                item = {"scheme": scheme, "sha256": _sha256(credential.strip())}
                claims = _token_claims(credential.strip())
                if claims is not None:
                    item["claims"] = claims
            described.append(item)
        found[name] = described
    return found


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    log_path: Path

    def log_message(self, format: str, *args: object) -> None:
        return

    def _write_entry(self, entry: dict[str, Any]) -> None:
        with _LOCK, self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")

    def _send_json(self, status: int, payload: dict[str, Any], extra: dict[str, str] | None = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _stream_events(self, entry: dict[str, Any]) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        self.wfile.flush()
        sent_at: list[float] = []
        events = [
            json.dumps({"i": i, "choices": [{"delta": {"content": f"part {i}"}}]})
            for i in range(_SSE_EVENTS)
        ] + ["[DONE]"]
        for i, data in enumerate(events):
            if i:
                time.sleep(_SSE_INTERVAL_SECONDS)
            chunk = f"data: {data}\n\n".encode()
            sent_at.append(time.time())
            self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
            self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()
        entry["sse_sent_at"] = sent_at

    def _record_and_answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        target = urlsplit(self.path)
        ping = target.path == "/_standin/ping"
        entry: dict[str, Any] = {
            "time": time.time(),
            "method": self.command,
            "path": target.path,
            "query_names": sorted({k for k, _ in parse_qsl(target.query, keep_blank_values=True)}),
            "header_names": sorted(name.lower() for name in self.headers),
            "forwarded": not ping,
        }
        if ping:
            self._write_entry(entry)
            self._send_json(200, {"standin": "ok", "forwarded": False})
            return

        request_id = self.headers.get("X-E2E-Request-Id") or ""
        mode = (self.headers.get("X-E2E-Mode") or "").strip().lower()
        with _LOCK:
            attempt = _ATTEMPTS.get(request_id, 0) + 1
            if request_id:
                _ATTEMPTS[request_id] = attempt
        entry.update(
            caller=self.headers.get("X-E2E-Caller"),
            caller_session=self.headers.get("X-E2E-Session"),
            request_id=request_id,
            mode=mode,
            attempt=attempt,
            credentials=_credentials(self.headers),
        )

        if mode == "401-always" or (mode == "401-once" and attempt == 1):
            claims = {"access_token": {"nbf": {"essential": True, "value": str(int(time.time()))}}}
            encoded = base64.b64encode(json.dumps(claims).encode("utf-8")).decode("ascii")
            entry.update(status=401, claims_sent=claims)
            self._write_entry(entry)
            self._send_json(
                401,
                {"error": {"code": "standin_token_rejected", "message": "Stand-in gateway: token rejected."}},
                {
                    "WWW-Authenticate": (
                        'Bearer realm="", error="insufficient_claims", '
                        f'error_description="stand-in claims challenge", claims="{encoded}"'
                    )
                },
            )
            return
        if mode == "sse":
            entry["status"] = 200
            self._stream_events(entry)
            self._write_entry(entry)
            return
        entry["status"] = 200
        self._write_entry(entry)
        self._send_json(200, {"standin": "ok", "forwarded": True, "request_id": request_id})

    do_GET = _record_and_answer
    do_POST = _record_and_answer
    do_PUT = _record_and_answer
    do_DELETE = _record_and_answer


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--log", required=True)
    args = parser.parse_args()

    _Handler.log_path = Path(args.log)
    _Handler.log_path.touch()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), _Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=args.cert, keyfile=args.key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
