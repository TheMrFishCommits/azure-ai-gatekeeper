"""Stand-in HTTPS gateway for the end-to-end install test (CI only).

Listens on a loopback port with a certificate created in the CI job and
records every request it receives, one JSON object per line: method, path and
header *names* (never header values or bodies). ``/_standin/ping`` is the only
path the test itself calls; anything else that arrives was forwarded by the
proxy and is recorded with ``"forwarded": true``.

Usage: python -I standin_gateway.py --port 18443 --cert server.pem --key server.key --log requests.jsonl
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import threading
import time

_LOCK = threading.Lock()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    log_path: Path

    def log_message(self, format: str, *args: object) -> None:
        return

    def _record_and_answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        ping = self.path == "/_standin/ping"
        entry = {
            "time": time.time(),
            "method": self.command,
            "path": self.path.partition("?")[0],
            "header_names": sorted(name.lower() for name in self.headers),
            "forwarded": not ping,
        }
        with _LOCK, self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")
        body = json.dumps({"standin": "ok", "forwarded": not ping}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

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
