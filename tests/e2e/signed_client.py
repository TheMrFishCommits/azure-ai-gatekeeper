"""Requests through the installed proxy from a signed-in user's process (CI only).

Runs as whichever Windows account starts it and sends requests the way AI
harnesses do, each with one of the API key styles the README lists, to the
proxy on loopback. Every request carries ``X-E2E-Caller`` (this account's
name), ``X-E2E-Session`` (the Windows session this process runs in) and a
fresh ``X-E2E-Request-Id``, which the stand-in gateway records, so the job can
match what the gateway received with the account and session that sent it.
It writes what it observed to one JSON file and decides nothing.

It never sees a token: the proxy adds the user's token on the way to the
gateway, and nothing in the replies contains one.

Scenarios:
  full    every API key style, a server-sent event stream (arrival time of each
          event), a request the gateway rejects once with 401 and a claims
          challenge, one it rejects every time, then ``--count`` plain requests
  burst   ``--count`` plain requests, a little apart (run for two accounts at once)
  single  one request, with the gateway mode given by ``--mode`` (none: a plain one)
  loop    until ``--stop-file`` exists or ``--max-seconds`` have passed: the
          service's ``/_proxy/whoami`` answer and one plain request, then a pause of
          ``--interval`` seconds. The result file is rewritten after every round
          (replaced in one operation), so the job can read it while this runs.

``--whoami`` records the service's ``/_proxy/whoami`` answer (who the service
takes this process to be, and the status of the agent it reached) before the
requests. Every request records when it was sent and how long the answer took.
``--timeout`` bounds the wait for each answer (default 120 seconds).

Usage: python -I signed_client.py --port 4000 --api-key <made-up value> --out result.json
           [--scenario full|burst|single|loop] [--count 5] [--mode 401-once] [--timeout 120]
           [--whoami] [--interval 2] [--stop-file <path>] [--max-seconds 900]
"""

from __future__ import annotations

import argparse
import ctypes
import http.client
import json
import os
from pathlib import Path
import time
from typing import Any
import uuid

_CHAT = "/openai/v1/chat/completions"


def _session_id() -> int:
    """The Windows session this process runs in (-1 if it cannot be read)."""
    session = ctypes.c_ulong(0)
    ok = ctypes.windll.kernel32.ProcessIdToSessionId(  # type: ignore[attr-defined]
        os.getpid(), ctypes.byref(session)
    )
    return int(session.value) if ok else -1


def _write_result(path: str, observed: dict[str, Any]) -> None:
    """Replace the result file in one operation (a reader never sees half of it)."""
    tmp = f"{path}.tmp"
    Path(tmp).write_text(json.dumps(observed, indent=2), encoding="utf-8")
    for _ in range(50):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            # The job may be reading the file at this moment.
            time.sleep(0.1)
    os.replace(tmp, path)


class _Client:
    def __init__(self, port: int, api_key: str, timeout: float = 120.0) -> None:
        self.port = port
        self.api_key = api_key
        self.timeout = timeout
        self.caller = os.environ.get("USERNAME", "")
        self.session_id = _session_id()

    def whoami(self) -> dict[str, object]:
        """The service's /_proxy/whoami answer (no API key, nothing forwarded)."""
        result: dict[str, object] = {}
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        started = time.time()
        result["sent_at"] = started
        try:
            conn.request("GET", "/_proxy/whoami", headers={"Host": f"127.0.0.1:{self.port}"})
            response = conn.getresponse()
            raw = response.read()
            result["status"] = response.status
            result["answered_after_seconds"] = round(time.time() - started, 3)
            try:
                result["json"] = json.loads(raw.decode("utf-8"))
            except ValueError:
                result["text"] = raw[:2000].decode("utf-8", errors="replace")
        except (OSError, http.client.HTTPException) as exc:
            result["exception"] = f"{type(exc).__name__}: {exc}"
        finally:
            conn.close()
        return result

    def send(
        self,
        name: str,
        path: str,
        key_headers: dict[str, str],
        *,
        mode: str = "",
        stream: bool = False,
    ) -> dict[str, object]:
        request_id = uuid.uuid4().hex
        headers = {
            "Host": f"127.0.0.1:{self.port}",
            "Content-Type": "application/json",
            "X-E2E-Caller": self.caller,
            "X-E2E-Session": str(self.session_id),
            "X-E2E-Request-Id": request_id,
            **key_headers,
        }
        if mode:
            headers["X-E2E-Mode"] = mode
        body = json.dumps(
            {"model": "e2e", "stream": stream, "messages": [{"role": "user", "content": name}]}
        ).encode("utf-8")
        result: dict[str, object] = {"name": name, "request_id": request_id, "path": path, "mode": mode}
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        started = time.time()
        result["sent_at"] = started
        try:
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            result["answered_after_seconds"] = round(time.time() - started, 3)
            result["status"] = response.status
            result["content_type"] = response.getheader("Content-Type")
            result["transfer_encoding"] = response.getheader("Transfer-Encoding")
            if stream and response.status == 200:
                result["started_at"] = started
                result["events"] = _read_events(response)
            else:
                raw = response.read()
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except ValueError:
                    result["text"] = raw[:2000].decode("utf-8", errors="replace")
                else:
                    result["json"] = parsed
                    if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict):
                        result["error_code"] = parsed["error"].get("code")
        except (OSError, http.client.HTTPException) as exc:
            result["exception"] = f"{type(exc).__name__}: {exc}"
            result["failed_after_seconds"] = round(time.time() - started, 3)
        finally:
            conn.close()
        return result


def _read_events(response: http.client.HTTPResponse) -> list[dict[str, object]]:
    """Read a server-sent event stream; note when each complete event arrived."""
    events: list[dict[str, object]] = []
    buffer = b""
    while True:
        chunk = response.read1(65536)
        if not chunk:
            break
        buffer += chunk
        while b"\n\n" in buffer:
            raw, buffer = buffer.split(b"\n\n", 1)
            events.append({"received_at": time.time(), "data": raw.decode("utf-8", errors="replace")})
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--api-key", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--scenario", choices=("full", "burst", "single", "loop"), default="full")
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--mode", default="", choices=("", "401-once", "401-always", "sse"))
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--whoami", action="store_true")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--stop-file", default="")
    parser.add_argument("--max-seconds", type=float, default=900.0)
    args = parser.parse_args()

    client = _Client(args.port, args.api_key, args.timeout)
    key = args.api_key
    observed: dict[str, Any] = {
        "username": client.caller,
        "pid": os.getpid(),
        "session_id": client.session_id,
        "scenario": args.scenario,
    }
    if args.whoami:
        observed["whoami"] = client.whoami()

    if args.scenario == "loop":
        rounds: list[dict[str, object]] = []
        observed["rounds"] = rounds
        observed["running"] = True
        deadline = time.monotonic() + args.max_seconds
        i = 0
        while time.monotonic() < deadline:
            if args.stop_file and Path(args.stop_file).exists():
                break
            rounds.append(
                {
                    "i": i,
                    "whoami": client.whoami(),
                    "request": client.send(f"loop_{i}", _CHAT, {"x-api-key": key}),
                }
            )
            _write_result(args.out, observed)
            i += 1
            time.sleep(args.interval)
        observed["running"] = False
        _write_result(args.out, observed)
        return 0

    requests: list[dict[str, object]] = []
    if args.scenario == "full":
        # The API key styles of the README's header table.
        requests.append(client.send("bearer_key", _CHAT, {"Authorization": f"Bearer {key}"}))
        requests.append(client.send("x_api_key", "/anthropic/v1/messages", {"x-api-key": key}))
        requests.append(client.send("api_key", _CHAT, {"api-key": key}))
        requests.append(client.send("apim_key", _CHAT, {"Ocp-Apim-Subscription-Key": key}))
        requests.append(
            client.send("goog_key", "/gemini/v1beta/models/e2e:generateContent", {"x-goog-api-key": key})
        )
        requests.append(
            client.send("query_key", f"/gemini/v1beta/models/e2e:generateContent?alt=sse&key={key}", {})
        )
        requests.append(client.send("sse", _CHAT, {"api-key": key}, mode="sse", stream=True))
        requests.append(client.send("retry_once", _CHAT, {"api-key": key}, mode="401-once"))
        requests.append(client.send("retry_always", _CHAT, {"api-key": key}, mode="401-always"))
    if args.scenario == "single":
        requests.append(
            client.send(
                "single", _CHAT, {"x-api-key": key}, mode=args.mode, stream=args.mode == "sse"
            )
        )
    else:
        for i in range(args.count):
            requests.append(client.send(f"plain_{i}", _CHAT, {"x-api-key": key}))
            if args.scenario == "burst":
                time.sleep(0.2)

    observed["requests"] = requests
    Path(args.out).write_text(json.dumps(observed, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
