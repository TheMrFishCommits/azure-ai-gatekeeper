"""Probe client for the end-to-end install test (CI only).

Runs as whichever Windows account starts it, sends a fixed set of requests to
the installed proxy on loopback, tries a fixed set of file operations in the
product's folders, and writes everything it observed to one JSON file. It
decides nothing: the workflow compares the observations with what is expected
for the account it ran the probe as.

Standard library only, so it runs with any Python the account can execute.

Usage: python -I probe_client.py --port 4000 --api-key <made-up value> --out result.json
           [--data-dir <folder>] [--install-dir <folder>] [--try-pipe <pipe name>]

``--try-pipe`` attempts to open the named pipe of that name for reading
and writing (and closes it at once, sending nothing) and records whether Windows
allowed that. It is used to show that another account cannot open a user's agent pipe.
"""

from __future__ import annotations

import argparse
import ctypes
import http.client
import json
import os
from pathlib import Path
import uuid


def _request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    host_header: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> dict[str, object]:
    """Send one request and return status, error code and (bounded) body."""
    result: dict[str, object] = {"method": method, "path": path, "connect_host": host}
    conn = http.client.HTTPConnection(host, port, timeout=60)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        shown_host = host if ":" not in host else f"[{host}]"
        conn.putheader("Host", host_header or f"{shown_host}:{port}")
        for name, value in (headers or {}).items():
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        raw = response.read()
        result["status"] = response.status
        text = raw.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(text)
        except ValueError:
            result["text"] = text[:2000]
        else:
            result["json"] = parsed
            if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict):
                result["error_code"] = parsed["error"].get("code")
                result["error_message"] = parsed["error"].get("message")
    except (OSError, http.client.HTTPException) as exc:
        result["exception"] = f"{type(exc).__name__}: {exc}"
    finally:
        conn.close()
    return result


def _attempt(action: object) -> str:
    """Run a file operation; return 'allowed', 'denied', 'missing' or the error."""
    try:
        action()  # type: ignore[operator]
    except PermissionError:
        return "denied"
    except FileNotFoundError:
        return "missing"
    except OSError as exc:
        return f"error: {type(exc).__name__}: {exc}"
    return "allowed"


def _read(path: Path) -> None:
    with path.open("rb") as handle:
        handle.read(1)


def _append(path: Path) -> None:
    with path.open("ab"):
        pass


def _open_pipe(name: str) -> None:
    with open(rf"\\.\pipe\{name}", "r+b", buffering=0):
        pass


def _create_and_remove(path: Path) -> None:
    with path.open("xb"):
        pass
    path.unlink()


def _file_probes(data_dir: Path, install_dir: Path) -> dict[str, str]:
    unique = f"gk-e2e-probe-{uuid.uuid4().hex}.tmp"
    return {
        "config_read": _attempt(lambda: _read(data_dir / "config.toml")),
        "config_append": _attempt(lambda: _append(data_dir / "config.toml")),
        "data_dir_list": _attempt(lambda: os.listdir(data_dir)),
        "data_dir_create": _attempt(lambda: _create_and_remove(data_dir / unique)),
        "data_marker_read": _attempt(lambda: _read(data_dir / ".azure-ai-gatekeeper-data")),
        "logs_list": _attempt(lambda: os.listdir(data_dir / "logs")),
        "service_log_read": _attempt(lambda: _read(data_dir / "logs" / "service-stderr.log")),
        "install_dir_list": _attempt(lambda: os.listdir(install_dir)),
        "install_dir_create": _attempt(lambda: _create_and_remove(install_dir / unique)),
        "agent_python_read": _attempt(
            lambda: _read(install_dir / "venv-agent" / "Scripts" / "python.exe")
        ),
        "agent_python_append": _attempt(
            lambda: _append(install_dir / "venv-agent" / "Scripts" / "python.exe")
        ),
        "nssm_append": _attempt(lambda: _append(install_dir / "bin" / "nssm.exe")),
    }


def _session_id() -> int:
    """The Windows session this process runs in (-1 if it cannot be read)."""
    session = ctypes.c_ulong(0)
    ok = ctypes.windll.kernel32.ProcessIdToSessionId(  # type: ignore[attr-defined]
        os.getpid(), ctypes.byref(session)
    )
    return int(session.value) if ok else -1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--api-key", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--data-dir", default="")
    parser.add_argument("--install-dir", default="")
    parser.add_argument("--try-pipe", default="")
    args = parser.parse_args()

    port = args.port
    v4 = "127.0.0.1"
    chat = "/openai/v1/chat/completions"
    payload = json.dumps({"model": "e2e", "messages": []}).encode("utf-8")
    with_key = {"Content-Type": "application/json", "api-key": args.api_key}

    observed: dict[str, object] = {
        "username": os.environ.get("USERNAME", ""),
        "userdomain": os.environ.get("USERDOMAIN", ""),
        "is_admin": bool(ctypes.windll.shell32.IsUserAnAdmin()),  # type: ignore[attr-defined]
        "pid": os.getpid(),
        "session_id": _session_id(),
    }
    observed["requests"] = {
        "health": _request(v4, port, "GET", "/_proxy/health"),
        "whoami": _request(v4, port, "GET", "/_proxy/whoami"),
        "whoami_ipv6": _request("::1", port, "GET", "/_proxy/whoami"),
        "whoami_localhost_name": _request(
            v4, port, "GET", "/_proxy/whoami", host_header=f"localhost:{port}"
        ),
        "forward": _request(v4, port, "POST", chat, headers=with_key, body=payload),
        "forward_bearer": _request(
            v4,
            port,
            "POST",
            "/anthropic/v1/messages",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {args.api_key}"},
            body=payload,
        ),
        "no_api_key": _request(
            v4, port, "POST", chat, headers={"Content-Type": "application/json"}, body=payload
        ),
        "bad_host": _request(
            v4, port, "GET", "/_proxy/whoami", host_header=f"gateway.example.invalid:{port}"
        ),
        "bad_host_forward": _request(
            v4,
            port,
            "POST",
            chat,
            host_header="gateway.example.invalid",
            headers=with_key,
            body=payload,
        ),
        "bad_origin": _request(
            v4,
            port,
            "POST",
            chat,
            headers={**with_key, "Origin": "https://page.example.invalid"},
            body=payload,
        ),
        "bad_origin_health": _request(
            v4, port, "GET", "/_proxy/health", headers={"Origin": "https://page.example.invalid"}
        ),
        "cross_site": _request(
            v4, port, "POST", chat, headers={**with_key, "Sec-Fetch-Site": "cross-site"}, body=payload
        ),
        "dot_segment": _request(v4, port, "GET", "/openai/../_proxy/whoami", headers=with_key),
    }
    if args.data_dir and args.install_dir:
        observed["files"] = _file_probes(Path(args.data_dir), Path(args.install_dir))

    if args.try_pipe:
        observed["pipe_open"] = _attempt(lambda: _open_pipe(args.try_pipe))

    Path(args.out).write_text(json.dumps(observed, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
