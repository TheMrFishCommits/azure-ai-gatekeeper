"""CLI entry point for Azure AI Gatekeeper."""

from __future__ import annotations

import argparse
import http.client
import json
import logging
import sys
import time
from typing import Any

from . import __version__
from .config import AppConfig, ConfigError, ConfigTrustError, load_trusted_config
from .logsafe import install_log_protection
from .pipe_ipc import PipeNotAvailableError, PipeTimeoutError, call_user_agent_pipe
from .win_security import ProcessIdentity, get_current_process_identity


def _configure_logging(level_name: str) -> None:
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    # API keys and tokens are masked in everything that reaches a log handler.
    install_log_protection()


def _cmd_service(args: argparse.Namespace) -> int:
    cfg = load_trusted_config(args.config)
    _configure_logging(args.log_level or cfg.proxy.log_level)
    from .proxy_service import MultiUserProxyServer

    server = MultiUserProxyServer(cfg)
    server.serve_forever()
    return 0


def _cmd_agent(args: argparse.Namespace) -> int:
    cfg = load_trusted_config(args.config)
    _configure_logging(args.log_level or cfg.proxy.log_level)
    from .agent import UserSessionAgent

    agent = UserSessionAgent(cfg)
    # Without --no-tray, auth.enable_tray decides (None); --no-tray always turns it off.
    agent.run_forever(use_tray=False if args.no_tray else None)
    return 0


# How often `login` asks the agent whether a device code sign-in has ended, and
# how long past the code's lifetime it keeps asking.
_LOGIN_POLL_SECONDS = 3.0
_LOGIN_DEADLINE_MARGIN_SECONDS = 15.0


def _ask_agent(cfg: AppConfig, me: ProcessIdentity, action: str) -> dict[str, Any] | None:
    """One request to the user's agent; prints why and returns None if it fails."""
    try:
        resp: dict[str, Any] = call_user_agent_pipe(
            cfg.proxy.pipe_prefix,
            me.sid,
            {"action": action},
            wait_timeout_ms=cfg.proxy.pipe_wait_timeout_ms,
            io_timeout_seconds=cfg.proxy.token_request_timeout_seconds,
        )
        return resp
    except PipeNotAvailableError:
        print(
            f"Auth agent is not running for your Windows session ({me.username}).\n"
            "It starts at sign-in. Sign out and in again, or run Check-MyProxy.cmd from the "
            "release folder to start it now.",
            file=sys.stderr,
        )
    except PipeTimeoutError:
        print("Auth agent did not answer in time.", file=sys.stderr)
    return None


def _wait_for_device_code_login(cfg: AppConfig, me: ProcessIdentity, resp: dict[str, Any]) -> int:
    """Show the device code at once, then wait for the agent to finish the sign-in."""
    message = resp.get("message") or (
        f"To sign in, open {resp.get('verification_uri')} and enter the code {resp.get('user_code')}."
    )
    print(message, flush=True)
    print("Waiting for the sign-in to finish (Ctrl+C stops waiting)...", flush=True)
    try:
        expires_in = float(resp.get("expires_in") or 900)
    except (TypeError, ValueError):
        expires_in = 900.0
    deadline = time.monotonic() + expires_in + _LOGIN_DEADLINE_MARGIN_SECONDS
    try:
        while True:
            time.sleep(_LOGIN_POLL_SECONDS)
            status = _ask_agent(cfg, me, "status")
            if status is None:
                return 1
            if not status.get("login_pending"):
                error = status.get("last_login_error")
                if error:
                    code = status.get("last_login_error_code")
                    print(json.dumps({"ok": False, "error": error, "error_code": code}, indent=2))
                    return 1
                print(json.dumps(status, indent=2))
                return 0 if status.get("signed_in") else 1
            if time.monotonic() > deadline:
                print("The sign-in did not finish before its code expired.", file=sys.stderr)
                return 1
    except KeyboardInterrupt:
        print("Stopped waiting; the code stays valid until it expires.", file=sys.stderr)
        return 130


def _cmd_pipe_action(args: argparse.Namespace, action: str) -> int:
    cfg = load_trusted_config(args.config)
    me = get_current_process_identity()
    resp = _ask_agent(cfg, me, action)
    if resp is None:
        return 1
    if action == "login" and resp.get("ok") and resp.get("pending"):
        return _wait_for_device_code_login(cfg, me, resp)
    print(json.dumps(resp, indent=2))
    return 0 if resp.get("ok") else 1


def _cmd_whoami(args: argparse.Namespace) -> int:
    cfg = load_trusted_config(args.config)
    host = cfg.proxy.listen_host
    port = cfg.proxy.listen_port
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        conn.request("GET", "/_proxy/whoami")
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        print(body)
        return 0 if resp.status == 200 else 1
    except (OSError, http.client.HTTPException) as exc:
        print(f"Could not reach proxy at http://{host}:{port}/_proxy/whoami: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="azure-ai-gatekeeper",
        description="Per-user isolated Azure AI Gateway proxy for Windows Terminal Servers.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "-c", "--config", default=None, help="Path to config.toml (default: auto-discover)"
    )
    parser.add_argument("--log-level", default=None, help="Override log level (DEBUG/INFO/WARNING)")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("service", help="Run the multi-user HTTP proxy (normally as LocalSystem service)")

    p_agent = sub.add_parser("agent", help="Run the per-user Microsoft Entra ID session auth agent")
    p_agent.add_argument("--no-tray", action="store_true", help="Disable Windows system tray icon")

    sub.add_parser("status", help="Query your running per-user auth agent status")
    sub.add_parser(
        "login",
        help="Sign in to Microsoft through your session agent (device code flow: shows the code, then waits)",
    )
    sub.add_parser("logout", help="Sign out and wipe your DPAPI-encrypted MSAL token cache")
    sub.add_parser("whoami", help="Query /_proxy/whoami through the localhost proxy service")

    args = parser.parse_args(argv)
    try:
        if args.command == "service":
            return _cmd_service(args)
        if args.command == "agent":
            return _cmd_agent(args)
        if args.command in ("status", "login", "logout"):
            return _cmd_pipe_action(args, args.command)
        if args.command == "whoami":
            return _cmd_whoami(args)
    except (ConfigError, ConfigTrustError, FileNotFoundError) as exc:
        # Refuse to start on a configuration that is missing, untrusted or unsafe,
        # and say why in one line (stderr is what the service log captures).
        print(f"azure-ai-gatekeeper: configuration refused: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
