"""Per-user Windows Session Auth Agent.

Runs inside each logged-in user's RDS/desktop session (unprivileged).
Exposes a per-user ACL'd Named Pipe ``\\\\.\\pipe\\<prefix>-<USER_SID>`` to
serve Entra ID JWTs ONLY to the local SYSTEM proxy service (and the user's
own CLI status/login/logout commands).

Optionally renders a lightweight Windows system tray icon (if ``pystray`` and
``Pillow`` are installed) for Sign In / Status / Sign Out.
"""

from __future__ import annotations

from collections.abc import Callable
import logging
import signal
import threading
import time
from typing import Any, Protocol

from .config import AppConfig
from .msal_auth import AuthError, MsalTokenProvider, TokenResult
from .pipe_ipc import UserNamedPipeServer
from .win_security import ProcessIdentity

logger = logging.getLogger(__name__)


class TokenProviderProtocol(Protocol):
    def get_status(self) -> dict[str, Any]: ...
    def get_token(
        self,
        *,
        scopes: list[str] | None = None,
        force_refresh: bool = False,
        claims_challenge: str | None = None,
        allow_interactive: bool | None = None,
    ) -> TokenResult: ...
    def login_interactive(self) -> TokenResult: ...
    def logout(self) -> None: ...
    # Optional: providers that support auth_flow = "device_code" also have
    # begin_device_code_login() -> dict (see MsalTokenProvider); it is looked up
    # with getattr, so other providers need not define it.


class UserSessionAgent:
    """Binds a TokenProvider to a mutually-authenticated per-user Named Pipe."""

    def __init__(
        self,
        cfg: AppConfig,
        token_provider: TokenProviderProtocol | None = None,
        sddl_override: str | None = None,
    ) -> None:
        self.cfg = cfg
        self.provider: TokenProviderProtocol = (
            token_provider if token_provider is not None else MsalTokenProvider(cfg.auth)
        )
        self.server = UserNamedPipeServer(
            prefix=cfg.proxy.pipe_prefix,
            handler=self._handle_pipe_request,
            sddl_override=sddl_override,
        )
        self._stop_event = threading.Event()

    def _device_code_login(self) -> Callable[[], dict[str, Any]] | None:
        """The provider's ``begin_device_code_login`` when sign-in uses the device code flow."""
        if self.cfg.auth.auth_flow != "device_code":
            return None
        begin = getattr(self.provider, "begin_device_code_login", None)
        return begin if callable(begin) else None

    def _handle_pipe_request(
        self,
        request: dict[str, Any],
        client: ProcessIdentity,
    ) -> dict[str, Any]:
        action = str(request.get("action", "")).strip().lower()
        logger.debug(
            "Pipe request action=%s from %s (PID %s)",
            action,
            client.username,
            client.pid,
        )

        if action == "status":
            status = self.provider.get_status()
            status["windows_user"] = self.server.identity.username
            status["sid"] = self.server.identity.sid
            status["session_id"] = self.server.identity.session_id
            return status

        if action == "get_token":
            try:
                tok = self.provider.get_token(
                    scopes=request.get("scopes"),
                    force_refresh=bool(request.get("force_refresh", False)),
                    claims_challenge=request.get("claims_challenge"),
                    allow_interactive=request.get("allow_interactive"),
                )
                return {
                    "ok": True,
                    "access_token": tok.access_token,
                    "expires_at": tok.expires_at,
                    "expires_in": tok.expires_in,
                    "account": tok.account_username,
                }
            except AuthError as exc:
                return {
                    "ok": False,
                    "error": str(exc),
                    "error_code": exc.code,
                }

        if action == "login":
            try:
                begin = self._device_code_login()
                if begin is not None:
                    # Answered at once with the code to enter; the caller polls "status".
                    info = begin()
                    return {
                        "ok": True,
                        "pending": True,
                        "message": info.get("message"),
                        "user_code": info.get("user_code"),
                        "verification_uri": info.get("verification_uri"),
                        "expires_in": info.get("expires_in"),
                    }
                tok = self.provider.login_interactive()
                return {
                    "ok": True,
                    "account": tok.account_username,
                    "expires_in": tok.expires_in,
                }
            except AuthError as exc:
                return {
                    "ok": False,
                    "error": str(exc),
                    "error_code": exc.code,
                }

        if action == "logout":
            self.provider.logout()
            return {"ok": True}

        return {
            "ok": False,
            "error": f"Unknown action: {action!r}",
            "error_code": "bad_request",
        }

    def start_background(self) -> None:
        self.server.start_background()
        logger.info(
            "User auth agent listening on %s for %s (session %s)",
            self.server.pipe_name,
            self.server.identity.username,
            self.server.identity.session_id,
        )

    def stop(self) -> None:
        self._stop_event.set()
        self.server.stop()

    def run_forever(self, use_tray: bool | None = None) -> None:
        want_tray = self.cfg.auth.enable_tray if use_tray is None else use_tray
        self.start_background()

        if want_tray and self._try_run_tray():
            self.stop()
            return

        # Headless / console loop
        def _sig_handler(_signum, _frame):
            self.stop()

        try:
            signal.signal(signal.SIGINT, _sig_handler)
            signal.signal(signal.SIGTERM, _sig_handler)
        except (ValueError, OSError) as exc:
            logger.debug("Could not register signal handlers: %s", exc)

        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(timeout=0.5)
        finally:
            self.stop()

    def _try_run_tray(self) -> bool:
        try:
            import pystray
            from PIL import Image, ImageDraw
        except ImportError:
            logger.info(
                "pystray/Pillow not installed; running user auth agent without system tray."
            )
            return False

        def _make_icon_image(signed_in: bool) -> Any:
            img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
            draw = ImageDraw.Draw(img)
            color = (16, 124, 16, 255) if signed_in else (0, 120, 212, 255)
            draw.ellipse((6, 6, 58, 58), fill=color)
            draw.ellipse((20, 20, 44, 44), fill=(255, 255, 255, 255))
            return img

        def _status_label(_item: Any) -> str:
            st = self.provider.get_status()
            if st.get("signed_in") and st.get("account"):
                return f"Signed in: {st['account']}"
            return "Not signed in"

        def _show_signed_in(icon: Any, signed_in: bool) -> None:
            icon.icon = _make_icon_image(signed_in)
            icon.update_menu()

        def _device_code_worker(icon: Any, begin: Callable[[], dict[str, Any]]) -> None:
            # The windowless agent has no console: the code is shown as a notification.
            info = begin()
            message = str(info.get("message") or "")
            logger.warning("Tray sign-in: %s", message)
            try:
                icon.notify(message, "Microsoft sign-in")
            except Exception as exc:
                logger.warning("Could not show the sign-in notification: %s", exc)
            # Wait for the sign-in to end, then show the outcome.
            deadline = time.monotonic() + float(info.get("expires_in") or 900) + 15
            status = self.provider.get_status()
            while status.get("login_pending") and time.monotonic() < deadline:
                if self._stop_event.wait(2.0):
                    return
                status = self.provider.get_status()
            error = status.get("last_login_error")
            _show_signed_in(icon, bool(status.get("signed_in")) and not error)
            if error:
                try:
                    icon.notify(str(error), "Microsoft sign-in")
                except Exception as exc:
                    logger.warning("Could not show the sign-in notification: %s", exc)

        def _on_login(icon: Any, _item: Any) -> None:
            def _worker() -> None:
                try:
                    begin = self._device_code_login()
                    if begin is not None:
                        _device_code_worker(icon, begin)
                        return
                    self.provider.login_interactive()
                    _show_signed_in(icon, True)
                except Exception as exc:
                    logger.error("Interactive login failed: %s", exc)

            threading.Thread(target=_worker, daemon=True).start()

        def _on_logout(icon: Any, _item: Any) -> None:
            self.provider.logout()
            _show_signed_in(icon, False)

        def _on_quit(icon: Any, _item: Any) -> None:
            self._stop_event.set()
            icon.stop()

        initial_status = self.provider.get_status()
        menu = pystray.Menu(
            pystray.MenuItem(_status_label, None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Sign in to Microsoft", _on_login),
            pystray.MenuItem("Sign out", _on_logout),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Exit", _on_quit),
        )
        icon = pystray.Icon(
            "AzureAIGatekeeper",
            _make_icon_image(bool(initial_status.get("signed_in"))),
            f"Azure AI Gatekeeper ({self.server.identity.username})",
            menu,
        )
        icon.run()
        return True
