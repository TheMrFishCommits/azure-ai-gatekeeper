"""Per-user Microsoft Entra ID token provider using MSAL Python + DPAPI cache.

Runs strictly inside the logged-in user's Windows desktop session.
Supports:
- Windows Web Account Manager (WAM) silent SSO via ``msal[broker]`` (when installed)
- Interactive OAuth2 Authorization Code + PKCE in the user's browser
- Device Code flow fallback
- User-scoped Windows DPAPI encrypted persistent token cache
- Single-flight locking so concurrent harness requests trigger only ONE login prompt
"""

from __future__ import annotations

from dataclasses import dataclass
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any

from .config import AuthConfig
from .dpapi import protect_bytes, unprotect_bytes

logger = logging.getLogger(__name__)


# How long a failed attempt to create the MSAL application is remembered before
# the next request tries again, and how much of the failure text is passed on.
_APP_RETRY_SECONDS = 30.0
_APP_ERROR_DETAIL_CHARS = 300

# What a device code sign-in shows the user. The flow MSAL returns also holds the
# device code itself, which is a secret and never leaves the provider.
_DEVICE_FLOW_PUBLIC_KEYS = ("message", "user_code", "verification_uri")
# Answers that mean "nobody has entered the code yet": MSAL returns the last of them
# when it stops polling because the code expired (or the sign-in was cancelled).
_DEVICE_FLOW_WAITING_ERRORS = ("authorization_pending", "slow_down")


def _bounded(text: object) -> str:
    """One line of at most ``_APP_ERROR_DETAIL_CHARS`` characters."""
    return " ".join(str(text).split())[:_APP_ERROR_DETAIL_CHARS]


class AuthError(RuntimeError):
    """Raised when Microsoft Entra ID authentication fails or is required."""

    def __init__(self, message: str, code: str = "auth_error") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class TokenResult:
    access_token: str
    expires_at: int
    account_username: str

    @property
    def expires_in(self) -> int:
        return max(0, self.expires_at - int(time.time()))


class DpapiTokenCache:
    """Persists an MSAL SerializableTokenCache encrypted with user-scoped DPAPI."""

    def __init__(self, path: Path, entropy: bytes) -> None:
        self.path = path
        self._entropy = entropy
        self._lock = threading.Lock()
        self._msal_cache: Any = None

    def load(self, msal_module: Any) -> Any:
        with self._lock:
            cache = msal_module.SerializableTokenCache()
            if self.path.is_file():
                try:
                    encrypted = self.path.read_bytes()
                    if encrypted:
                        plaintext = unprotect_bytes(encrypted, entropy=self._entropy)
                        cache.deserialize(plaintext.decode("utf-8"))
                except Exception as exc:
                    logger.warning(
                        "Could not decrypt existing token cache %s (%s); starting fresh.",
                        self.path,
                        exc,
                    )
            self._msal_cache = cache
            return cache

    def save_if_changed(self) -> None:
        with self._lock:
            if self._msal_cache is None or not self._msal_cache.has_state_changed:
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            serialized = self._msal_cache.serialize().encode("utf-8")
            encrypted = protect_bytes(serialized, entropy=self._entropy)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_bytes(encrypted)
            os.replace(tmp, self.path)

    def clear(self) -> None:
        with self._lock:
            if self.path.is_file():
                try:
                    self.path.unlink()
                except OSError as exc:
                    logger.warning("Failed deleting token cache %s: %s", self.path, exc)
            self._msal_cache = None


class MsalTokenProvider:
    """Thread-safe, single-flight MSAL token provider for a single Windows user."""

    def __init__(self, cfg: AuthConfig) -> None:
        self.cfg = cfg
        if not cfg.client_id:
            raise ValueError("auth.client_id must be set in config.toml")
        if not cfg.scopes:
            raise ValueError("auth.scopes must contain at least one scope in config.toml")

        try:
            import msal
        except ImportError as exc:
            raise RuntimeError(
                "MSAL Python is not installed. Run: pip install --require-hashes -r requirements/agent.txt"
            ) from exc

        self._msal = msal
        self._entropy = f"AzureAIGatekeeper|{cfg.tenant_id}|{cfg.client_id}".encode()
        self._cache_store = DpapiTokenCache(cfg.resolved_cache_path(), self._entropy)
        self._lock = threading.Lock()
        # The MSAL application is created on first use, not here: creating it
        # contacts the sign-in service (authority discovery), and an agent that
        # starts while that service cannot be reached, or with a tenant it does
        # not know, must still start and be able to say so.
        self._app: Any = None
        self._app_error: AuthError | None = None
        self._app_retry_at = 0.0
        self._last_token: TokenResult | None = None
        # Device code sign-in started by begin_device_code_login() and completed in
        # a background thread. Each sign-in (and each sign-out) takes a new
        # generation, so a result that arrives for an older one is discarded.
        self._login_generation = 0
        self._pending_flow: dict[str, Any] | None = None
        self._last_login_error: AuthError | None = None

    def _ensure_app(self) -> Any:
        """Return the MSAL application, creating it on first use (caller holds ``self._lock``).

        A failure is reported as ``AuthError`` and remembered for
        ``_APP_RETRY_SECONDS``, so that a burst of requests does not repeat a
        slow, failing discovery call; after that the next request tries again.
        """
        if self._app is not None:
            return self._app
        if self._app_error is not None and time.monotonic() < self._app_retry_at:
            raise self._app_error
        error: AuthError
        try:
            self._app = self._build_app()
            self._app_error = None
            return self._app
        except AuthError as exc:
            error = exc
        except Exception as exc:
            detail = _bounded(exc)
            error = AuthError(
                f"Microsoft sign-in could not be set up for {self.cfg.authority} "
                f"({type(exc).__name__}: {detail}). Check auth.tenant_id in config.toml "
                "and the connection to the sign-in service, then retry.",
                code="authority_unavailable",
            )
        self._app = None
        self._app_error = error
        self._app_retry_at = time.monotonic() + _APP_RETRY_SECONDS
        logger.warning("%s", error)
        raise error

    def _build_app(self) -> Any:
        """Instantiate MSAL PublicClientApplication with optional Windows WAM broker."""
        cache = self._cache_store.load(self._msal)
        want_broker = self.cfg.auth_flow in ("auto", "broker")
        kwargs: dict[str, Any] = {
            "client_id": self.cfg.client_id,
            "authority": self.cfg.authority,
            "token_cache": cache,
        }
        if want_broker:
            try:
                app = self._msal.PublicClientApplication(
                    **kwargs,
                    enable_broker_on_windows=True,
                )
                logger.info("Initialized MSAL with Windows WAM broker enabled.")
                return app
            except Exception as exc:
                if self.cfg.auth_flow == "broker":
                    raise AuthError(
                        f"WAM broker requested (auth_flow='broker') but failed to initialize: {exc}",
                        code="broker_init_failed",
                    ) from exc
                logger.info(
                    "Windows WAM broker unavailable (%s); falling back to browser PKCE.",
                    exc,
                )
        return self._msal.PublicClientApplication(**kwargs)

    def _pick_account(self) -> dict[str, Any] | None:
        if self._app is None:
            return None
        accounts = self._app.get_accounts()
        if not accounts:
            return None
        if self.cfg.login_hint:
            hint = self.cfg.login_hint.lower()
            for acc in accounts:
                if str(acc.get("username", "")).lower() == hint:
                    return acc
        return accounts[0]

    def _extract_result(self, result: dict[str, Any]) -> TokenResult:
        if "access_token" not in result:
            err = _bounded(result.get("error") or "unknown_error")
            desc = _bounded(result.get("error_description") or "no description")
            raise AuthError(f"Microsoft sign-in failed ({err}): {desc}", code=err)

        expires_in = int(result.get("expires_in", 3600))
        expires_at = int(time.time()) + expires_in
        claims = result.get("id_token_claims") or {}
        username = (
            claims.get("preferred_username")
            or claims.get("upn")
            or claims.get("email")
            or (self._pick_account() or {}).get("username", "unknown")
        )
        token = TokenResult(
            access_token=str(result["access_token"]),
            expires_at=expires_at,
            account_username=str(username),
        )
        self._last_token = token
        self._cache_store.save_if_changed()
        return token

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            problem: AuthError | None = None
            try:
                self._ensure_app()
            except AuthError as exc:
                # The agent is running but cannot reach, or does not know, its
                # sign-in authority: not signed in, and the reason is given.
                problem = exc
            acc = self._pick_account()
            signed_in = problem is None and (acc is not None or self._last_token is not None)
            username = (
                (self._last_token.account_username if self._last_token else None)
                or (acc.get("username") if acc else None)
            )
            expires_in = self._last_token.expires_in if self._last_token else None
            status: dict[str, Any] = {
                "ok": True,
                "signed_in": bool(signed_in),
                "account": username,
                "token_expires_in_seconds": expires_in,
                "auth_flow": self.cfg.auth_flow,
                "scopes": list(self.cfg.scopes),
                "login_pending": self._device_login_pending_locked(),
            }
            if problem is not None:
                status["error"] = str(problem)
                status["error_code"] = problem.code
            if self._last_login_error is not None:
                status["last_login_error"] = str(self._last_login_error)
                status["last_login_error_code"] = self._last_login_error.code
            return status

    def get_token(
        self,
        *,
        scopes: list[str] | None = None,
        force_refresh: bool = False,
        claims_challenge: str | None = None,
        allow_interactive: bool | None = None,
    ) -> TokenResult:
        """Return a valid Entra ID access token for this Windows user.

        Serialized with a single-flight lock so simultaneous requests from
        multiple AI harnesses trigger at most one interactive sign-in prompt.
        """
        target_scopes = scopes or list(self.cfg.scopes)
        interactive_ok = (
            self.cfg.auto_interactive_login
            if allow_interactive is None
            else allow_interactive
        )

        with self._lock:
            # Fast-path in-memory check (only for default scopes & no force_refresh/claims)
            if (
                not force_refresh
                and not claims_challenge
                and target_scopes == list(self.cfg.scopes)
                and self._last_token is not None
                and self._last_token.expires_in > self.cfg.token_expiry_buffer_seconds
            ):
                return self._last_token

            app = self._ensure_app()
            account = self._pick_account()

            # 1. Try silent acquisition (MSAL cache + refresh token, or WAM SSO)
            silent_kwargs: dict[str, Any] = {
                "scopes": target_scopes,
                "account": account,
                "force_refresh": force_refresh,
            }
            if claims_challenge:
                silent_kwargs["claims_challenge"] = claims_challenge

            if account is not None:
                result = app.acquire_token_silent(**silent_kwargs)
                if result and "access_token" in result:
                    return self._extract_result(result)

            # 2. If WAM broker is enabled, try OS-default signed-in account silently
            if self.cfg.auth_flow in ("auto", "broker") and account is None:
                try:
                    sso_account = getattr(
                        self._msal.PublicClientApplication,
                        "CONSOLE_WINDOW_HANDLE",
                        None,
                    )
                    # MSAL broker supports silent acquisition against OS account
                    # when account=PublicClientApplication.SINGLE_SIGN_ON_ACCOUNT
                    # or via interactive with parent_window_handle.
                    sso_const = getattr(
                        self._msal.PublicClientApplication,
                        "SINGLE_SIGN_ON_ACCOUNT",
                        None,
                    )
                    if sso_const is not None:
                        result = app.acquire_token_silent(
                            scopes=target_scopes,
                            account=sso_const,
                            force_refresh=force_refresh,
                        )
                        if result and "access_token" in result:
                            return self._extract_result(result)
                    _ = sso_account
                except Exception as exc:
                    logger.debug("Silent WAM SSO attempt skipped: %s", exc)

            if self.cfg.auth_flow == "device_code":
                # Never started for a request: its code would be seen by nobody, and
                # the request would wait until the code expires. The user starts it
                # where the code is shown.
                raise AuthError(
                    "Microsoft sign-in required. Run 'azure-ai-gatekeeper login', which "
                    "shows the code to enter, or click 'Sign in to Microsoft' in the "
                    "Azure AI Gatekeeper tray icon.",
                    code="login_required",
                )
            if not interactive_ok:
                raise AuthError(
                    "Microsoft sign-in required. Click 'Sign In' in the AI Gateway Proxy "
                    "tray icon or run 'azure-ai-gatekeeper login'.",
                    code="login_required",
                )

            return self._acquire_interactive_locked(
                target_scopes, claims_challenge=claims_challenge
            )

    def login_interactive(self) -> TokenResult:
        with self._lock:
            return self._acquire_interactive_locked(list(self.cfg.scopes))

    def _device_login_pending_locked(self) -> bool:
        return self._pending_flow is not None

    def _initiate_device_flow_locked(self, app: Any, target_scopes: list[str]) -> dict[str, Any]:
        """Start a device code flow (caller holds ``self._lock``); errors are bounded."""
        flow = app.initiate_device_flow(scopes=target_scopes)
        if not isinstance(flow, dict) or not all(flow.get(k) for k in _DEVICE_FLOW_PUBLIC_KEYS):
            # The answer is not shown as a whole: a partial flow may hold the device code.
            err = flow.get("error") if isinstance(flow, dict) else None
            desc = flow.get("error_description") if isinstance(flow, dict) else None
            raise AuthError(
                f"Failed to start the device code sign-in ({_bounded(err or 'no user code')}): "
                f"{_bounded(desc or 'the sign-in service did not return a code')}",
                code="device_flow_error",
            )
        try:
            expires_in = int(flow.get("expires_in") or 900)
        except (TypeError, ValueError):
            expires_in = 900
        flow.setdefault("expires_at", time.time() + expires_in)
        return flow

    @staticmethod
    def _device_flow_public_info(flow: dict[str, Any]) -> dict[str, Any]:
        info: dict[str, Any] = {k: str(flow[k]) for k in _DEVICE_FLOW_PUBLIC_KEYS}
        info["expires_in"] = max(0, int(float(flow["expires_at"]) - time.time()))
        return info

    def begin_device_code_login(self) -> dict[str, Any]:
        """Start a device code sign-in and return what the user must see, at once.

        Returns ``message``, ``user_code``, ``verification_uri`` and ``expires_in``
        (never the device code). The sign-in is completed by a background thread
        that does not hold the provider lock while it waits, so token requests
        are answered meanwhile. While one is pending and its code has not
        expired, the same code is returned instead of starting another.
        ``get_status()`` reports ``login_pending`` and, after a failure,
        ``last_login_error``.
        """
        with self._lock:
            pending = self._pending_flow
            if pending is not None and time.time() < float(pending["expires_at"]):
                return self._device_flow_public_info(pending)
            app = self._ensure_app()
            flow = self._initiate_device_flow_locked(app, list(self.cfg.scopes))
            if pending is not None:
                pending["expires_at"] = 0  # MSAL stops polling for the old code
            self._login_generation += 1
            generation = self._login_generation
            self._pending_flow = flow
            self._last_login_error = None
            logger.warning("Microsoft Device Login: %s", flow["message"])
            threading.Thread(
                target=self._complete_device_code_login,
                args=(app, flow, generation),
                name="device-code-login",
                daemon=True,
            ).start()
            return self._device_flow_public_info(flow)

    def _complete_device_code_login(
        self, app: Any, flow: dict[str, Any], generation: int
    ) -> None:
        """Wait for the user to enter the code (without the lock), then record the outcome."""
        try:
            result = app.acquire_token_by_device_flow(flow)
        except Exception as exc:
            result = {"error": type(exc).__name__, "error_description": str(exc)}
        if not isinstance(result, dict):
            result = {"error": "unknown_error"}
        with self._lock:
            if generation != self._login_generation:
                logger.info("A device code sign-in ended after sign-out or a newer sign-in; ignored.")
                return
            self._pending_flow = None
            try:
                if result.get("error") in _DEVICE_FLOW_WAITING_ERRORS:
                    raise AuthError(
                        "The sign-in code expired before it was entered. Run "
                        "'azure-ai-gatekeeper login' again.",
                        code="expired_token",
                    )
                token = self._extract_result(result)
            except AuthError as exc:
                self._last_login_error = exc
                logger.warning("Device code sign-in did not complete: %s", exc)
                return
            self._last_login_error = None
            logger.info("Device code sign-in completed for %s", token.account_username)

    def _acquire_interactive_locked(
        self,
        target_scopes: list[str],
        *,
        claims_challenge: str | None = None,
    ) -> TokenResult:
        """Run interactive Microsoft sign-in (caller MUST hold ``self._lock``).

        Supports device code flow, Windows WAM broker sign-in, and browser
        OAuth2 Authorization Code + PKCE on an ephemeral localhost redirect.
        """
        app = self._ensure_app()
        if self.cfg.auth_flow == "device_code":
            flow = self._initiate_device_flow_locked(app, target_scopes)
            logger.warning("Microsoft Device Login: %s", flow.get("message", ""))
            result = app.acquire_token_by_device_flow(flow)
            return self._extract_result(result)

        kwargs: dict[str, Any] = {
            "scopes": target_scopes,
            "timeout": 150,
        }
        if self.cfg.login_hint:
            kwargs["login_hint"] = self.cfg.login_hint
        if claims_challenge:
            kwargs["claims_challenge"] = claims_challenge

        # Pass current desktop window handle when using WAM broker
        if self.cfg.auth_flow in ("auto", "broker"):
            hwnd = getattr(
                self._msal.PublicClientApplication,
                "CONSOLE_WINDOW_HANDLE",
                None,
            )
            if hwnd is not None:
                kwargs["parent_window_handle"] = hwnd

        logger.info("Starting interactive Microsoft sign-in for scopes=%s", target_scopes)
        result = app.acquire_token_interactive(**kwargs)
        return self._extract_result(result)

    def logout(self) -> None:
        """Remove cached MSAL accounts and delete this user's DPAPI token cache file."""
        with self._lock:
            # A device code sign-in still waiting is stopped, and its result ignored.
            self._login_generation += 1
            if self._pending_flow is not None:
                self._pending_flow["expires_at"] = 0
            self._pending_flow = None
            self._last_login_error = None
            app = self._app
            if app is not None:
                for acc in list(app.get_accounts()):
                    try:
                        app.remove_account(acc)
                    except Exception as exc:
                        logger.debug("Ignoring MSAL account removal error during logout: %s", exc)
            self._last_token = None
            self._cache_store.clear()
            # Created again, with an empty cache, on the next use.
            self._app = None
            self._app_error = None
            logger.info("Cleared Microsoft session and DPAPI token cache.")
