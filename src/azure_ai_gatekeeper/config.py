"""Configuration loading and validation for Azure AI Gatekeeper.

Uses Python 3.11+ stdlib ``tomllib`` so the SYSTEM Windows Service needs
zero third-party runtime dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import os
from pathlib import Path
import tomllib
from typing import Any
from urllib.parse import urlsplit


DEFAULT_PROGRAM_DATA_CONFIG = Path(
    os.environ.get("PROGRAMDATA", r"C:\ProgramData")
) / "AzureAIGatekeeper" / "config.toml"

DEFAULT_USER_CACHE_DIR = Path(
    os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
) / "AzureAIGatekeeper"


@dataclass(frozen=True)
class ProxyConfig:
    listen_host: str = "127.0.0.1"
    listen_ipv6: bool = True
    listen_port: int = 4000
    upstream_base_url: str = ""
    connect_timeout_seconds: float = 30.0
    read_timeout_seconds: float = 600.0
    max_concurrent_requests: int = 256
    # Requests one Windows user may have in progress at once, so that a single
    # user cannot occupy most of ``max_concurrent_requests``.
    max_requests_per_user: int = 16
    # Open connections the service holds in total; further connections are
    # closed as soon as they are accepted.
    max_connections: int = 512
    # Open connections one Windows user may hold at once (bounds what a single
    # user can take from the shared service).
    max_connections_per_user: int = 64
    # Largest request body the service buffers and forwards, in MiB.
    max_request_body_mb: int = 64
    # Seconds a client may stay idle or take to send its request line and headers;
    # also the limit for any single read from or write to the client socket.
    client_timeout_seconds: float = 60.0
    # Seconds a client may take to send a complete request body.
    client_body_timeout_seconds: float = 300.0
    pipe_prefix: str = "AzureAIGatekeeper"
    pipe_wait_timeout_ms: int = 5000
    # Seconds the service waits for a user's agent to answer a token request
    # (long enough for an interactive sign-in, never unbounded).
    token_request_timeout_seconds: float = 180.0
    reject_system_callers: bool = True
    retry_on_upstream_401: bool = True
    # Certificate verification cannot be turned off: ``false`` is refused at
    # start-up. Use ``ca_bundle`` (or the Windows trust store) for a private CA.
    verify_tls: bool = True
    ca_bundle: str = ""
    outbound_proxy: str = ""
    log_level: str = "INFO"


@dataclass(frozen=True)
class HeaderConfig:
    extract_api_key_headers: tuple[str, ...] = (
        "Ocp-Apim-Subscription-Key",
        "api-key",
        "x-api-key",
        "x-goog-api-key",
        "Authorization",
    )
    extract_api_key_query_params: tuple[str, ...] = (
        "subscription-key",
        "api-key",
        "key",
    )
    strip_extracted_query_param: bool = True
    upstream_api_key_headers: tuple[str, ...] = (
        "Ocp-Apim-Subscription-Key",
        "api-key",
    )
    jwt_header_name: str = "Authorization"
    jwt_header_prefix: str = "Bearer "
    require_api_key: bool = True
    strip_client_auth_headers: tuple[str, ...] = (
        "Authorization",
        "Ocp-Apim-Subscription-Key",
        "api-key",
        "x-api-key",
        "x-goog-api-key",
    )


@dataclass(frozen=True)
class AuthConfig:
    tenant_id: str = ""
    client_id: str = ""
    scopes: tuple[str, ...] = ()
    auth_flow: str = "auto"
    auto_interactive_login: bool = True
    token_expiry_buffer_seconds: int = 120
    cache_dir: str = ""
    enable_tray: bool = True
    login_hint: str = ""

    @property
    def authority(self) -> str:
        tenant = self.tenant_id.strip() or "organizations"
        if tenant.startswith("https://"):
            return tenant
        return f"https://login.microsoftonline.com/{tenant}"

    def resolved_cache_path(self) -> Path:
        base = Path(self.cache_dir) if self.cache_dir else DEFAULT_USER_CACHE_DIR
        return base / "msal_token_cache.dpapi"


@dataclass(frozen=True)
class AppConfig:
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    headers: HeaderConfig = field(default_factory=HeaderConfig)
    auth: AuthConfig = field(default_factory=AuthConfig)


class ConfigError(ValueError):
    """Raised when the configuration holds a value the service refuses to run with."""


class ConfigTrustError(PermissionError):
    """Raised when a configuration file could be modified by a less privileged user."""


def find_config_path(
    explicit_path: str | Path | None = None,
    *,
    search_cwd: bool = True,
) -> Path:
    """Locate the config file. ``search_cwd=False`` skips ``.\\config.toml``."""
    if explicit_path:
        return Path(explicit_path)
    env_path = os.environ.get("AZURE_AI_GATEKEEPER_CONFIG")
    if env_path:
        return Path(env_path)
    if search_cwd:
        local_cfg = Path.cwd() / "config.toml"
        if local_cfg.is_file():
            return local_cfg
    return DEFAULT_PROGRAM_DATA_CONFIG


def load_config(path: str | Path | None = None) -> AppConfig:
    cfg_path = find_config_path(path)
    if not cfg_path.is_file():
        raise FileNotFoundError(
            f"Configuration file not found: {cfg_path}. "
            "Copy config.example.toml to config.toml or set AZURE_AI_GATEKEEPER_CONFIG."
        )
    try:
        with cfg_path.open("rb") as f:
            raw = tomllib.load(f)
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{cfg_path} is not valid TOML: {exc}") from None
    except OSError as exc:
        raise ConfigError(f"{cfg_path} could not be read: {exc}") from None
    return parse_config_dict(raw)


def config_trust_problem(path: Path, reader_sid: str) -> str | None:
    """Return why ``path`` cannot be trusted by a process running as ``reader_sid``, or None.

    The file and its folder must be owned by, and writable only by, SYSTEM,
    Administrators or the reading account itself. For the LocalSystem service
    that means administrators only; for a user's agent it means administrators
    and that user, never another standard user.
    """
    from .win_acl import admin_control_problem

    return admin_control_problem(path, extra_trusted_sids=frozenset({reader_sid}))


def load_trusted_config(path: str | Path | None = None) -> AppConfig:
    """Locate, permission-check and load the configuration (fail closed).

    This is what the service, the agent and the CLI use. It refuses a config
    file (or a ``ca_bundle`` it names) that a less privileged user could modify
    or replace, and a service account never picks up a ``config.toml`` from
    its working directory.
    """
    from .win_security import get_current_process_identity

    me = get_current_process_identity()
    cfg_path = find_config_path(path, search_cwd=not me.is_service_account)
    if not cfg_path.is_file():
        raise FileNotFoundError(
            f"Configuration file not found: {cfg_path}. "
            "Copy config.example.toml to config.toml or set AZURE_AI_GATEKEEPER_CONFIG."
        )
    cfg_path = cfg_path.absolute()

    problem = config_trust_problem(cfg_path, me.sid)
    if problem:
        raise ConfigTrustError(
            f"Refusing to use configuration file {cfg_path}: {problem}. "
            "It must be owned by Administrators or SYSTEM, and no other user may be able "
            "to modify it or its folder. Fix the owner and permissions, then start again."
        )

    cfg = load_config(cfg_path)

    if cfg.proxy.ca_bundle:
        bundle = Path(cfg.proxy.ca_bundle).absolute()
        problem = config_trust_problem(bundle, me.sid)
        if problem:
            raise ConfigTrustError(
                f"Refusing to use proxy.ca_bundle {bundle}: {problem}. "
                "It must be owned by Administrators or SYSTEM, and no other user may be "
                "able to modify it or its folder."
            )
    return cfg


def _require_positive(name: str, value: float, upper: float) -> None:
    if not math.isfinite(value) or value <= 0 or value > upper:
        raise ConfigError(f"{name} must be greater than 0 and at most {upper:g}, got {value!r}")


def normalize_listen_host(listen_host: str) -> str:
    """Return the IPv4 loopback address to bind, or raise ``ConfigError``.

    The service identifies callers from loopback connections only, so it never
    listens on any other interface. Only ``127.0.0.1`` (or its synonym
    ``localhost``) is accepted: it is the one IPv4 address the ``Host`` header
    check admits, so a listener on any other 127.x.y.z address could not be used.
    """
    host = listen_host.strip().lower()
    if host in ("127.0.0.1", "localhost"):
        return "127.0.0.1"
    raise ConfigError(
        f"proxy.listen_host must be 127.0.0.1 (or localhost), got {listen_host!r} "
        "(the IPv6 loopback listener is controlled by proxy.listen_ipv6)"
    )


def validate_upstream_url(url: str, *, allow_http_loopback: bool = False) -> None:
    """Require an ``https://`` upstream with no embedded credentials, query or fragment.

    Every forwarded request carries a user's Entra ID token and API key, so a
    plain ``http://`` upstream is refused. ``allow_http_loopback`` exists for
    the test-suite's local mock gateway only; no configuration setting enables it.
    """
    cleaned = url.strip()
    try:
        parts = urlsplit(cleaned)
        _port = parts.port  # raises ValueError for a non-numeric or out-of-range port
        hostname = parts.hostname
        valid = (
            parts.scheme in ("http", "https")
            and bool(parts.netloc)
            and bool(hostname)
            and not any(ch.isspace() or ord(ch) < 0x20 or ch == "\\" for ch in cleaned)
        )
    except ValueError:
        valid = False
        hostname = None
    if not valid or hostname is None:
        raise ConfigError(f"proxy.upstream_base_url must be a valid https:// URL, got {url!r}")
    if parts.username is not None or parts.password is not None:
        raise ConfigError("proxy.upstream_base_url must not contain embedded credentials")
    if parts.query or parts.fragment:
        raise ConfigError("proxy.upstream_base_url must not contain a query string or fragment")
    if parts.scheme != "https":
        loopback = hostname in ("127.0.0.1", "::1", "localhost")
        if not (allow_http_loopback and loopback):
            raise ConfigError(
                "proxy.upstream_base_url must use https:// (plain http:// would send every "
                f"user's Entra ID token and API key unencrypted), got {url!r}"
            )


def validate_service_config(cfg: AppConfig, *, allow_http_loopback_upstream: bool = False) -> None:
    """Refuse settings the multi-user service must not run with (raises ``ConfigError``)."""
    p = cfg.proxy
    normalize_listen_host(p.listen_host)
    if not 0 <= p.listen_port <= 65535:
        raise ConfigError(f"proxy.listen_port must be between 0 and 65535, got {p.listen_port!r}")
    validate_upstream_url(p.upstream_base_url, allow_http_loopback=allow_http_loopback_upstream)
    if not p.verify_tls:
        raise ConfigError(
            "proxy.verify_tls = false is not supported: the service will not send users' "
            "tokens over an unverified connection. If the gateway or an inspecting proxy uses "
            "a private certificate authority, add it to the Windows trust store or set "
            "proxy.ca_bundle."
        )
    if p.outbound_proxy:
        try:
            op = urlsplit(p.outbound_proxy)
            _op_port = op.port
            op_ok = op.scheme in ("http", "https") and bool(op.hostname)
        except ValueError:
            op_ok = False
        if not op_ok:
            raise ConfigError("proxy.outbound_proxy must be an http:// or https:// URL")
    _require_positive("proxy.connect_timeout_seconds", p.connect_timeout_seconds, 600.0)
    _require_positive("proxy.read_timeout_seconds", p.read_timeout_seconds, 86400.0)
    _require_positive("proxy.client_timeout_seconds", p.client_timeout_seconds, 3600.0)
    _require_positive("proxy.client_body_timeout_seconds", p.client_body_timeout_seconds, 3600.0)
    _require_positive(
        "proxy.token_request_timeout_seconds", p.token_request_timeout_seconds, 900.0
    )
    _require_positive("proxy.max_concurrent_requests", p.max_concurrent_requests, 65536)
    _require_positive("proxy.max_requests_per_user", p.max_requests_per_user, 65536)
    _require_positive("proxy.max_connections", p.max_connections, 65536)
    _require_positive("proxy.max_connections_per_user", p.max_connections_per_user, 65536)
    _require_positive("proxy.max_request_body_mb", p.max_request_body_mb, 4096)
    if not 0 <= p.pipe_wait_timeout_ms <= 600_000:
        raise ConfigError("proxy.pipe_wait_timeout_ms must be between 0 and 600000")


class _Table:
    """One ``[table]`` of the configuration file, read with type checks.

    A value of the wrong type is refused with a ``ConfigError`` that names the
    setting, instead of being converted (a quoted ``"false"`` is not ``false``).
    """

    def __init__(self, raw: dict[str, Any], name: str) -> None:
        table = raw.get(name)
        if table is None:
            table = {}
        if not isinstance(table, dict):
            raise ConfigError(f"[{name}] must be a table")
        self._name = name
        self._table = table

    def _wrong(self, key: str, expected: str, value: object) -> ConfigError:
        return ConfigError(
            f"{self._name}.{key} must be {expected}, got {type(value).__name__} {value!r}"
        )

    def text(self, key: str, default: str) -> str:
        value = self._table.get(key, default)
        if not isinstance(value, str):
            raise self._wrong(key, "a string", value)
        return value

    def flag(self, key: str, default: bool) -> bool:
        value = self._table.get(key, default)
        if not isinstance(value, bool):
            raise self._wrong(key, "true or false", value)
        return value

    def integer(self, key: str, default: int) -> int:
        value = self._table.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int):
            raise self._wrong(key, "a whole number", value)
        return value

    def number(self, key: str, default: float) -> float:
        value = self._table.get(key, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise self._wrong(key, "a number", value)
        return float(value)

    def strings(self, key: str, default: tuple[str, ...]) -> tuple[str, ...]:
        value = self._table.get(key)
        if value is None:
            return default
        if isinstance(value, str):
            return (value,)
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise self._wrong(key, "a string or a list of strings", value)
        return tuple(value)


def parse_config_dict(raw: dict[str, Any]) -> AppConfig:
    """Build the configuration from parsed TOML; raises ``ConfigError`` for a wrong type."""
    if not isinstance(raw, dict):
        raise ConfigError("the configuration must be a TOML document of tables")
    p = _Table(raw, "proxy")
    h = _Table(raw, "headers")
    a = _Table(raw, "auth")

    default_p = ProxyConfig()
    default_h = HeaderConfig()
    default_a = AuthConfig()

    proxy_cfg = ProxyConfig(
        listen_host=p.text("listen_host", default_p.listen_host),
        listen_ipv6=p.flag("listen_ipv6", default_p.listen_ipv6),
        listen_port=p.integer("listen_port", default_p.listen_port),
        upstream_base_url=p.text("upstream_base_url", default_p.upstream_base_url).rstrip("/"),
        connect_timeout_seconds=p.number(
            "connect_timeout_seconds", default_p.connect_timeout_seconds
        ),
        read_timeout_seconds=p.number("read_timeout_seconds", default_p.read_timeout_seconds),
        max_concurrent_requests=p.integer(
            "max_concurrent_requests", default_p.max_concurrent_requests
        ),
        max_requests_per_user=p.integer("max_requests_per_user", default_p.max_requests_per_user),
        max_connections=p.integer("max_connections", default_p.max_connections),
        max_connections_per_user=p.integer(
            "max_connections_per_user", default_p.max_connections_per_user
        ),
        max_request_body_mb=p.integer("max_request_body_mb", default_p.max_request_body_mb),
        client_timeout_seconds=p.number(
            "client_timeout_seconds", default_p.client_timeout_seconds
        ),
        client_body_timeout_seconds=p.number(
            "client_body_timeout_seconds", default_p.client_body_timeout_seconds
        ),
        pipe_prefix=p.text("pipe_prefix", default_p.pipe_prefix),
        pipe_wait_timeout_ms=p.integer("pipe_wait_timeout_ms", default_p.pipe_wait_timeout_ms),
        token_request_timeout_seconds=p.number(
            "token_request_timeout_seconds", default_p.token_request_timeout_seconds
        ),
        reject_system_callers=p.flag("reject_system_callers", default_p.reject_system_callers),
        retry_on_upstream_401=p.flag("retry_on_upstream_401", default_p.retry_on_upstream_401),
        verify_tls=p.flag("verify_tls", default_p.verify_tls),
        ca_bundle=p.text("ca_bundle", default_p.ca_bundle),
        outbound_proxy=p.text("outbound_proxy", default_p.outbound_proxy),
        log_level=p.text("log_level", default_p.log_level).upper(),
    )

    header_cfg = HeaderConfig(
        extract_api_key_headers=h.strings(
            "extract_api_key_headers", default_h.extract_api_key_headers
        ),
        extract_api_key_query_params=h.strings(
            "extract_api_key_query_params", default_h.extract_api_key_query_params
        ),
        strip_extracted_query_param=h.flag(
            "strip_extracted_query_param", default_h.strip_extracted_query_param
        ),
        upstream_api_key_headers=h.strings(
            "upstream_api_key_headers", default_h.upstream_api_key_headers
        ),
        jwt_header_name=h.text("jwt_header_name", default_h.jwt_header_name),
        jwt_header_prefix=h.text("jwt_header_prefix", default_h.jwt_header_prefix),
        require_api_key=h.flag("require_api_key", default_h.require_api_key),
        strip_client_auth_headers=h.strings(
            "strip_client_auth_headers", default_h.strip_client_auth_headers
        ),
    )

    auth_cfg = AuthConfig(
        tenant_id=a.text("tenant_id", default_a.tenant_id),
        client_id=a.text("client_id", default_a.client_id),
        scopes=a.strings("scopes", default_a.scopes),
        auth_flow=a.text("auth_flow", default_a.auth_flow).lower(),
        auto_interactive_login=a.flag(
            "auto_interactive_login", default_a.auto_interactive_login
        ),
        token_expiry_buffer_seconds=a.integer(
            "token_expiry_buffer_seconds", default_a.token_expiry_buffer_seconds
        ),
        cache_dir=a.text("cache_dir", default_a.cache_dir),
        enable_tray=a.flag("enable_tray", default_a.enable_tray),
        login_hint=a.text("login_hint", default_a.login_hint),
    )

    return AppConfig(proxy=proxy_cfg, headers=header_cfg, auth=auth_cfg)
