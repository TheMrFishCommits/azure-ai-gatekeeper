"""Configuration loading and validation for Azure AI Gatekeeper.

Uses Python 3.11+ stdlib ``tomllib`` so the SYSTEM Windows Service needs
zero third-party runtime dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import tomllib
from typing import Any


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
    pipe_prefix: str = "AzureAIGatekeeper"
    pipe_wait_timeout_ms: int = 5000
    token_request_timeout_seconds: float = 180.0
    reject_system_callers: bool = True
    retry_on_upstream_401: bool = True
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


def _as_tuple(value: Any, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    if isinstance(value, str):
        return (value,)
    return tuple(str(v) for v in value)


def find_config_path(explicit_path: str | Path | None = None) -> Path:
    if explicit_path:
        return Path(explicit_path)
    env_path = os.environ.get("AZURE_AI_GATEKEEPER_CONFIG")
    if env_path:
        return Path(env_path)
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
    with cfg_path.open("rb") as f:
        raw = tomllib.load(f)
    return parse_config_dict(raw)


def parse_config_dict(raw: dict[str, Any]) -> AppConfig:
    p = raw.get("proxy", {}) or {}
    h = raw.get("headers", {}) or {}
    a = raw.get("auth", {}) or {}

    default_p = ProxyConfig()
    default_h = HeaderConfig()
    default_a = AuthConfig()

    proxy_cfg = ProxyConfig(
        listen_host=str(p.get("listen_host", default_p.listen_host)),
        listen_ipv6=bool(p.get("listen_ipv6", default_p.listen_ipv6)),
        listen_port=int(p.get("listen_port", default_p.listen_port)),
        upstream_base_url=str(p.get("upstream_base_url", default_p.upstream_base_url)).rstrip("/"),
        connect_timeout_seconds=float(
            p.get("connect_timeout_seconds", default_p.connect_timeout_seconds)
        ),
        read_timeout_seconds=float(
            p.get("read_timeout_seconds", default_p.read_timeout_seconds)
        ),
        max_concurrent_requests=int(
            p.get("max_concurrent_requests", default_p.max_concurrent_requests)
        ),
        pipe_prefix=str(p.get("pipe_prefix", default_p.pipe_prefix)),
        pipe_wait_timeout_ms=int(
            p.get("pipe_wait_timeout_ms", default_p.pipe_wait_timeout_ms)
        ),
        token_request_timeout_seconds=float(
            p.get("token_request_timeout_seconds", default_p.token_request_timeout_seconds)
        ),
        reject_system_callers=bool(
            p.get("reject_system_callers", default_p.reject_system_callers)
        ),
        retry_on_upstream_401=bool(
            p.get("retry_on_upstream_401", default_p.retry_on_upstream_401)
        ),
        verify_tls=bool(p.get("verify_tls", default_p.verify_tls)),
        ca_bundle=str(p.get("ca_bundle", default_p.ca_bundle)),
        outbound_proxy=str(p.get("outbound_proxy", default_p.outbound_proxy)),
        log_level=str(p.get("log_level", default_p.log_level)).upper(),
    )

    header_cfg = HeaderConfig(
        extract_api_key_headers=_as_tuple(
            h.get("extract_api_key_headers"), default_h.extract_api_key_headers
        ),
        extract_api_key_query_params=_as_tuple(
            h.get("extract_api_key_query_params"), default_h.extract_api_key_query_params
        ),
        strip_extracted_query_param=bool(
            h.get("strip_extracted_query_param", default_h.strip_extracted_query_param)
        ),
        upstream_api_key_headers=_as_tuple(
            h.get("upstream_api_key_headers"), default_h.upstream_api_key_headers
        ),
        jwt_header_name=str(h.get("jwt_header_name", default_h.jwt_header_name)),
        jwt_header_prefix=str(h.get("jwt_header_prefix", default_h.jwt_header_prefix)),
        require_api_key=bool(h.get("require_api_key", default_h.require_api_key)),
        strip_client_auth_headers=_as_tuple(
            h.get("strip_client_auth_headers"), default_h.strip_client_auth_headers
        ),
    )

    auth_cfg = AuthConfig(
        tenant_id=str(a.get("tenant_id", default_a.tenant_id)),
        client_id=str(a.get("client_id", default_a.client_id)),
        scopes=_as_tuple(a.get("scopes"), default_a.scopes),
        auth_flow=str(a.get("auth_flow", default_a.auth_flow)).lower(),
        auto_interactive_login=bool(
            a.get("auto_interactive_login", default_a.auto_interactive_login)
        ),
        token_expiry_buffer_seconds=int(
            a.get("token_expiry_buffer_seconds", default_a.token_expiry_buffer_seconds)
        ),
        cache_dir=str(a.get("cache_dir", default_a.cache_dir)),
        enable_tray=bool(a.get("enable_tray", default_a.enable_tray)),
        login_hint=str(a.get("login_hint", default_a.login_hint)),
    )

    return AppConfig(proxy=proxy_cfg, headers=header_cfg, auth=auth_cfg)
