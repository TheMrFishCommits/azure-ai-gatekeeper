"""Harness-agnostic API key extraction and Azure AI Gateway header remapping.

Supports:
- OpenAI SDK / Codex / Cline / Roo Code / OpenCode / Aider (``Authorization: Bearer <key>``)
- Anthropic SDK / Claude Code (``x-api-key: <key>`` or ``Authorization: Bearer <key>``)
- Azure OpenAI SDK (``api-key: <key>``)
- Azure APIM (``Ocp-Apim-Subscription-Key: <key>``)
- Google Gemini SDK (``x-goog-api-key: <key>`` or ``?key=<key>``)
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .config import HeaderConfig


HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


class MissingApiKeyError(ValueError):
    """Raised when the harness did not supply an API key and one is required."""


@dataclass(frozen=True)
class RemappedRequest:
    target_path_and_query: str
    headers: list[tuple[str, str]]
    extracted_from: str | None


def _strip_auth_scheme(header_name: str, value: str) -> str:
    v = value.strip()
    if header_name.lower() == "authorization":
        parts = v.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in ("bearer", "api-key", "apikey", "token"):
            return parts[1].strip()
    return v


def extract_api_key(
    headers: Iterable[tuple[str, str]],
    path_and_query: str,
    cfg: HeaderConfig,
) -> tuple[str | None, str | None, str]:
    """Extract the harness API key from headers or query parameters.

    Returns ``(api_key, source_description, updated_path_and_query)``.
    """
    by_lower: dict[str, str] = {}
    for k, v in headers:
        kl = k.lower()
        if kl not in by_lower and v.strip():
            by_lower[kl] = v.strip()

    for candidate in cfg.extract_api_key_headers:
        raw = by_lower.get(candidate.lower())
        if raw:
            key = _strip_auth_scheme(candidate, raw)
            if key:
                return key, f"header:{candidate}", path_and_query

    parts = urlsplit(path_and_query)
    if parts.query and cfg.extract_api_key_query_params:
        want = {p.lower() for p in cfg.extract_api_key_query_params}
        qsl = parse_qsl(parts.query, keep_blank_values=True)
        found_key: str | None = None
        found_param: str | None = None
        new_qsl: list[tuple[str, str]] = []
        for k, v in qsl:
            if found_key is None and k.lower() in want and v.strip():
                found_key = v.strip()
                found_param = k
                if cfg.strip_extracted_query_param:
                    continue
            new_qsl.append((k, v))
        if found_key is not None:
            new_query = urlencode(new_qsl, doseq=True)
            rebuilt = urlunsplit(("", "", parts.path, new_query, ""))
            return found_key, f"query:{found_param}", rebuilt

    return None, None, path_and_query


def build_upstream_headers(
    incoming_headers: Iterable[tuple[str, str]],
    path_and_query: str,
    jwt_token: str,
    upstream_host_header: str,
    cfg: HeaderConfig,
) -> RemappedRequest:
    """Build sanitized upstream headers with the harness API key + user Entra ID JWT."""
    incoming_list = list(incoming_headers)
    api_key, source, updated_path = extract_api_key(incoming_list, path_and_query, cfg)

    if not api_key and cfg.require_api_key:
        raise MissingApiKeyError(
            "No API key was provided by the client harness. Configure an API key "
            "in your harness (Authorization, x-api-key, api-key, or Ocp-Apim-Subscription-Key)."
        )

    dynamic_hop = set(HOP_BY_HOP_HEADERS)
    for k, v in incoming_list:
        if k.lower() == "connection":
            for token in v.split(","):
                t = token.strip().lower()
                if t:
                    dynamic_hop.add(t)

    strip_lower = {h.lower() for h in cfg.strip_client_auth_headers}
    strip_lower.add(cfg.jwt_header_name.lower())
    for h in cfg.upstream_api_key_headers:
        strip_lower.add(h.lower())
    strip_lower.add("host")

    out: list[tuple[str, str]] = [("Host", upstream_host_header)]
    for k, v in incoming_list:
        kl = k.lower()
        if kl in dynamic_hop or kl in strip_lower:
            continue
        out.append((k, v))

    out.append((cfg.jwt_header_name, f"{cfg.jwt_header_prefix}{jwt_token}"))

    if api_key:
        for target_header in cfg.upstream_api_key_headers:
            out.append((target_header, api_key))

    return RemappedRequest(
        target_path_and_query=updated_path,
        headers=out,
        extracted_from=source,
    )
