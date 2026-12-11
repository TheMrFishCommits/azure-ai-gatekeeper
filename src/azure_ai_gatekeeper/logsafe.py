"""Keep API keys and tokens out of log output.

Two layers:

* ``safe_request_target`` is used wherever the service logs a request path on
  purpose: it drops the query string, where some SDKs carry the API key.
* ``SecretRedactingFilter`` goes on every log *handler*. Whatever logger a
  record came from (including the standard library's HTTP server and any
  traceback text), it masks query strings, bearer credentials, JWT-shaped
  values and the values of key-carrying headers in the final message.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urlsplit

REDACTED = "<redacted>"

# A query string ("?name=value...") in a URL or request target, up to whitespace or a quote.
_QUERY_RE = re.compile(r"\?[^\s'\"<>=]*=[^\s'\"<>]*")
# "Bearer <credential>" / "Basic <credential>" wherever it appears.
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
# Three base64url segments starting with a JSON object header: a JWT.
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
# "<key header>: value" or "<key header>=value" as it appears in dumps of headers.
_KEY_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|ocp-apim-subscription-key|subscription-key"
    r"|x-api-key|x-goog-api-key|api-key|access_token|refresh_token|id_token|client_secret)"
    r"(['\"]?\s*[:=]\s*['\"]?)((?:(?:bearer|basic|api-key|apikey|token)\s+)?[^\s'\",;&]+)"
)


def safe_request_target(target: str) -> str:
    """Return only the path of a request target (no query string, no fragment)."""
    try:
        path = urlsplit(target).path
    except ValueError:
        path = target.partition("?")[0]
    return path or "/"


def redact(text: str) -> str:
    """Mask anything in ``text`` that looks like an API key, token or query string."""
    text = _JWT_RE.sub(REDACTED, text)
    text = _AUTH_SCHEME_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    text = _KEY_HEADER_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    return _QUERY_RE.sub(f"?{REDACTED}", text)


class SecretRedactingFilter(logging.Filter):
    """Handler-level filter: formats the record early and redacts secrets in it."""

    _formatter = logging.Formatter()

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        record.msg = redact(message)
        record.args = None
        if record.exc_info:
            # Render the traceback now so it can be redacted; handlers then reuse exc_text.
            record.exc_text = redact(self._formatter.formatException(record.exc_info))
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redact(record.stack_info)
        return True


def install_log_protection(handlers: list[logging.Handler] | None = None) -> None:
    """Attach the redacting filter. Idempotent; defaults to the root logger's handlers."""
    targets = handlers if handlers is not None else logging.getLogger().handlers
    for handler in targets:
        if not any(isinstance(f, SecretRedactingFilter) for f in handler.filters):
            handler.addFilter(SecretRedactingFilter())
