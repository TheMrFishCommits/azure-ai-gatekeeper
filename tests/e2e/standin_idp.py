"""Stand-in Microsoft Entra ID sign-in service for the end-to-end job (CI only).

Answers the requests MSAL Python makes for a device code sign-in against an
authority of the form ``https://<host>/<tenant>``: OpenID Connect discovery,
instance metadata, the device authorization endpoint and the token endpoint
(device code and refresh token grants). Every device code is approved without
anyone signing in: the first poll is answered ``authorization_pending``, the
next one with tokens for a new made-up identity (``gk-e2e-signin-<n>``), so
each sign-in gets an identity of its own. Tokens are JWTs signed with a key
that exists in this process only; they mean nothing anywhere else.

The job points ``<host>`` at the loopback addresses (hosts file) and serves a
certificate from the job's own certificate authority. The process listens on
127.0.0.1 and ::1 and never anywhere else.

Two files are written:

* ``--events``  one JSON object per request: endpoint, grant type, the claims
  the client sent, the identity, and SHA-256 fingerprints of the tokens it
  issued or was shown. No token, code or key is written here.
* ``--secrets`` the tokens, refresh tokens and device codes it issued, so that
  the job can check that none of them appears in any log. The job keeps this
  file in an administrators-only folder and never prints or uploads it.

``--control`` names a JSON file the job may write (administrators only) to
change what the stand-in does from the next request on; it is read at every
request, and a missing file means the defaults:

* ``token_lifetime_seconds`` (3600) lifetime of the access tokens it issues;
* ``refuse_refresh_tokens_issued_before`` (0) answer a refresh token grant with
  ``invalid_grant`` if the refresh token was issued before this time (seconds since
  1970), as Entra ID does for refresh tokens revoked at that time;
* ``hold_device_codes`` (false) device codes issued while this is true are never
  approved: every poll is ``authorization_pending`` until the code expires
  (nobody completes that sign-in), then ``expired_token``;
* ``device_code_lifetime_seconds`` (900) lifetime of the device codes it issues;
* ``reuse_identity`` ("") the user name of an identity it issued before: the next
  device code it approves signs in that identity again (the same person signing
  in once more) instead of a new one.

Usage: python -I standin_idp.py --host-name login.microsoftonline.us --port 443
           --cert idp.pem --key idp.key --tenant <guid> --client-id <guid>
           --scope api://<guid>/AI.Access --events idp-events.jsonl --secrets idp-secrets.jsonl
           [--control idp-control.json]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import ssl
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit
import uuid

_TOKEN_LIFETIME_SECONDS = 3600
_DEVICE_CODE_LIFETIME_SECONDS = 900
_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
_RESERVED_SCOPES = frozenset({"openid", "profile", "offline_access"})


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def fingerprint(value: str) -> str:
    """SHA-256 of a token, as the job and the stand-in gateway compute it."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class _State:
    def __init__(self, args: argparse.Namespace) -> None:
        self.lock = threading.Lock()
        self.host = args.host_name
        self.tenant = args.tenant
        self.client_id = args.client_id
        self.api_scope = args.scope
        self.audience = args.scope.rsplit("/", 1)[0]
        self.events_path = Path(args.events)
        self.secrets_path = Path(args.secrets)
        self.control_path = Path(args.control) if args.control else None
        self.signing_key = secrets.token_bytes(32)
        self.device_codes: dict[str, dict[str, Any]] = {}
        self.refresh_tokens: dict[str, tuple[dict[str, str], float]] = {}
        self.identities = 0
        self.identities_by_username: dict[str, dict[str, str]] = {}

    def control(self) -> dict[str, Any]:
        """The current control settings (defaults for a missing or unreadable file)."""
        settings: dict[str, Any] = {
            "token_lifetime_seconds": _TOKEN_LIFETIME_SECONDS,
            "refuse_refresh_tokens_issued_before": 0,
            "hold_device_codes": False,
            "device_code_lifetime_seconds": _DEVICE_CODE_LIFETIME_SECONDS,
            "reuse_identity": "",
        }
        if self.control_path is None:
            return settings
        try:
            loaded = json.loads(self.control_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return settings
        if isinstance(loaded, dict):
            for key in settings:
                if key in loaded:
                    settings[key] = loaded[key]
        return settings

    @property
    def authority(self) -> str:
        return f"https://{self.host}/{self.tenant}"

    @property
    def issuer(self) -> str:
        return f"{self.authority}/v2.0"

    def new_identity(self, reuse: str = "") -> dict[str, str]:
        """A new made-up identity, or the earlier one named by ``reuse`` (caller holds the lock)."""
        if reuse and reuse in self.identities_by_username:
            return self.identities_by_username[reuse]
        self.identities += 1
        n = self.identities
        identity = {
            "oid": str(uuid.uuid4()),
            "sub": _b64url(secrets.token_bytes(24)),
            "username": f"gk-e2e-signin-{n}@e2e.invalid",
            "name": f"E2E sign-in {n}",
        }
        self.identities_by_username[identity["username"]] = identity
        return identity

    def jwt(self, claims: dict[str, Any]) -> str:
        header = {"alg": "HS256", "typ": "JWT", "kid": "gk-e2e-standin"}
        signing_input = (
            _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
            + "."
            + _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        )
        signature = hmac.new(self.signing_key, signing_input.encode("ascii"), hashlib.sha256)
        return signing_input + "." + _b64url(signature.digest())

    def record(
        self, event: dict[str, Any], secret_values: list[tuple[str, str]] | None = None
    ) -> None:
        event["time"] = time.time()
        with self.lock:
            with self.events_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, sort_keys=True) + "\n")
            if secret_values:
                with self.secrets_path.open("a", encoding="utf-8") as handle:
                    for kind, value in secret_values:
                        handle.write(json.dumps({"kind": kind, "value": value}) + "\n")

    def issue(
        self, identity: dict[str, str], granted_scope: str, lifetime: int = _TOKEN_LIFETIME_SECONDS
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Token response and the (secret-free) part of the event that describes it."""
        now = int(time.time())
        common = {
            "iss": self.issuer,
            "iat": now,
            "nbf": now,
            "exp": now + lifetime,
            "sub": identity["sub"],
            "oid": identity["oid"],
            "tid": self.tenant,
            "preferred_username": identity["username"],
            "name": identity["name"],
            "ver": "2.0",
        }
        access_token = self.jwt(
            dict(
                common,
                aud=self.audience,
                azp=self.client_id,
                scp=granted_scope.rsplit("/", 1)[-1],
                uti=_b64url(secrets.token_bytes(16)),
            )
        )
        id_token = self.jwt(dict(common, aud=self.client_id))
        refresh_token = "0.E2E." + _b64url(secrets.token_bytes(48))
        self.refresh_tokens[refresh_token] = (identity, time.time())
        response = {
            "token_type": "Bearer",
            "scope": granted_scope,
            "expires_in": lifetime,
            "ext_expires_in": lifetime,
            "access_token": access_token,
            "refresh_token": refresh_token,
            "id_token": id_token,
            "client_info": _b64url(
                json.dumps({"uid": identity["oid"], "utid": self.tenant}).encode("utf-8")
            ),
        }
        described = {
            "username": identity["username"],
            "oid": identity["oid"],
            "expires_in": lifetime,
            "access_token_exp": now + lifetime,
            "access_token_sha256": fingerprint(access_token),
            "refresh_token_sha256": fingerprint(refresh_token),
            "id_token_sha256": fingerprint(id_token),
            "_secrets": [
                ("access_token", access_token),
                ("refresh_token", refresh_token),
                ("id_token", id_token),
            ],
        }
        return response, described


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    state: _State

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status: int, error: str, description: str, event: dict[str, Any]) -> None:
        event.update(status=status, error=error)
        self.state.record(event)
        self._send_json(
            status,
            {"error": error, "error_description": f"Stand-in identity provider: {description}"},
        )

    def _form(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8") if length else ""
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def do_GET(self) -> None:
        st = self.state
        path = urlsplit(self.path).path
        event: dict[str, Any] = {"method": "GET", "path": path}
        if path == f"/{st.tenant}/v2.0/.well-known/openid-configuration":
            event.update(endpoint="openid-configuration", status=200)
            st.record(event)
            base = f"{st.authority}/oauth2/v2.0"
            self._send_json(
                200,
                {
                    "issuer": st.issuer,
                    "authorization_endpoint": f"{base}/authorize",
                    "token_endpoint": f"{base}/token",
                    "device_authorization_endpoint": f"{base}/devicecode",
                    "jwks_uri": f"https://{st.host}/{st.tenant}/discovery/v2.0/keys",
                    "response_types_supported": ["code", "id_token", "code id_token"],
                    "subject_types_supported": ["pairwise"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                    "scopes_supported": ["openid", "profile", "email", "offline_access"],
                    "tenant_region_scope": None,
                    "cloud_instance_name": st.host.split(".", 1)[-1],
                },
            )
            return
        if path == "/common/discovery/instance":
            event.update(endpoint="instance-discovery", status=200)
            st.record(event)
            self._send_json(
                200,
                {
                    "tenant_discovery_endpoint": f"https://{st.host}/common/v2.0/.well-known/openid-configuration",
                    "api-version": "1.1",
                    "metadata": [
                        {
                            "preferred_network": st.host,
                            "preferred_cache": st.host,
                            "aliases": [st.host],
                        }
                    ],
                },
            )
            return
        if path.endswith("/.well-known/openid-configuration"):
            self._error(400, "invalid_tenant", "unknown tenant", dict(event, endpoint="openid-configuration"))
            return
        self._error(404, "not_found", "unknown endpoint", dict(event, endpoint="unknown"))

    def do_POST(self) -> None:
        st = self.state
        path = urlsplit(self.path).path
        form = self._form()
        event: dict[str, Any] = {
            "method": "POST",
            "path": path,
            "client_id_ok": form.get("client_id") == st.client_id,
        }
        if path == f"/{st.tenant}/oauth2/v2.0/devicecode":
            event["endpoint"] = "devicecode"
            self._device_authorization(form, event)
            return
        if path == f"/{st.tenant}/oauth2/v2.0/token":
            event["endpoint"] = "token"
            self._token(form, event)
            return
        self._error(404, "not_found", "unknown endpoint", dict(event, endpoint="unknown"))

    def _device_authorization(self, form: dict[str, str], event: dict[str, Any]) -> None:
        st = self.state
        scopes = form.get("scope", "").split()
        event["scope"] = scopes
        if not event["client_id_ok"]:
            self._error(400, "invalid_client", "unknown client_id", event)
            return
        if st.api_scope not in scopes:
            self._error(400, "invalid_scope", "the API scope was not requested", event)
            return
        control = st.control()
        lifetime = int(control["device_code_lifetime_seconds"])
        held = bool(control["hold_device_codes"])
        device_code = _b64url(secrets.token_bytes(32))
        user_code = "GK" + secrets.token_hex(4).upper()
        with st.lock:
            st.device_codes[device_code] = {
                "user_code": user_code,
                "polls": 0,
                "expires_at": time.time() + lifetime,
                "scopes": scopes,
                "redeemed": False,
                "held": held,
            }
        event.update(status=200, user_code=user_code, held=held, expires_in=lifetime)
        st.record(event, [("device_code", device_code)])
        verification_uri = f"https://{st.host}/{st.tenant}/e2e-device"
        self._send_json(
            200,
            {
                "device_code": device_code,
                "user_code": user_code,
                "verification_uri": verification_uri,
                "expires_in": lifetime,
                "interval": 1,
                "message": (
                    f"To sign in, use a web browser to open the page {verification_uri} and "
                    f"enter the code {user_code} to authenticate. (Stand-in identity provider "
                    "of the end-to-end test: approved automatically.)"
                ),
            },
        )

    def _granted_scope(self, scopes: list[str]) -> str:
        return " ".join(s for s in scopes if s not in _RESERVED_SCOPES)

    def _token(self, form: dict[str, str], event: dict[str, Any]) -> None:
        st = self.state
        grant = form.get("grant_type", "")
        event["grant_type"] = grant
        event["scope"] = form.get("scope", "").split()
        if not event["client_id_ok"]:
            self._error(400, "invalid_client", "unknown client_id", event)
            return
        if "claims" in form:
            # OpenID Connect Core 5.5: the claims parameter is a JSON object.
            try:
                claims = json.loads(form["claims"])
            except ValueError:
                claims = None
            if not isinstance(claims, dict):
                event["claims_invalid"] = True
                self._error(400, "invalid_request", "the claims parameter is not a JSON object", event)
                return
            event["claims"] = claims

        control = st.control()
        lifetime = int(control["token_lifetime_seconds"])
        if grant == _DEVICE_GRANT:
            device_code = form.get("device_code", "")
            with st.lock:
                flow = st.device_codes.get(device_code)
                if flow is not None:
                    flow["polls"] += 1
                    polls = flow["polls"]
            if flow is None or flow["redeemed"]:
                self._error(400, "invalid_grant", "unknown or used device code", event)
                return
            event["user_code"] = flow["user_code"]
            if time.time() > flow["expires_at"]:
                # RFC 8628, 3.5: the device code has expired.
                self._error(400, "expired_token", "the device code has expired", event)
                return
            if polls == 1 or flow["held"]:
                # The user has not finished signing in yet at the first poll; a held
                # code is never completed.
                self._error(400, "authorization_pending", "waiting for the user", event)
                return
            with st.lock:
                flow["redeemed"] = True
                identity = st.new_identity(str(control["reuse_identity"] or ""))
                response, described = st.issue(
                    identity, self._granted_scope(flow["scopes"]), lifetime
                )
        elif grant == "refresh_token":
            presented = form.get("refresh_token", "")
            event["presented_refresh_token_sha256"] = fingerprint(presented)
            with st.lock:
                entry = st.refresh_tokens.get(presented)
                refused = entry is not None and entry[1] < float(
                    control["refuse_refresh_tokens_issued_before"] or 0
                )
                if entry is not None and not refused:
                    response, described = st.issue(
                        entry[0], self._granted_scope(event["scope"]), lifetime
                    )
            if entry is None:
                self._error(400, "invalid_grant", "unknown refresh token", event)
                return
            if refused:
                event.update(username=entry[0]["username"], refused_by_control=True)
                self._error(
                    400,
                    "invalid_grant",
                    "the refresh token is no longer accepted; sign in again",
                    event,
                )
                return
        else:
            self._error(400, "unsupported_grant_type", f"grant type {grant!r}", event)
            return

        secret_values = described.pop("_secrets")
        event.update(described)
        event["status"] = 200
        st.record(event, secret_values)
        self._send_json(200, response)


class _V6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host-name", required=True)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--events", required=True)
    parser.add_argument("--secrets", required=True)
    parser.add_argument("--control", default="")
    args = parser.parse_args()

    _Handler.state = _State(args)
    _Handler.state.events_path.touch()
    _Handler.state.secrets_path.touch()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=args.cert, keyfile=args.key)

    servers: list[ThreadingHTTPServer] = [ThreadingHTTPServer(("127.0.0.1", args.port), _Handler)]
    servers.append(_V6Server(("::1", args.port), _Handler))
    threads = []
    for server in servers:
        server.daemon_threads = True
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
