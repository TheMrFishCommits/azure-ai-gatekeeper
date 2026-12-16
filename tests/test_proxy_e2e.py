"""Full end-to-end Windows integration test:
Harness HTTP client -> MultiUserProxyServer (real GetExtendedTcpTable SID auth)
-> UserSessionAgent (real ACL'd Named Pipe + mutual SID check)
-> Mock Azure AI Gateway (JSON + real-time SSE streaming + 401 refresh retry).
"""

from __future__ import annotations

import base64
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
import unittest
import uuid

from azure_ai_gatekeeper.agent import UserSessionAgent
from azure_ai_gatekeeper.config import AppConfig, AuthConfig, HeaderConfig, ProxyConfig
from azure_ai_gatekeeper.msal_auth import TokenResult
from azure_ai_gatekeeper import proxy_service
from azure_ai_gatekeeper.proxy_service import MultiUserProxyServer
from azure_ai_gatekeeper.win_security import (
    SecurityLookupError,
    get_current_process_identity,
    lookup_tcp_client_pid,
)


def _is_low_integrity_sandbox() -> bool:
    try:
        # Probe GetExtendedTcpTable; returns SecurityLookupError("...code 5") in Low Integrity.
        lookup_tcp_client_pid("127.0.0.1", 1, "127.0.0.1", 2)
    except SecurityLookupError as exc:
        return "code 5" in str(exc)
    return False


class _FakeTokenProvider:
    def __init__(self) -> None:
        self.version = 1
        self.calls: list[dict] = []

    def get_status(self) -> dict:
        return {
            "ok": True,
            "signed_in": True,
            "account": "alice@contoso.com",
            "token_expires_in_seconds": 3500,
            "auth_flow": "mock",
        }

    def get_token(
        self,
        *,
        scopes=None,
        force_refresh: bool = False,
        claims_challenge=None,
        allow_interactive=None,
    ) -> TokenResult:
        self.calls.append(
            {
                "force_refresh": force_refresh,
                "claims_challenge": claims_challenge,
            }
        )
        if force_refresh:
            self.version += 1
        return TokenResult(
            access_token=f"entra-jwt-v{self.version}",
            expires_at=int(time.time()) + 3600,
            account_username="alice@contoso.com",
        )

    def login_interactive(self) -> TokenResult:
        return self.get_token()

    def logout(self) -> None:
        pass


class _MockGatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    received_requests: list[dict] = []

    def log_message(self, format, *args) -> None:
        pass

    def _record(self, body: bytes) -> dict:
        rec = {
            "method": self.command,
            "path": self.path,
            "authorization": self.headers.get("Authorization"),
            "apim_key": self.headers.get("Ocp-Apim-Subscription-Key"),
            "api_key": self.headers.get("api-key"),
            "x_api_key": self.headers.get("x-api-key"),
            "body": body.decode("utf-8", errors="replace"),
        }
        self.received_requests.append(rec)
        return rec

    def do_POST(self) -> None:
        cl = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(cl) if cl else b""
        rec = self._record(body)

        if self.path == "/v1/chat/completions":
            payload = json.dumps(
                {
                    "id": "chatcmpl-test",
                    "echo_auth": rec["authorization"],
                    "echo_apim_key": rec["apim_key"],
                    "echo_api_key": rec["api_key"],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if self.path == "/v1/stream":
            # Stream 3 SSE events using HTTP/1.1 chunked transfer encoding
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for chunk_str in (
                'data: {"delta":"Hello "}\n\n',
                'data: {"delta":"world"}\n\n',
                "data: [DONE]\n\n",
            ):
                b = chunk_str.encode("utf-8")
                self.wfile.write(f"{len(b):x}\r\n".encode("ascii") + b + b"\r\n")
                self.wfile.flush()
                time.sleep(0.02)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return

        if self.path == "/v1/needs-refresh":
            if rec["authorization"] == "Bearer entra-jwt-v1":
                err = b'{"error":"expired"}'
                self.send_response(401)
                self.send_header(
                    "WWW-Authenticate",
                    'Bearer error="invalid_token", claims="eyJhY2Nlc3NfdG9rZW4iOnt9fQ=="',
                )
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return
            ok = json.dumps({"refreshed_with": rec["authorization"]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(ok)))
            self.end_headers()
            self.wfile.write(ok)
            return

        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


class TestProxyEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        _MockGatewayHandler.received_requests.clear()
        self.gateway = ThreadingHTTPServer(("127.0.0.1", 0), _MockGatewayHandler)
        self.gw_port = self.gateway.server_address[1]
        self.gw_thread = threading.Thread(target=self.gateway.serve_forever, daemon=True)
        self.gw_thread.start()

        self.pipe_prefix = f"AIGatekeeperE2E_{uuid.uuid4().hex[:8]}"
        self.cfg = AppConfig(
            proxy=ProxyConfig(
                listen_host="127.0.0.1",
                listen_ipv6=True,
                listen_port=0,
                upstream_base_url=f"http://127.0.0.1:{self.gw_port}",
                pipe_prefix=self.pipe_prefix,
            ),
            headers=HeaderConfig(),
            auth=AuthConfig(enable_tray=False),
        )
        self.me = get_current_process_identity()
        self._low_integrity = _is_low_integrity_sandbox()
        self._orig_resolver = proxy_service.resolve_socket_peer_identity
        sddl_override = None
        if self._low_integrity:
            sddl_override = f"D:P(A;;GA;;;SY)(A;;GA;;;{self.me.sid})(A;;GA;;;AC)S:(ML;;NW;;;LW)"
            proxy_service.resolve_socket_peer_identity = lambda _sock: self.me

        self.provider = _FakeTokenProvider()
        self.agent = UserSessionAgent(
            self.cfg,
            token_provider=self.provider,
            sddl_override=sddl_override,
        )
        self.agent.start_background()

        self.proxy = MultiUserProxyServer(self.cfg, allow_http_loopback_upstream=True)
        self.proxy.start()
        self.proxy_port = self.proxy.bound_port

    def tearDown(self) -> None:
        proxy_service.resolve_socket_peer_identity = self._orig_resolver
        self.proxy.stop()
        self.agent.stop()
        self.gateway.shutdown()
        self.gateway.server_close()

    def test_health_and_whoami_never_leak_tokens(self) -> None:
        me = get_current_process_identity()
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=5)
        try:
            conn.request("GET", "/_proxy/health")
            r1 = conn.getresponse()
            self.assertEqual(r1.status, 200)
            h_data = json.loads(r1.read().decode("utf-8"))
            self.assertEqual(h_data["status"], "ok")

            conn.request("GET", "/_proxy/whoami")
            r2 = conn.getresponse()
            self.assertEqual(r2.status, 200)
            raw = r2.read().decode("utf-8")
            self.assertNotIn("entra-jwt", raw)
            who = json.loads(raw)
            self.assertEqual(who["sid"], me.sid)
            self.assertTrue(who["agent"]["connected"])
            self.assertEqual(who["agent"]["account"], "alice@contoso.com")
        finally:
            conn.close()

    def test_openai_and_anthropic_header_remapping_e2e(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=5)
        try:
            # 1. OpenAI harness sends API key in Authorization: Bearer
            conn.request(
                "POST",
                "/v1/chat/completions",
                body=b'{"model":"gpt-4o"}',
                headers={
                    "Authorization": "Bearer apim-openai-key",
                    "Content-Type": "application/json",
                },
            )
            r1 = conn.getresponse()
            self.assertEqual(r1.status, 200)
            d1 = json.loads(r1.read().decode("utf-8"))
            self.assertEqual(d1["echo_auth"], "Bearer entra-jwt-v1")
            self.assertEqual(d1["echo_apim_key"], "apim-openai-key")
            self.assertEqual(d1["echo_api_key"], "apim-openai-key")

            # 2. Anthropic / Claude Code harness sends API key in x-api-key
            conn.request(
                "POST",
                "/v1/chat/completions",
                body=b'{"model":"claude"}',
                headers={
                    "x-api-key": "apim-anthropic-key",
                    "Content-Type": "application/json",
                },
            )
            r2 = conn.getresponse()
            self.assertEqual(r2.status, 200)
            d2 = json.loads(r2.read().decode("utf-8"))
            self.assertEqual(d2["echo_auth"], "Bearer entra-jwt-v1")
            self.assertEqual(d2["echo_apim_key"], "apim-anthropic-key")
            self.assertIsNone(_MockGatewayHandler.received_requests[-1]["x_api_key"])
        finally:
            conn.close()

    def test_sse_streaming_e2e(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=5)
        try:
            conn.request(
                "POST",
                "/v1/stream",
                body=b'{"stream":true}',
                headers={
                    "Authorization": "Bearer apim-stream-key",
                    "Content-Type": "application/json",
                },
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.getheader("Content-Type"), "text/event-stream")
            body = resp.read().decode("utf-8")
            self.assertIn('data: {"delta":"Hello "}\n\n', body)
            self.assertIn('data: {"delta":"world"}\n\n', body)
            self.assertIn("data: [DONE]\n\n", body)
        finally:
            conn.close()

    def test_upstream_401_triggers_force_refresh_with_claims_and_retries(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=5)
        try:
            conn.request(
                "POST",
                "/v1/needs-refresh",
                body=b'{"ping":1}',
                headers={"api-key": "apim-key-refresh"},
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["refreshed_with"], "Bearer entra-jwt-v2")
            self.assertEqual(len(self.provider.calls), 2)
            self.assertTrue(self.provider.calls[1]["force_refresh"])
            # The header carries base64; the agent (and MSAL) get the decoded JSON.
            self.assertEqual(
                self.provider.calls[1]["claims_challenge"],
                '{"access_token":{}}',
            )
        finally:
            conn.close()

    def test_missing_api_key_returns_401(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=5)
        try:
            conn.request("POST", "/v1/chat/completions", body=b"{}")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 401)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["error"]["code"], "missing_api_key")
        finally:
            conn.close()

    def test_agent_stopped_returns_clear_401(self) -> None:
        self.agent.stop()
        conn = http.client.HTTPConnection("127.0.0.1", self.proxy_port, timeout=5)
        try:
            conn.request(
                "POST",
                "/v1/chat/completions",
                body=b"{}",
                headers={"Authorization": "Bearer apim-key"},
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 401)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["error"]["code"], "agent_not_running")
        finally:
            conn.close()


class TestClaimsChallenge(unittest.TestCase):
    def test_claims_challenge_is_decoded_or_dropped(self) -> None:
        extract = proxy_service._extract_claims_challenge
        nbf = {"access_token": {"nbf": {"essential": True, "value": "1700000000"}}}
        standard = base64.b64encode(json.dumps(nbf).encode("utf-8")).decode("ascii")
        urlsafe = base64.urlsafe_b64encode(b'{"access_token":{"acrs":{"values":["c1>?"]}}}')
        cases = {
            # Standard alphabet with padding, as Microsoft Entra ID sends it.
            f'Bearer realm="", error="insufficient_claims", claims="{standard}"': nbf,
            # URL-safe alphabet without padding.
            f'Bearer claims="{urlsafe.decode("ascii").rstrip("=")}"': {
                "access_token": {"acrs": {"values": ["c1>?"]}}
            },
        }
        for header, expected in cases.items():
            with self.subTest(header=header):
                self.assertEqual(json.loads(extract(header) or "null"), expected)
        not_usable = [
            None,
            "",
            'Bearer error="invalid_token"',
            'Bearer claims="not base64!"',
            # Base64, but not of a JSON object.
            f'Bearer claims="{base64.b64encode(b"[1, 2]").decode("ascii")}"',
            f'Bearer claims="{base64.b64encode(b"plain text").decode("ascii")}"',
            f'Bearer claims="{base64.b64encode(bytes([0xFF, 0xFE])).decode("ascii")}"',
            'Bearer claims="' + "A" * 10000 + '"',
        ]
        for header in not_usable:
            with self.subTest(header=header and header[:60]):
                self.assertIsNone(extract(header))


if __name__ == "__main__":
    unittest.main()
