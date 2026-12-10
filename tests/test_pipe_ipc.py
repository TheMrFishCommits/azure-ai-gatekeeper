"""Live Windows tests for mutually-authenticated Named Pipe IPC."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
import unittest
import uuid

from azure_ai_gatekeeper.pipe_ipc import (
    PipeNotAvailableError,
    UserNamedPipeServer,
    call_user_agent_pipe,
)
from azure_ai_gatekeeper.win_security import (
    SecurityLookupError,
    get_current_process_identity,
    lookup_tcp_client_pid,
)


def _optional_sandbox_sddl(user_sid: str) -> str | None:
    """Use strict production SDDL on normal Windows sessions; only relax in Low-Integrity sandboxes."""
    try:
        lookup_tcp_client_pid("127.0.0.1", 1, "127.0.0.1", 2)
    except SecurityLookupError as exc:
        if "code 5" in str(exc):
            return f"D:P(A;;GA;;;SY)(A;;GA;;;{user_sid})(A;;GA;;;AC)S:(ML;;NW;;;LW)"
    return None


class TestPipeIPC(unittest.TestCase):
    def setUp(self) -> None:
        self.prefix = f"AIGatekeeperTest_{uuid.uuid4().hex[:8]}"
        self.me = get_current_process_identity()
        self.sddl = _optional_sandbox_sddl(self.me.sid)

    def test_roundtrip_and_large_jwt_payload(self) -> None:
        big_jwt = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9." + ("A" * 16384) + ".sig"

        def handler(req, client):
            self.assertEqual(client.sid, self.me.sid)
            self.assertEqual(client.pid, os.getpid())
            return {"ok": True, "echo": req.get("action"), "access_token": big_jwt}

        srv = UserNamedPipeServer(self.prefix, handler, sddl_override=self.sddl)
        srv.start_background()
        try:
            resp = call_user_agent_pipe(self.prefix, self.me.sid, {"action": "get_token"})
            self.assertTrue(resp["ok"])
            self.assertEqual(resp["echo"], "get_token")
            self.assertEqual(resp["access_token"], big_jwt)
        finally:
            srv.stop()

    def test_concurrent_calls(self) -> None:
        def handler(req, _client):
            return {"ok": True, "id": req["id"]}

        srv = UserNamedPipeServer(self.prefix, handler, max_instances=8, sddl_override=self.sddl)
        srv.start_background()
        try:
            def _call(i: int) -> int:
                r = call_user_agent_pipe(self.prefix, self.me.sid, {"action": "ping", "id": i})
                self.assertTrue(r["ok"])
                return int(r["id"])

            with ThreadPoolExecutor(max_workers=8) as ex:
                results = list(ex.map(_call, range(24)))
            self.assertEqual(sorted(results), list(range(24)))
        finally:
            srv.stop()

    def test_duplicate_first_instance_blocked(self) -> None:
        srv1 = UserNamedPipeServer(self.prefix, lambda req, c: {"ok": True})
        srv1.start_background()
        try:
            srv2 = UserNamedPipeServer(self.prefix, lambda req, c: {"ok": True})
            with self.assertRaises(OSError):
                srv2.start_background()
        finally:
            srv1.stop()

    def test_missing_pipe_raises_not_available(self) -> None:
        with self.assertRaises(PipeNotAvailableError):
            call_user_agent_pipe(self.prefix, self.me.sid, {"action": "status"}, wait_timeout_ms=200)


if __name__ == "__main__":
    unittest.main()
