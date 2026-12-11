"""Live Windows tests for mutually-authenticated Named Pipe IPC."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
import threading
import time
import unittest
from unittest import mock
import uuid

from azure_ai_gatekeeper import pipe_ipc
from azure_ai_gatekeeper.pipe_ipc import (
    PipeNotAvailableError,
    UserNamedPipeServer,
    call_user_agent_pipe,
)
from azure_ai_gatekeeper.win_security import (
    ERROR_ACCESS_DENIED,
    SYSTEM_SID,
    ProcessIdentity,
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

    def test_more_callers_than_instances_all_get_an_answer(self) -> None:
        # Every instance is busy most of the time. Callers must wait for a free one;
        # none may be told the agent is not running.
        for delay in (0.0, 0.003):
            with self.subTest(delay=delay):
                def handler(req, _client, delay=delay):
                    if delay:
                        time.sleep(delay)
                    return {"ok": True, "id": req["id"]}

                srv = UserNamedPipeServer(
                    self.prefix, handler, max_instances=2, sddl_override=self.sddl
                )
                srv.start_background()
                try:
                    def _call(i: int) -> int:
                        r = call_user_agent_pipe(
                            self.prefix,
                            self.me.sid,
                            {"action": "ping", "id": i},
                            wait_timeout_ms=30000,
                        )
                        return int(r["id"])

                    with ThreadPoolExecutor(max_workers=16) as ex:
                        results = list(ex.map(_call, range(200)))
                    self.assertEqual(sorted(results), list(range(200)))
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


class TestUninspectableClient(unittest.TestCase):
    """A full pipe exchange in which the agent cannot open its client's process.

    That is the position of a standard user's agent facing the SYSTEM service. The
    lookup failure is simulated on the agent's worker threads only, so the client
    side of the same exchange still verifies the server as usual.
    """

    def setUp(self) -> None:
        self.prefix = f"AIGatekeeperTest_{uuid.uuid4().hex[:8]}"
        self.me = get_current_process_identity()
        if _optional_sandbox_sddl(self.me.sid) is not None:
            self.skipTest("needs the built-in pipe access list (not usable in a Low-Integrity sandbox)")
        self.handled: list[ProcessIdentity] = []
        real_lookup = pipe_ipc.get_process_identity

        def _denied_on_the_agent_side(pid: int) -> ProcessIdentity:
            if threading.current_thread().name.startswith("pipe-worker"):
                raise SecurityLookupError("OpenProcess failed", win32_error=ERROR_ACCESS_DENIED)
            return real_lookup(pid)

        patcher = mock.patch.object(pipe_ipc, "get_process_identity", _denied_on_the_agent_side)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _exchange(self, session_id: int) -> dict:
        def handler(req, client):
            self.handled.append(client)
            return {"ok": True, "echo": req.get("action")}

        srv = UserNamedPipeServer(self.prefix, handler)
        with mock.patch.object(pipe_ipc, "get_pipe_client_session_id", return_value=session_id):
            srv.start_background()
            try:
                return call_user_agent_pipe(
                    self.prefix, self.me.sid, {"action": "get_token"}, io_timeout_seconds=10
                )
            finally:
                srv.stop()

    def test_client_outside_session_zero_never_reaches_the_handler(self) -> None:
        with self.assertRaises((EOFError, OSError)):
            self._exchange(session_id=3)
        self.assertEqual(self.handled, [])

    def test_client_in_session_zero_is_handled_as_system(self) -> None:
        resp = self._exchange(session_id=0)
        self.assertEqual(resp, {"ok": True, "echo": "get_token"})
        self.assertEqual(len(self.handled), 1)
        client = self.handled[0]
        self.assertEqual(client.sid, SYSTEM_SID)
        self.assertEqual(client.session_id, 0)
        self.assertEqual(client.pid, os.getpid())


if __name__ == "__main__":
    unittest.main()
