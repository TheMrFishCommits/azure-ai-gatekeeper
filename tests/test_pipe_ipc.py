"""Live Windows tests for mutually-authenticated Named Pipe IPC."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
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


class TestAcceptLoopResilience(unittest.TestCase):
    """The accept loop under failures that are injected at exact points.

    ``ConnectNamedPipe`` is wrapped (and restored afterwards), so each test decides
    what the loop sees and when, instead of depending on timing.
    """

    ERROR_NO_SYSTEM_RESOURCES = 1450

    def setUp(self) -> None:
        self.prefix = f"AIGatekeeperTest_{uuid.uuid4().hex[:8]}"
        self.me = get_current_process_identity()
        self.sddl = _optional_sandbox_sddl(self.me.sid)

    def _server(self, prefix: str | None = None, **kwargs) -> UserNamedPipeServer:
        return UserNamedPipeServer(
            prefix or self.prefix,
            lambda req, _client: {"ok": True, "id": req.get("id")},
            sddl_override=self.sddl,
            **kwargs,
        )

    @staticmethod
    def _pipe_name_exists(name: str) -> bool:
        """True while the pipe has at least one instance (takes no connection)."""
        if pipe_ipc._kernel32.WaitNamedPipeW(name, 1):
            return True
        return ctypes.get_last_error() != pipe_ipc.ERROR_FILE_NOT_FOUND

    def _run_with_failing_connects(self, errors: list[int]) -> tuple[list[float], list[str]]:
        """Fail the first ``len(errors)`` ConnectNamedPipe calls, then let the server work.

        Returns the times of the failed calls and the warnings logged. Asserts that
        the pipe name existed throughout and that a call is answered afterwards.
        """
        pending = list(errors)
        failed_at: list[float] = []
        recovered = threading.Event()
        real_connect = pipe_ipc._kernel32.ConnectNamedPipe

        def failing_connect(handle, overlapped):
            if pending:
                failed_at.append(time.monotonic())
                ctypes.set_last_error(pending.pop(0))
                return 0
            recovered.set()
            return real_connect(handle, overlapped)

        srv = self._server()
        name_missing = 0
        with (
            mock.patch.object(pipe_ipc._kernel32, "ConnectNamedPipe", failing_connect),
            self.assertLogs(pipe_ipc.logger, level="WARNING") as logs,
        ):
            srv.start_background()
            try:
                deadline = time.monotonic() + 10
                while not recovered.is_set() and time.monotonic() < deadline:
                    if not self._pipe_name_exists(srv.pipe_name):
                        name_missing += 1
                self.assertTrue(recovered.is_set(), "the accept loop never listened again")
                self.assertEqual(name_missing, 0, "the pipe name was absent while recovering")
                resp = call_user_agent_pipe(self.prefix, self.me.sid, {"action": "ping", "id": 7})
                self.assertEqual(resp, {"ok": True, "id": 7})
            finally:
                srv.stop()
        # The probe itself must be able to tell: the name is gone once the server is.
        self.assertFalse(self._pipe_name_exists(srv.pipe_name))
        self.assertEqual(pending, [])
        return failed_at, [r.getMessage() for r in logs.records]

    def test_persistent_connect_error_warns_backs_off_and_recovers(self) -> None:
        failed_at, warnings = self._run_with_failing_connects(
            [self.ERROR_NO_SYSTEM_RESOURCES] * 5
        )
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("ConnectNamedPipe failed 1 time(s)", warnings[0])
        self.assertIn("WinError 1450", warnings[0])
        # Waits of 0.05, 0.10, 0.15 and 0.20 s separate the five failures.
        self.assertGreaterEqual(failed_at[-1] - failed_at[0], 0.4)

    def test_client_left_fifty_times_in_a_row_warns_and_replaces_the_instance(self) -> None:
        failed_at, warnings = self._run_with_failing_connects([pipe_ipc.ERROR_NO_DATA] * 50)
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("ConnectNamedPipe failed 50 time(s)", warnings[0])
        self.assertIn("WinError 232", warnings[0])
        # 49 pauses of at least 10 ms each.
        self.assertGreaterEqual(failed_at[-1] - failed_at[0], 0.4)

    def test_other_error_after_a_client_left_is_reported_at_once(self) -> None:
        _failed_at, warnings = self._run_with_failing_connects(
            [pipe_ipc.ERROR_NO_DATA, self.ERROR_NO_SYSTEM_RESOURCES]
        )
        self.assertEqual(len(warnings), 1, warnings)
        self.assertIn("WinError 1450", warnings[0])

    def _stop_right_after_a_client_left(self, serve_forever: bool) -> None:
        """stop() while the loop is about to listen again on an instance a client left.

        The loop is held just before each ConnectNamedPipe call. That puts stop()'s
        first wake-up exactly where it cannot connect (the instance has been reset
        and is not listening yet), so only a repeated wake-up ends the loop.
        """
        prefix = f"AIGatekeeperTest_{uuid.uuid4().hex[:8]}"
        about_to_connect = threading.Semaphore(0)
        may_connect = threading.Semaphore(0)
        outcomes: list[tuple[int, int]] = []
        real_connect = pipe_ipc._kernel32.ConnectNamedPipe

        def held_connect(handle, overlapped):
            about_to_connect.release()
            may_connect.acquire()
            ok = real_connect(handle, overlapped)
            outcomes.append((int(ok), ctypes.get_last_error()))
            return ok

        srv = self._server(prefix)
        first_wake_done = threading.Event()
        real_wake = srv._wake_accept_loop

        def counted_wake() -> None:
            real_wake()
            first_wake_done.set()

        with (
            mock.patch.object(pipe_ipc._kernel32, "ConnectNamedPipe", held_connect),
            mock.patch.object(srv, "_wake_accept_loop", counted_wake),
        ):
            if serve_forever:
                accept_thread = threading.Thread(target=srv.serve_forever, daemon=True)
                accept_thread.start()
            else:
                srv.start_background()
                assert srv._accept_thread is not None
                accept_thread = srv._accept_thread
            stopper = threading.Thread(target=srv.stop, daemon=True)
            try:
                # A client connects and leaves before the loop accepts it.
                self.assertTrue(about_to_connect.acquire(timeout=5))
                real_wake()
                may_connect.release()
                # The loop saw "client left" (232) and is about to listen again.
                self.assertTrue(about_to_connect.acquire(timeout=5))
                self.assertEqual(outcomes, [(0, pipe_ipc.ERROR_NO_DATA)])

                started = time.monotonic()
                stopper.start()
                self.assertTrue(first_wake_done.wait(timeout=5))
                may_connect.release()
                stopper.join(timeout=5)
                accept_thread.join(timeout=1)
                elapsed = time.monotonic() - started
                self.assertFalse(stopper.is_alive(), "stop() did not return")
                self.assertFalse(accept_thread.is_alive(), "the accept loop outlived stop()")
                self.assertLess(elapsed, 1.5)
            finally:
                # Never leave a held or listening loop behind, whatever failed above.
                for _ in range(100):
                    may_connect.release()
                srv._stop_event.set()
                real_wake()
        self.assertFalse(self._pipe_name_exists(srv.pipe_name))

    def test_stop_right_after_a_client_left_ends_the_accept_thread(self) -> None:
        for attempt in range(20):
            with self.subTest(attempt=attempt):
                self._stop_right_after_a_client_left(serve_forever=False)

    def test_stop_from_another_thread_ends_serve_forever(self) -> None:
        for attempt in range(3):
            with self.subTest(attempt=attempt):
                self._stop_right_after_a_client_left(serve_forever=True)

    def test_worker_start_failure_leaves_the_queued_client_to_its_worker(self) -> None:
        # ThreadPoolExecutor.submit queues the work first and only then may fail to
        # start a thread. The accept loop must not also close the handle or return
        # the slot: the worker that takes the queued client does both.
        srv = self._server(max_instances=4)
        real_submit = srv._executor.submit
        real_serve = srv._serve_client
        real_close = pipe_ipc._kernel32.CloseHandle
        queued: list[int] = []
        closed: list[int] = []
        served = threading.Event()

        def submit_then_fail_once(fn, handle):
            future = real_submit(fn, handle)
            if not queued:
                queued.append(handle)
                raise RuntimeError("can't start new thread")
            return future

        def serve(handle: int) -> None:
            try:
                real_serve(handle)
            finally:
                served.set()

        def recording_close(handle):
            closed.append(handle)
            return real_close(handle)

        with (
            mock.patch.object(srv._executor, "submit", submit_then_fail_once),
            mock.patch.object(srv, "_serve_client", serve),
            mock.patch.object(pipe_ipc._kernel32, "CloseHandle", recording_close),
        ):
            srv.start_background()
            try:
                with self.assertLogs(pipe_ipc.logger, level="ERROR") as logs:
                    first = call_user_agent_pipe(
                        self.prefix, self.me.sid, {"action": "ping", "id": 1}, io_timeout_seconds=10
                    )
                self.assertEqual(first, {"ok": True, "id": 1})
                self.assertIn("Could not start a pipe worker", logs.records[0].getMessage())
                self.assertTrue(served.wait(timeout=5))
                self.assertEqual(len(queued), 1)
                self.assertEqual(closed.count(queued[0]), 1, "the client's handle was closed twice")
                self.assertEqual(srv._client_slots._value, 3, "a client slot was returned twice")

                second = call_user_agent_pipe(
                    self.prefix, self.me.sid, {"action": "ping", "id": 2}, io_timeout_seconds=10
                )
                self.assertEqual(second, {"ok": True, "id": 2})
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main()
