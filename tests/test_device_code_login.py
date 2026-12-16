"""Device code sign-in: the code is shown to the user, and never started for a request.

With ``auth.auth_flow = "device_code"`` the agent started by the logon task has no
console and no log, so a device code is only useful where the user sees it: the
``login`` command and the tray menu. These tests use a stand-in ``msal`` module
(no MSAL, no network).
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import threading
import time
import types
from typing import Any
import unittest
from unittest import mock

from azure_ai_gatekeeper import __main__ as cli
from azure_ai_gatekeeper.agent import UserSessionAgent
from azure_ai_gatekeeper.config import AppConfig, AuthConfig
from azure_ai_gatekeeper.msal_auth import AuthError, MsalTokenProvider
from azure_ai_gatekeeper.win_security import ProcessIdentity

_DEVICE_CODE = "SECRET-DEVICE-CODE-must-never-leave-the-provider"
_ACCOUNT = "alice@contoso.example"


class _FakeCache:
    has_state_changed = False

    def deserialize(self, _text: str) -> None:
        pass

    def serialize(self) -> str:
        return "{}"


def _token_result(username: str = _ACCOUNT) -> dict[str, Any]:
    return {
        "access_token": "header.payload.signature",
        "expires_in": 3600,
        "id_token_claims": {"preferred_username": username},
    }


class _FakeApp:
    """Device flow whose completion the test controls with ``finish()``."""

    def __init__(self) -> None:
        self.accounts: list[dict[str, Any]] = []
        self.silent_result: dict[str, Any] | None = None
        self.initiated: list[dict[str, Any]] = []
        self.release = threading.Event()
        self.device_result: dict[str, Any] = _token_result()
        self.device_flow_started = threading.Event()

    def get_accounts(self) -> list[dict[str, Any]]:
        return list(self.accounts)

    def remove_account(self, account: dict[str, Any]) -> None:
        self.accounts.remove(account)

    def acquire_token_silent(self, **_kwargs: Any) -> dict[str, Any] | None:
        return self.silent_result

    def initiate_device_flow(self, scopes: list[str]) -> dict[str, Any]:
        n = len(self.initiated) + 1
        flow = {
            "device_code": f"{_DEVICE_CODE}-{n}",
            "user_code": f"CODE{n}",
            "verification_uri": "https://microsoft.com/devicelogin",
            "expires_in": 900,
            "expires_at": time.time() + 900,
            "interval": 1,
            "message": f"To sign in, open https://microsoft.com/devicelogin and enter the code CODE{n}.",
        }
        self.initiated.append(flow)
        return flow

    def acquire_token_by_device_flow(self, flow: dict[str, Any]) -> dict[str, Any]:
        self.device_flow_started.set()
        # Like MSAL: poll until the user has finished, or the flow is stopped or expires
        # (here also after a few seconds, so that a test never hangs).
        give_up = time.monotonic() + 3.0
        while not self.release.wait(0.02):
            if flow.get("expires_at", 0) < time.time() or time.monotonic() > give_up:
                return {"error": "authorization_pending", "error_description": "waiting"}
        return self.device_result

    def finish(self, result: dict[str, Any] | None = None) -> None:
        if result is not None:
            self.device_result = result
        self.release.set()


def _wait_until(condition: Any, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


class _DeviceCodeTestBase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.auth = AuthConfig(
            tenant_id="00000000-0000-0000-0000-000000000000",
            client_id="11111111-1111-1111-1111-111111111111",
            scopes=("api://22222222-2222-2222-2222-222222222222/AI.Access",),
            auth_flow="device_code",
            auto_interactive_login=True,
            cache_dir=tmp.name,
            enable_tray=False,
        )
        self.app = _FakeApp()
        # Whatever happens in a test, no background sign-in keeps waiting after it.
        self.addCleanup(self.app.release.set)
        module = types.ModuleType("msal")
        module.SerializableTokenCache = _FakeCache  # type: ignore[attr-defined]
        module.PublicClientApplication = lambda **_kwargs: self.app  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"msal": module}):
            self.provider = MsalTokenProvider(self.auth)
        self.saves = mock.patch.object(self.provider._cache_store, "save_if_changed").start()
        self.addCleanup(mock.patch.stopall)

    def _not_pending(self) -> bool:
        return not self.provider.get_status()["login_pending"]


class ProviderDeviceCodeTests(_DeviceCodeTestBase):
    def test_get_token_asks_for_login_without_starting_a_device_code(self) -> None:
        started = time.monotonic()
        with self.assertRaises(AuthError) as ctx:
            self.provider.get_token()
        self.assertEqual(ctx.exception.code, "login_required")
        self.assertIn("azure-ai-gatekeeper login", str(ctx.exception))
        self.assertEqual(self.app.initiated, [], "a request must never start a device code flow")
        self.assertLess(time.monotonic() - started, 1.0)

    def test_begin_returns_what_the_user_sees_and_never_the_device_code(self) -> None:
        info = self.provider.begin_device_code_login()
        self.assertEqual(set(info), {"message", "user_code", "verification_uri", "expires_in"})
        self.assertEqual(info["user_code"], "CODE1")
        self.assertIn("CODE1", info["message"])
        self.assertGreater(info["expires_in"], 800)
        self.assertNotIn(_DEVICE_CODE, json.dumps(info))
        self.assertTrue(self.app.device_flow_started.wait(5), "the sign-in is completed in the background")
        status = self.provider.get_status()
        self.assertTrue(status["login_pending"])
        self.assertNotIn(_DEVICE_CODE, json.dumps(status))

    def test_second_begin_while_pending_returns_the_same_code(self) -> None:
        first = self.provider.begin_device_code_login()
        second = self.provider.begin_device_code_login()
        self.assertEqual(len(self.app.initiated), 1)
        self.assertEqual(second["user_code"], first["user_code"])
        self.assertEqual(second["message"], first["message"])

    def test_success_signs_in_and_saves_the_cache(self) -> None:
        self.provider.begin_device_code_login()
        self.app.finish()
        self.assertTrue(_wait_until(self._not_pending))
        status = self.provider.get_status()
        self.assertTrue(status["signed_in"])
        self.assertEqual(status["account"], _ACCOUNT)
        self.assertNotIn("last_login_error", status)
        self.assertIsNotNone(self.provider._last_token)
        self.assertEqual(self.provider._last_token.account_username, _ACCOUNT)  # type: ignore[union-attr]
        self.assertGreaterEqual(self.saves.call_count, 1)
        # The token is served from now on without another sign-in.
        self.assertEqual(self.provider.get_token().account_username, _ACCOUNT)

    def test_failure_is_reported_in_status_and_bounded(self) -> None:
        self.provider.begin_device_code_login()
        self.app.finish({"error": "access_denied", "error_description": "denied " + "x" * 5000})
        self.assertTrue(_wait_until(self._not_pending))
        status = self.provider.get_status()
        self.assertFalse(status["signed_in"])
        self.assertEqual(status["last_login_error_code"], "access_denied")
        self.assertIn("denied", status["last_login_error"])
        self.assertLess(len(status["last_login_error"]), 400)
        self.assertIsNone(self.provider._last_token)

    def test_expired_code_is_reported_as_expired(self) -> None:
        self.provider.begin_device_code_login()
        self.app.initiated[0]["expires_at"] = 0  # the code expires before anyone enters it
        self.assertTrue(_wait_until(self._not_pending))
        status = self.provider.get_status()
        self.assertEqual(status["last_login_error_code"], "expired_token")
        self.assertIn("azure-ai-gatekeeper login", status["last_login_error"])

    def test_logout_during_a_pending_sign_in_discards_its_result(self) -> None:
        self.provider.begin_device_code_login()
        self.assertTrue(self.app.device_flow_started.wait(5))
        self.provider.logout()
        self.assertEqual(self.app.initiated[0]["expires_at"], 0, "MSAL is told to stop polling")
        self.app.finish()
        worker = [t for t in threading.enumerate() if t.name == "device-code-login"]
        for t in worker:
            t.join(5)
        status = self.provider.get_status()
        self.assertFalse(status["login_pending"])
        self.assertFalse(status["signed_in"])
        self.assertNotIn("last_login_error", status)
        self.assertIsNone(self.provider._last_token)

    def test_silent_token_is_served_while_a_sign_in_is_pending(self) -> None:
        self.app.accounts = [{"username": _ACCOUNT}]
        self.app.silent_result = _token_result()
        self.provider.begin_device_code_login()
        self.assertTrue(self.app.device_flow_started.wait(5))
        got: list[Any] = []
        t = threading.Thread(target=lambda: got.append(self.provider.get_token(force_refresh=True)))
        t.start()
        t.join(5)
        self.assertFalse(t.is_alive(), "get_token must not wait for the pending sign-in")
        self.assertEqual(got[0].account_username, _ACCOUNT)
        self.assertTrue(self.provider.get_status()["login_pending"])


class AgentDeviceCodeTests(_DeviceCodeTestBase):
    def test_login_over_the_pipe_answers_at_once_with_the_code(self) -> None:
        agent = UserSessionAgent(AppConfig(auth=self.auth), token_provider=self.provider)
        started = time.monotonic()
        reply = agent._handle_pipe_request({"action": "login"}, agent.server.identity)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertTrue(reply["ok"])
        self.assertTrue(reply["pending"])
        self.assertEqual(reply["user_code"], "CODE1")
        self.assertIn("CODE1", reply["message"])
        self.assertEqual(reply["verification_uri"], "https://microsoft.com/devicelogin")
        self.assertGreater(reply["expires_in"], 0)
        self.assertNotIn(_DEVICE_CODE, json.dumps(reply))


class CliLoginTests(unittest.TestCase):
    _PENDING = {
        "ok": True,
        "pending": True,
        "message": "To sign in, open https://microsoft.com/devicelogin and enter the code CODE1.",
        "user_code": "CODE1",
        "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 900,
    }

    def _run(self, answers: list[Any]) -> tuple[int, str, list[str]]:
        actions: list[str] = []

        def call(_prefix: str, _sid: str, request: dict[str, Any], **_kwargs: Any) -> dict[str, Any]:
            actions.append(request["action"])
            answer = answers.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return dict(answer)

        me = ProcessIdentity(pid=1, sid="S-1-5-21-1-2-3-1001", username="HOST\\alice", session_id=1, creation_time=0)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, "call_user_agent_pipe", side_effect=call), mock.patch.object(
            cli, "load_trusted_config", return_value=AppConfig()
        ), mock.patch.object(cli, "get_current_process_identity", return_value=me), mock.patch(
            "time.sleep"
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["login"])
        return code, out.getvalue() + err.getvalue(), actions

    def test_login_shows_the_code_then_waits_for_the_sign_in(self) -> None:
        code, output, actions = self._run([
            self._PENDING,
            {"ok": True, "signed_in": True, "account": None, "login_pending": True},
            {"ok": True, "signed_in": True, "account": _ACCOUNT, "login_pending": False},
        ])
        self.assertEqual(code, 0)
        self.assertEqual(actions, ["login", "status", "status"])
        self.assertTrue(output.startswith(self._PENDING["message"]), "the code is printed first")
        final = json.loads(output[output.index("{"):])
        self.assertEqual(final["account"], _ACCOUNT)
        self.assertTrue(final["signed_in"])

    def test_login_exits_1_when_the_sign_in_fails(self) -> None:
        code, output, actions = self._run([
            self._PENDING,
            {
                "ok": True,
                "signed_in": True,  # an older account still in the cache does not count
                "login_pending": False,
                "last_login_error": "Microsoft sign-in failed (access_denied): denied",
                "last_login_error_code": "access_denied",
            },
        ])
        self.assertEqual(code, 1)
        self.assertEqual(actions, ["login", "status"])
        self.assertEqual(json.loads(output[output.index("{"):])["error_code"], "access_denied")

    def test_ctrl_c_while_waiting_exits_130_without_a_traceback(self) -> None:
        code, output, _actions = self._run([self._PENDING, KeyboardInterrupt()])
        self.assertEqual(code, 130)
        self.assertNotIn("Traceback", output)


if __name__ == "__main__":
    unittest.main()
