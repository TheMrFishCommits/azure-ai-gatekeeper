"""The agent's token provider must start without the sign-in service.

Creating the MSAL application contacts the sign-in service (authority
discovery). These tests use a stand-in ``msal`` module, so they need neither
MSAL nor a network, and run in the service environment as well.
"""

from __future__ import annotations

import sys
import tempfile
import types
from typing import Any
import unittest
from unittest import mock

from azure_ai_gatekeeper import msal_auth
from azure_ai_gatekeeper.agent import UserSessionAgent
from azure_ai_gatekeeper.config import AppConfig, AuthConfig
from azure_ai_gatekeeper.msal_auth import AuthError, MsalTokenProvider


class _FakeCache:
    has_state_changed = False

    def deserialize(self, _text: str) -> None:
        pass

    def serialize(self) -> str:
        return "{}"


class _FakeApp:
    SINGLE_SIGN_ON_ACCOUNT = None

    def get_accounts(self) -> list[dict[str, Any]]:
        return []

    def acquire_token_silent(self, **_kwargs: Any) -> None:
        return None


def _fake_msal(failures: list[Exception]) -> tuple[types.ModuleType, list[dict[str, Any]]]:
    """A stand-in ``msal`` whose application constructor raises ``failures`` in turn."""
    calls: list[dict[str, Any]] = []

    def public_client_application(**kwargs: Any) -> _FakeApp:
        calls.append(kwargs)
        if failures:
            raise failures.pop(0)
        return _FakeApp()

    module = types.ModuleType("msal")
    module.SerializableTokenCache = _FakeCache  # type: ignore[attr-defined]
    module.PublicClientApplication = public_client_application  # type: ignore[attr-defined]
    return module, calls


class LazyMsalApplicationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.auth = AuthConfig(
            tenant_id="00000000-0000-0000-0000-000000000000",
            client_id="11111111-1111-1111-1111-111111111111",
            scopes=("api://22222222-2222-2222-2222-222222222222/AI.Access",),
            auth_flow="interactive",
            auto_interactive_login=False,
            cache_dir=tmp.name,
            enable_tray=False,
        )

    def _provider(self, failures: list[Exception]) -> tuple[MsalTokenProvider, list[dict[str, Any]]]:
        module, calls = _fake_msal(failures)
        with mock.patch.dict(sys.modules, {"msal": module}):
            provider = MsalTokenProvider(self.auth)
        return provider, calls

    def test_provider_starts_without_contacting_the_sign_in_service(self) -> None:
        provider, calls = self._provider([ValueError("Unable to get authority configuration")])
        self.assertEqual(calls, [])
        self.assertIsNotNone(provider)

    def test_unknown_authority_is_reported_not_raised_at_start(self) -> None:
        provider, calls = self._provider([ValueError("Unable to get\n authority configuration")])
        with self.assertRaises(AuthError) as ctx:
            provider.get_token()
        self.assertEqual(ctx.exception.code, "authority_unavailable")
        self.assertIn("ValueError: Unable to get authority configuration", str(ctx.exception))
        self.assertIn(self.auth.authority, str(ctx.exception))
        self.assertEqual(len(calls), 1)

        status = provider.get_status()
        self.assertTrue(status["ok"])
        self.assertFalse(status["signed_in"])
        self.assertEqual(status["error_code"], "authority_unavailable")

    def test_failure_is_remembered_briefly_then_retried(self) -> None:
        provider, calls = self._provider([OSError("network is unreachable")])
        for _ in range(3):
            with self.assertRaises(AuthError):
                provider.get_token()
        self.assertEqual(len(calls), 1, "a failing discovery call must not be repeated per request")

        provider._app_retry_at = 0.0  # the retry interval has passed
        with self.assertRaises(AuthError) as ctx:
            provider.get_token()
        self.assertEqual(ctx.exception.code, "login_required")
        self.assertEqual(len(calls), 2)
        status = provider.get_status()
        self.assertFalse(status["signed_in"])
        self.assertNotIn("error", status)

    def test_long_failure_text_is_bounded(self) -> None:
        provider, _calls = self._provider([RuntimeError("x" * 5000)])
        with self.assertRaises(AuthError) as ctx:
            provider.get_token()
        self.assertLess(len(str(ctx.exception)), msal_auth._APP_ERROR_DETAIL_CHARS + 400)

    def test_logout_works_before_the_application_exists(self) -> None:
        provider, calls = self._provider([])
        provider.logout()
        self.assertEqual(calls, [])

    def test_agent_answers_over_its_pipe_handler_when_the_authority_is_unknown(self) -> None:
        provider, _calls = self._provider([ValueError("tenant not found")])
        agent = UserSessionAgent(AppConfig(auth=self.auth), token_provider=provider)
        client = agent.server.identity

        token_reply = agent._handle_pipe_request({"action": "get_token"}, client)
        self.assertFalse(token_reply["ok"])
        self.assertEqual(token_reply["error_code"], "authority_unavailable")

        status_reply = agent._handle_pipe_request({"action": "status"}, client)
        self.assertTrue(status_reply["ok"])
        self.assertFalse(status_reply["signed_in"])
        self.assertEqual(status_reply["sid"], client.sid)


if __name__ == "__main__":
    unittest.main()
