"""Unit tests for universal AI harness API key extraction & Azure AI Gateway header remapping."""

from __future__ import annotations

import unittest

from azure_ai_gatekeeper.config import HeaderConfig
from azure_ai_gatekeeper.headers import MissingApiKeyError, build_upstream_headers


class TestHeaders(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = HeaderConfig()
        self.jwt = "header.payload.signature"

    def _to_dict(self, pairs: list[tuple[str, str]]) -> dict[str, str]:
        return dict(pairs)

    def test_openai_harness_bearer_remapped(self) -> None:
        res = build_upstream_headers(
            incoming_headers=[
                ("Host", "127.0.0.1:4000"),
                ("Authorization", "Bearer apim-key-123"),
                ("Content-Type", "application/json"),
            ],
            path_and_query="/openai/v1/chat/completions",
            jwt_token=self.jwt,
            upstream_host_header="my-gw.azure-api.net",
            cfg=self.cfg,
        )
        hdrs = self._to_dict(res.headers)
        self.assertEqual(res.extracted_from, "header:Authorization")
        self.assertEqual(hdrs["Host"], "my-gw.azure-api.net")
        self.assertEqual(hdrs["Authorization"], f"Bearer {self.jwt}")
        self.assertEqual(hdrs["Ocp-Apim-Subscription-Key"], "apim-key-123")
        self.assertEqual(hdrs["api-key"], "apim-key-123")
        self.assertEqual(hdrs["Content-Type"], "application/json")

    def test_anthropic_claude_code_x_api_key_remapped(self) -> None:
        res = build_upstream_headers(
            incoming_headers=[
                ("Host", "localhost:4000"),
                ("x-api-key", "claude-apim-key"),
                ("anthropic-version", "2023-06-01"),
            ],
            path_and_query="/anthropic/v1/messages",
            jwt_token=self.jwt,
            upstream_host_header="my-gw.azure-api.net",
            cfg=self.cfg,
        )
        hdrs = self._to_dict(res.headers)
        self.assertEqual(res.extracted_from, "header:x-api-key")
        self.assertNotIn("x-api-key", hdrs)
        self.assertEqual(hdrs["Authorization"], f"Bearer {self.jwt}")
        self.assertEqual(hdrs["Ocp-Apim-Subscription-Key"], "claude-apim-key")
        self.assertEqual(hdrs["api-key"], "claude-apim-key")
        self.assertEqual(hdrs["anthropic-version"], "2023-06-01")

    def test_gemini_query_key_remapped_and_stripped(self) -> None:
        res = build_upstream_headers(
            incoming_headers=[("Host", "127.0.0.1:4000")],
            path_and_query="/gemini/v1beta/models/gemini:generateContent?key=gem-key-99&alt=sse",
            jwt_token=self.jwt,
            upstream_host_header="my-gw.azure-api.net",
            cfg=self.cfg,
        )
        hdrs = self._to_dict(res.headers)
        self.assertEqual(res.extracted_from, "query:key")
        self.assertEqual(res.target_path_and_query, "/gemini/v1beta/models/gemini:generateContent?alt=sse")
        self.assertEqual(hdrs["Ocp-Apim-Subscription-Key"], "gem-key-99")
        self.assertEqual(hdrs["Authorization"], f"Bearer {self.jwt}")

    def test_missing_api_key_rejected_when_required(self) -> None:
        with self.assertRaises(MissingApiKeyError):
            build_upstream_headers(
                incoming_headers=[("Host", "127.0.0.1:4000")],
                path_and_query="/v1/models",
                jwt_token=self.jwt,
                upstream_host_header="my-gw.azure-api.net",
                cfg=self.cfg,
            )


if __name__ == "__main__":
    unittest.main()
