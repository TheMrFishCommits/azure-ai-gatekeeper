"""Live Windows tests for Win32 TCP->PID->SID resolution and user-scoped DPAPI."""

from __future__ import annotations

import os
import socket
import threading
import unittest

from azure_ai_gatekeeper.dpapi import protect_bytes, unprotect_bytes
from azure_ai_gatekeeper.win_security import (
    SecurityLookupError,
    build_pipe_sddl,
    get_current_process_identity,
    lookup_tcp_client_pid,
    resolve_socket_peer_identity,
)


class TestWinSecurity(unittest.TestCase):
    def test_current_process_identity(self) -> None:
        me = get_current_process_identity()
        self.assertEqual(me.pid, os.getpid())
        self.assertTrue(me.sid.startswith("S-1-5-"))
        self.assertTrue(len(me.username) > 0)
        self.assertGreater(me.creation_time, 0)
        self.assertFalse(me.is_service_account)

    def test_ipv4_loopback_socket_owner_resolution(self) -> None:
        me = get_current_process_identity()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        accepted: list[socket.socket] = []

        def _accept() -> None:
            conn, _ = srv.accept()
            accepted.append(conn)

        t = threading.Thread(target=_accept)
        t.start()
        cli = socket.create_connection(("127.0.0.1", port), timeout=5)
        t.join(timeout=5)

        try:
            self.assertEqual(len(accepted), 1)
            try:
                peer_id = resolve_socket_peer_identity(accepted[0])
            except SecurityLookupError as exc:
                if "code 5" in str(exc):
                    self.skipTest(
                        "GetExtendedTcpTable requires Medium+ integrity (current shell is Low Integrity sandbox)"
                    )
                raise
            self.assertEqual(peer_id.pid, os.getpid())
            self.assertEqual(peer_id.sid, me.sid)
            self.assertEqual(peer_id.username, me.username)
        finally:
            cli.close()
            for s in accepted:
                s.close()
            srv.close()

    def test_ipv6_loopback_socket_owner_resolution(self) -> None:
        if not socket.has_ipv6:
            self.skipTest("IPv6 not supported")
        me = get_current_process_identity()
        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            srv.bind(("::1", 0))
        except OSError:
            srv.close()
            self.skipTest("IPv6 loopback ::1 unavailable on host")
        srv.listen(1)
        port = srv.getsockname()[1]

        accepted: list[socket.socket] = []

        def _accept() -> None:
            conn, _ = srv.accept()
            accepted.append(conn)

        t = threading.Thread(target=_accept)
        t.start()
        cli = socket.create_connection(("::1", port), timeout=5)
        t.join(timeout=5)

        try:
            self.assertEqual(len(accepted), 1)
            try:
                peer_id = resolve_socket_peer_identity(accepted[0])
            except SecurityLookupError as exc:
                if "code 5" in str(exc):
                    self.skipTest(
                        "GetExtendedTcpTable requires Medium+ integrity (current shell is Low Integrity sandbox)"
                    )
                raise
            self.assertEqual(peer_id.pid, os.getpid())
            self.assertEqual(peer_id.sid, me.sid)
        finally:
            cli.close()
            for s in accepted:
                s.close()
            srv.close()

    def test_non_loopback_rejected(self) -> None:
        with self.assertRaises(SecurityLookupError):
            lookup_tcp_client_pid("10.0.0.5", 50000, "127.0.0.1", 4000)

    def test_dpapi_roundtrip_and_entropy(self) -> None:
        secret = b'{"AccessToken":{"tok":"super-secret-jwt-value"}}'
        entropy = b"AzureAIGatekeeper|tenant|client"
        ct = protect_bytes(secret, entropy=entropy)
        self.assertNotIn(b"super-secret-jwt-value", ct)
        pt = unprotect_bytes(ct, entropy=entropy)
        self.assertEqual(pt, secret)

        # Wrong entropy must fail decryption
        with self.assertRaises(OSError):
            unprotect_bytes(ct, entropy=b"wrong-entropy")

    def test_sddl_builder(self) -> None:
        me = get_current_process_identity()
        sddl = build_pipe_sddl(me.sid)
        self.assertEqual(sddl, f"D:P(A;;GA;;;SY)(A;;GA;;;{me.sid})")
        with self.assertRaises(ValueError):
            build_pipe_sddl("NOT-A-SID")


if __name__ == "__main__":
    unittest.main()
