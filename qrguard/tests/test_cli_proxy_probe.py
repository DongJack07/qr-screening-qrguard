# -*- coding: utf-8 -*-
"""P9 CLI 代理探测离线测试：只验证判定逻辑，全程禁止真实网络连接。

2026-12-30 队长授权新增：`CONNECT 200` 不等于隧道通。v2rayN / xray 这类客户端
对上游节点不可达的目标域名照样秒回 200，但隧道里一个字节都回不来——表现是所有
联网项一起 TLS 握手超时。探测必须真做一次握手才能把这种"假可用"代理筛掉。
"""
from __future__ import annotations

import socket
import ssl
import sys
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from qrguard import __main__ as cli  # noqa: E402


class _FakeSocket:
    """按预置脚本回包；wrap_socket 时按预置行为抛错或返回自身。"""

    def __init__(self, response: bytes = b"", wrap_error: BaseException | None = None):
        self._response = response
        self._wrap_error = wrap_error
        self.sent = bytearray()
        self.timeout = None
        self.closed = False

    def settimeout(self, value):
        self.timeout = value

    def connect(self, addr):
        return None

    def sendall(self, data: bytes):
        self.sent += data

    def recv(self, size: int) -> bytes:
        if not self._response:
            return b""
        out, self._response = self._response[:size], self._response[size:]
        return out

    def close(self):
        self.closed = True


def _connect_ok() -> bytes:
    return b"HTTP/1.1 200 Connection established\r\n\r\n"


class TestProbeHttpProxy(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("探测测试禁止真实网络连接"),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def _run(self, sock: _FakeSocket) -> tuple[bool, str]:
        with mock.patch.object(cli.socket, "socket", return_value=sock):
            return cli._probe_http_proxy("127.0.0.1", 10808)

    def test_connect_refused_is_reported(self):
        sock = _FakeSocket()
        with mock.patch.object(cli.socket, "socket", return_value=sock), \
             mock.patch.object(sock, "connect", side_effect=OSError(111, "Connection refused")):
            ok, detail = cli._probe_http_proxy("127.0.0.1", 10808)
        self.assertFalse(ok)
        self.assertIn("端口拒绝连接", detail)

    def test_socks_port_that_never_answers_connect_is_rejected(self):
        """TCP 通但不回应 CONNECT —— 多半是 SOCKS 代理，不是 HTTP 代理。"""
        ok, detail = self._run(_FakeSocket(b""))
        self.assertFalse(ok)
        self.assertIn("SOCKS", detail)

    def test_connect_rejected_status_is_reported(self):
        ok, detail = self._run(_FakeSocket(b"HTTP/1.1 403 Forbidden\r\n\r\n"))
        self.assertFalse(ok)
        self.assertIn("CONNECT 被拒绝", detail)

    def test_tunnel_with_no_data_is_rejected(self):
        """核心回归：CONNECT 200 但隧道内零数据 → 必须判不可用。

        这是 v2rayN 上游节点挂掉的真实表现；旧口径只看 CONNECT 应答会把它当可用，
        然后报告里冒出四条 TLS 握手超时，用户看不出是代理的问题。
        """
        sock = _FakeSocket(_connect_ok())
        with mock.patch.object(cli.socket, "socket", return_value=sock), \
             mock.patch.object(cli.ssl, "create_default_context") as m_ctx:
            m_ctx.return_value.wrap_socket.side_effect = TimeoutError("timed out")
            ok, detail = cli._probe_http_proxy("127.0.0.1", 10808)
        self.assertFalse(ok)
        self.assertIn("隧道内无数据", detail)
        self.assertIn("节点", detail)
        self.assertIn("零直连回落", detail)

    def test_certificate_error_still_counts_as_working_tunnel(self):
        """有响应 = 隧道是通的；证书问题 net 层自己会记录，不该在这里把代理判死。"""
        sock = _FakeSocket(_connect_ok())
        with mock.patch.object(cli.socket, "socket", return_value=sock), \
             mock.patch.object(cli.ssl, "create_default_context") as m_ctx:
            m_ctx.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError(
                "certificate verify failed"
            )
            ok, _ = cli._probe_http_proxy("127.0.0.1", 10808)
        self.assertTrue(ok)

    def test_other_handshake_error_keeps_proxy_usable(self):
        """有交互但握手没成：保守判可用，不误杀。"""
        sock = _FakeSocket(_connect_ok())
        with mock.patch.object(cli.socket, "socket", return_value=sock), \
             mock.patch.object(cli.ssl, "create_default_context") as m_ctx:
            m_ctx.return_value.wrap_socket.side_effect = ssl.SSLError("[SSL: WRONG_VERSION_NUMBER]")
            ok, detail = cli._probe_http_proxy("127.0.0.1", 10808)
        self.assertTrue(ok)
        self.assertIn("隧道有响应", detail)

    def test_successful_handshake_is_accepted(self):
        sock = _FakeSocket(_connect_ok())
        with mock.patch.object(cli.socket, "socket", return_value=sock), \
             mock.patch.object(cli.ssl, "create_default_context") as m_ctx:
            m_ctx.return_value.wrap_socket.return_value = _FakeSocket()
            ok, _ = cli._probe_http_proxy("127.0.0.1", 10808)
        self.assertTrue(ok)

    def test_verify_tunnel_can_be_skipped(self):
        """verify_tunnel=False 时只看 CONNECT 应答（保留快速探测的逃生口）。"""
        sock = _FakeSocket(_connect_ok())
        with mock.patch.object(cli.socket, "socket", return_value=sock), \
             mock.patch.object(cli.ssl, "create_default_context") as m_ctx:
            ok, _ = cli._probe_http_proxy("127.0.0.1", 10808, verify_tunnel=False)
        self.assertTrue(ok)
        m_ctx.assert_not_called()

    def test_socket_is_always_closed(self):
        sock = _FakeSocket(_connect_ok())
        with mock.patch.object(cli.socket, "socket", return_value=sock), \
             mock.patch.object(cli.ssl, "create_default_context") as m_ctx:
            m_ctx.return_value.wrap_socket.side_effect = TimeoutError("timed out")
            cli._probe_http_proxy("127.0.0.1", 10808)
        self.assertTrue(sock.closed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
