# -*- coding: utf-8 -*-
"""P5 安全抓取离线测试：不访问真实目标，不包含页面风险规则测试。"""
from __future__ import annotations

import os
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from qrguard.detect import net, page  # noqa: E402


def _http_response(
    status: int = 200,
    content_type: str = "text/html; charset=utf-8",
    body: bytes = b"<html>raw</html>",
    location: str | None = None,
) -> bytes:
    reason = {200: "OK", 302: "Found", 404: "Not Found"}.get(status, "Status")
    lines = [f"HTTP/1.1 {status} {reason}", f"Content-Type: {content_type}"]
    if location is not None:
        lines.append(f"Location: {location}")
    lines.extend([f"Content-Length: {len(body)}", "Connection: close", "\r\n"])
    return "\r\n".join(lines).encode("latin-1") + body


class _Stream:
    def __init__(self, payload: bytes):
        self.payload = bytearray(payload)

    def recv(self, size: int) -> bytes:
        if not self.payload:
            return b""
        chunk = bytes(self.payload[:size])
        del self.payload[:size]
        return chunk

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = len(self.payload)
        return self.recv(size)

    def readline(self, limit: int = -1) -> bytes:
        out = bytearray()
        while limit < 0 or len(out) < limit:
            char = self.recv(1)
            if not char:
                break
            out.extend(char)
            if char == b"\n":
                break
        return bytes(out)


class _FakeSocket:
    def __init__(self, payload: bytes):
        self.stream = _Stream(payload)
        self.sent = bytearray()
        self.timeouts: list[float] = []
        self.closed = False

    def settimeout(self, value: float):
        self.timeouts.append(value)

    def sendall(self, data: bytes):
        self.sent.extend(data)

    def recv(self, size: int, *args, **kwargs) -> bytes:
        return self.stream.recv(size)

    def makefile(self, mode: str, *args, **kwargs):
        stream = self.stream

        class _Reader:
            def read(self, size=-1):
                return stream.read(size)

            def readline(self, limit=-1):
                return stream.readline(limit)

            def close(self):
                pass

        return _Reader()

    def close(self):
        self.closed = True


class _P5FetchTestBase(unittest.TestCase):
    def setUp(self):
        connect_patch = mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("禁止真实网络连接"),
        )
        timeout_patch = mock.patch.object(
            socket,
            "setdefaulttimeout",
            side_effect=AssertionError("禁止修改全局默认超时"),
        )
        env_patch = mock.patch.dict(os.environ, {}, clear=True)
        connect_patch.start()
        timeout_patch.start()
        env_patch.start()
        self.addCleanup(connect_patch.stop)
        self.addCleanup(timeout_patch.stop)
        self.addCleanup(env_patch.stop)

    def _fetch(self, payload: bytes, url: str = "https://safe.example/login"):
        sock = _FakeSocket(payload)
        channel = object()
        with (
            mock.patch.object(page.net, "_select_channel", return_value=(channel, None)),
            mock.patch.object(page.net, "_establish_stream", return_value=sock) as establish,
        ):
            result = page._fetch_page(url, {})
        return result, sock, establish


class TestContentType(_P5FetchTestBase):
    def test_content_type_classification(self):
        cases = {
            "text/html; charset=utf-8": "html",
            "application/xhtml+xml": "html",
            "application/vnd.android.package-archive": "apk",
            "application/zip": "zip",
            "application/x-zip-compressed": "zip",
            "application/octet-stream": "other",
            "": "other",
        }
        for content_type, expected in cases.items():
            with self.subTest(content_type=content_type):
                self.assertEqual(page._content_kind(content_type), expected)


class TestFetch(_P5FetchTestBase):
    def test_returns_raw_body_and_safe_single_request(self):
        raw = b"<html><script>location.href='https://elsewhere.example/'</script></html>"
        result, sock, establish = self._fetch(_http_response(body=raw))

        self.assertIsNone(result["error"])
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["content_kind"], "html")
        self.assertEqual(result["body"], raw)
        self.assertEqual(result["raw_html"], raw.decode("utf-8"))
        self.assertEqual(result["category"], "html")
        self.assertFalse(result["truncated"])
        self.assertEqual(bytes(sock.sent).count(b"GET "), 1)
        self.assertTrue(sock.sent.startswith(b"GET /login HTTP/1.1\r\n"))
        self.assertNotIn(b"Cookie:", sock.sent)
        self.assertNotIn(b"Referer:", sock.sent)
        self.assertNotIn(b"Authorization:", sock.sent)
        self.assertIn(b"Accept-Encoding: identity", sock.sent)
        self.assertTrue(all(0 < value <= 3.0 for value in sock.timeouts))
        self.assertTrue(sock.closed)
        establish.assert_called_once()

    def test_redirect_is_returned_but_never_followed(self):
        result, sock, establish = self._fetch(_http_response(
            status=302,
            body=b"redirect body",
            location="https://other.example/landing",
        ))

        self.assertIsNone(result["error"])
        self.assertEqual(result["status"], 302)
        self.assertEqual(result["location"], "https://other.example/landing")
        self.assertEqual(result["body"], b"redirect body")
        self.assertEqual(bytes(sock.sent).count(b"GET "), 1)
        establish.assert_called_once()

    def test_body_is_hard_limited_to_one_megabyte(self):
        body = b"x" * (page._MAX_BODY_BYTES + 100)
        result, _, _ = self._fetch(_http_response(body=body))

        self.assertIsNone(result["error"])
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["body"]), page._MAX_BODY_BYTES)
        self.assertEqual(result["body"], b"x" * page._MAX_BODY_BYTES)

    def test_exactly_one_megabyte_is_not_marked_truncated(self):
        body = b"x" * page._MAX_BODY_BYTES
        result, _, _ = self._fetch(_http_response(body=body))

        self.assertIsNone(result["error"])
        self.assertFalse(result["truncated"])
        self.assertEqual(result["body"], body)

    def test_total_budget_is_checked_between_reads(self):
        class _Clock:
            now = 0.0

            def __call__(self):
                return self.now

        class _Response:
            def __init__(self, clock):
                self.clock = clock
                self.reads = 0

            def read(self, size):
                self.reads += 1
                self.clock.now += 2.0
                return b"x" * size

        clock = _Clock()
        response = _Response(clock)
        budget = net._Budget(3.0, clock=clock)
        with self.assertRaises(net._BudgetExceeded):
            page._read_body_limited(response, budget)
        self.assertEqual(response.reads, 2)

    def test_network_failure_becomes_error_result(self):
        with (
            mock.patch.object(page.net, "_select_channel", return_value=(object(), None)),
            mock.patch.object(page, "_fetch_with_channel", side_effect=socket.timeout("read timeout")),
        ):
            result = page._fetch_page("https://safe.example/", {})
        self.assertIsNotNone(result["error"])
        self.assertIn("timeout", result["error"])
        self.assertEqual(result["body"], b"")

    def test_strict_mode_has_no_direct_connection(self):
        result = page._fetch_page("https://safe.example/", {})
        self.assertIsNotNone(result["error"])
        self.assertIn("禁止本机直连", result["error"])


class TestDetectBoundary(_P5FetchTestBase):
    def test_non_url_is_out_of_scope(self):
        self.assertEqual(page.detect({"kind": "wifi"}, {}), [])

    def test_missing_final_url_is_unverifiable(self):
        findings = page.detect({"kind": "url"}, {})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["module"], "page")
        self.assertEqual(findings[0]["rule_id"], "UNVERIFIABLE")
        self.assertEqual(findings[0]["weight"], 0)

    def test_successful_fetch_without_structural_features_returns_empty(self):
        fetched = page._empty_fetch_result("https://safe.example/")
        fetched.update(
            status=200,
            content_type="text/html",
            content_kind="html",
            category="html",
            body=b"raw",
            raw_html="raw",
        )
        with mock.patch.object(page, "_fetch_page", return_value=fetched) as fetch:
            findings = page.detect({"kind": "url"}, {"final_url": "https://safe.example/"})
        self.assertEqual(findings, [])
        fetch.assert_called_once()

    def test_fetch_failure_is_unverifiable_with_schema(self):
        fetched = page._empty_fetch_result("https://safe.example/")
        fetched["error"] = "mock fetch failed"
        with mock.patch.object(page, "_fetch_page", return_value=fetched):
            findings = page.detect({"kind": "url"}, {"final_url": "https://safe.example/"})
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(set(finding), {"module", "rule_id", "weight", "reason", "evidence"})
        self.assertEqual(finding["module"], "page")
        self.assertEqual(finding["rule_id"], "UNVERIFIABLE")
        self.assertEqual(finding["weight"], 0)
        self.assertIn("mock fetch failed", finding["evidence"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
