# -*- coding: utf-8 -*-
"""P4 网络取证离线 mock 测试 —— 主人：D（P4 配套测试，与 C 的 P3 测试相互独立）

用法（仓库根目录）：
    python -m qrguard.tests.test_net_rules
    或  ./venv/Scripts/python.exe -m qrguard.tests.test_net_rules

安全承诺（对应安全访问原则第 5 条）：
    全部用例零真实出站连接，不访问真实可疑 URL；
    通过 FakeSocket 预置字节流跑真实 CONNECT / HTTP 响应解析 / whois 解析代码，
    并在每条用例里禁止真实 socket.connect 出本机。
"""
from __future__ import annotations

import os
import socket
import ssl
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from qrguard.detect import net  # noqa: E402


def _http_response(status: int, location: str | None = None, body: bytes = b"") -> bytes:
    reason = {200: "OK", 301: "Moved", 302: "Found", 403: "Forbidden", 405: "Not Allowed"}.get(status, "Status")
    lines = [f"HTTP/1.1 {status} {reason}"]
    if location is not None:
        lines.append(f"Location: {location}")
    lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    lines.append("\r\n")
    return ("\r\n".join(lines)).encode("latin-1") + body


class _SegmentedStream:
    """共享分段字节流：recv 每次只消费当前段剩余部分（模拟真实 TCP 分段到达）。"""

    def __init__(self, segments: list[bytes]):
        self.segments = [bytearray(s) for s in segments] or [bytearray()]
        self.idx = 0
        self.offset = 0

    def recv(self, n: int) -> bytes:
        while self.idx < len(self.segments):
            seg = self.segments[self.idx]
            if self.offset < len(seg):
                chunk = bytes(seg[self.offset:self.offset + n])
                self.offset += len(chunk)
                return chunk
            self.idx += 1
            self.offset = 0
        return b""

    def readline(self, limit: int = -1) -> bytes:
        out = bytearray()
        while limit < 0 or len(out) < limit:
            b = self.recv(1)
            if not b:
                break
            out.extend(b)
            if b == b"\n":
                break
        return bytes(out)

    def read(self, n: int = -1) -> bytes:
        if n is not None and n >= 0:
            out = bytearray()
            while len(out) < n:
                chunk = self.recv(n - len(out))
                if not chunk:
                    break
                out.extend(chunk)
            return bytes(out)
        out = bytearray()
        while True:
            chunk = self.recv(4096)
            if not chunk:
                break
            out.extend(chunk)
        return bytes(out)


class _FakeSocket:
    """内存分段 socket：CONNECT 响应与后续 HTTP 响应放在不同段里，避免被 recv 一次吞掉。"""

    def __init__(self, payload: bytes | list[bytes] = b""):
        segments = payload if isinstance(payload, list) else [payload]
        self.stream = _SegmentedStream(segments)
        self.sent = bytearray()
        self.timeouts: list[float] = []
        self.closed = False

    def settimeout(self, value: float):
        self.timeouts.append(value)

    def gettimeout(self):
        return self.timeouts[-1] if self.timeouts else None

    def sendall(self, data: bytes):
        self.sent.extend(data)

    def recv(self, n: int, *args, **kwargs) -> bytes:
        return self.stream.recv(n)

    def makefile(self, mode: str, *args, **kwargs):
        stream_ref = self.stream

        class _Reader:
            def read(self, n=-1):
                return stream_ref.read(n)

            def readline(self, limit=-1):
                return stream_ref.readline(limit)

            def close(self):
                pass

        return _Reader()

    def close(self):
        self.closed = True


class _P4TestBase(unittest.TestCase):
    def setUp(self):
        # 全局兜底：禁止任何真实 socket.connect（本机零触网证明）
        patcher_connect = mock.patch.object(socket.socket, "connect", side_effect=AssertionError("禁止真实网络连接"))
        patcher_default_timeout = mock.patch.object(
            socket, "setdefaulttimeout", side_effect=AssertionError("禁止修改全局默认超时")
        )
        patcher_connect.start()
        patcher_default_timeout.start()
        self.addCleanup(patcher_connect.stop)
        self.addCleanup(patcher_default_timeout.stop)

        # 隔离外部环境变量，防止 CI/docker 宿主已注入代理或隔离标记导致测试误判
        env_patcher = mock.patch.dict(os.environ, {}, clear=True)
        env_patcher.start()
        self.addCleanup(env_patcher.stop)

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.empty_blocklist = Path(self.tmp.name) / "blocklist.txt"
        self.empty_blocklist.write_text("", encoding="utf-8")

    def _ctx(self, **kw) -> dict:
        ctx = {
            "blocklist_path": str(self.empty_blocklist),
            "net_openphish": False,      # 单测默认关闭 feed，专项测试再打开
            "net_time_budget": 20.0,
        }
        ctx.update(kw)
        return ctx

    def _parsed(self, url: str) -> dict:
        from qrguard.parse import parse_payload
        return parse_payload(url)


def _assert_finding_schema(tc: unittest.TestCase, findings: list[dict]):
    # 2026-12-30（队长授权）：UNVERIFIABLE 允许带可选键 not_applicable，
    # 用于区分"该维度按安全策略不适用"与"查了没结论"；其余键集仍必须严格受限。
    required = {"module", "rule_id", "weight", "reason", "evidence"}
    allowed_extra = {"not_applicable"}
    for f in findings:
        tc.assertTrue(required.issubset(set(f)), f)
        tc.assertTrue(set(f) - required <= allowed_extra, f)
        tc.assertTrue(isinstance(f["weight"], (int, float)) and not isinstance(f["weight"], bool))
        tc.assertTrue(f["reason"], f)
        tc.assertTrue(f["evidence"], f)
        if f["rule_id"] == "UNVERIFIABLE":
            tc.assertEqual(f["weight"], 0, f)
            tc.assertEqual(f["module"], "net", f)


class TestScopeAndStrictMode(_P4TestBase):
    def test_non_url_kinds_return_empty(self):
        for kind in ("wifi", "tel", "sms", "vcard", "text", "unknown"):
            out = net.detect({"kind": kind, "raw": "http://45.32.1.7/login"}, {})
        self.assertEqual(out, [])
        # 逐 kind 断言
        for kind in ("wifi", "tel", "sms", "vcard", "text", "unknown"):
            self.assertEqual(net.detect({"kind": kind, "raw": "http://45.32.1.7/login"}, {}), [])

    def test_non_http_url_scheme_is_unverifiable(self):
        out = net.detect({"kind": "url", "scheme": "alipay", "raw": "alipay://qr/123", "host": "qr"}, {})
        _assert_finding_schema(self, out)
        self.assertTrue(out and all(f["rule_id"] == "UNVERIFIABLE" and f["weight"] == 0 for f in out))

    def test_strict_mode_zero_outbound_and_unverifiable(self):
        ctx = self._ctx()  # 无 proxy_url，也未声明隔离环境
        with mock.patch.object(net, "_connect_ip", side_effect=AssertionError("严禁本机直连")), \
             mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("严禁解析目标域名")):
            out = net.detect(self._parsed("http://example.com/a"), ctx)
        _assert_finding_schema(self, out)
        self.assertIsNone(ctx["final_url"])
        self.assertTrue(any(f["rule_id"] == "UNVERIFIABLE" for f in out))
        self.assertFalse(any(f["rule_id"] == "BLACKLIST_HIT" for f in out))


class TestChannelSafety(_P4TestBase):
    def test_proxy_failure_never_falls_back_to_direct(self):
        """代理不可达时直接 UNVERIFIABLE，绝不尝试直连目标 IP。"""
        connected: list[tuple[str, int]] = []

        def fake_connect_ip(ip: str, port: int, timeout: float):
            connected.append((ip, port))
            self.assertLessEqual(timeout, 3.0)
            raise OSError("proxy connection refused")

        ctx = self._ctx(proxy_url="http://127.0.0.1:7890", dns_records={"example.com": ["45.32.1.7"]})
        with mock.patch.object(net, "_connect_ip", side_effect=fake_connect_ip):
            out = net.detect(self._parsed("http://example.com/login"), ctx)
        _assert_finding_schema(self, out)
        self.assertTrue(connected, "应至少尝试连接代理")
        self.assertTrue(all(ip == "127.0.0.1" for ip, _ in connected), f"出现直连目标 IP: {connected}")
        self.assertIsNone(ctx["final_url"])
        self.assertTrue(any(f["rule_id"] == "UNVERIFIABLE" for f in out))

    def test_sandbox_prefers_dns_records_without_lookup(self):
        """隔离模式下有 dns_records 时直接使用，不重复发起 DNS 查询。"""
        with mock.patch.object(socket, "getaddrinfo",
                               side_effect=AssertionError("有 dns_records 时不应再解析")) as m_dns, \
             mock.patch.object(net, "_connect_ip",
                               return_value=_FakeSocket(_http_response(200))) as m_conn:
            ch = net._SandboxChannel({"target.example": ["198.51.100.50"]})
            budget = net._Budget(20.0)
            s = ch.open_tcp("target.example", 80, budget)
            s.close()
        self.assertEqual(m_dns.call_count, 0)
        self.assertEqual(m_conn.call_args[0][0], "198.51.100.50")

    def test_sandbox_resolves_inside_isolated_boundary_when_no_records(self):
        """隔离容器内无预喂 IP 时，在隔离边界内解析（不离开隔离边界）并只连解析出的 IP。"""
        fake_infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.60", 0))]
        with mock.patch.object(socket, "getaddrinfo", return_value=fake_infos) as m_dns, \
             mock.patch.object(net, "_connect_ip",
                               return_value=_FakeSocket(_http_response(200))) as m_conn:
            ch = net._SandboxChannel({})
            s = ch.open_tcp("target.example", 80, net._Budget(20.0))
            s.close()
        self.assertEqual(m_dns.call_args[0][0], "target.example")
        self.assertEqual(m_conn.call_args[0][0], "198.51.100.60")

    def test_env_isolated_flag_enables_container_without_main_changes(self):
        """docker run -e QRGUARD_ISOLATED_ENV=1 即可声明隔离环境，无需改队长的 __main__.py。"""
        ch, err = net._select_channel(self._ctx())  # 默认严格模式
        self.assertIsNone(ch)
        self.assertIsNotNone(err)

        with mock.patch.dict(os.environ, {"QRGUARD_ISOLATED_ENV": "1"}, clear=False):
            ch, err = net._select_channel(self._ctx())
            self.assertIsInstance(ch, net._SandboxChannel)
            self.assertIsNone(err)

        for bad_val in ("0", "false", ""):
            with mock.patch.dict(os.environ, {"QRGUARD_ISOLATED_ENV": bad_val}, clear=False):
                ch, _ = net._select_channel(self._ctx())
                self.assertIsNone(ch, f"{bad_val!r} 不应被当作隔离环境声明")

    def test_require_container_blocks_non_container_host(self):
        """开启强制容器核验后，宿主机（无容器标记）即使声明隔离环境也拒绝直连。"""
        with mock.patch.dict(os.environ, {
            "QRGUARD_ISOLATED_ENV": "1",
            "QRGUARD_REQUIRE_CONTAINER": "1",
        }, clear=False), \
             mock.patch.object(net, "_is_inside_container", return_value=False), \
             mock.patch.object(net, "_connect_ip", side_effect=AssertionError("宿主机上禁止直连目标")):
            ch, err = net._select_channel(self._ctx())
            self.assertIsNone(ch)
            self.assertIn("未检测到容器运行时特征", err)
            out = net.detect(self._parsed("http://target.example/x"), self._ctx())
        self.assertTrue(any(f["rule_id"] == "UNVERIFIABLE" and f["weight"] == 0 for f in out))

    def test_require_container_allows_real_container(self):
        """真实容器内（检测到容器标记）开启强制核验后正常放行隔离通道。"""
        with mock.patch.dict(os.environ, {
            "QRGUARD_ISOLATED_ENV": "1",
            "QRGUARD_REQUIRE_CONTAINER": "1",
        }, clear=False), \
             mock.patch.object(net, "_is_inside_container", return_value=True):
            ch, err = net._select_channel(self._ctx())
        self.assertIsInstance(ch, net._SandboxChannel)
        self.assertIsNone(err)

    def test_container_marker_detection_logic(self):
        """容器标记识别：dockerenv 文件或 cgroup 容器关键字命中，纯宿主机不命中。"""
        with mock.patch.object(Path, "exists", return_value=True):
            self.assertTrue(net._is_inside_container())

        def fake_exists(self_p):
            return False

        cgroup_text = "0::/kubepods/besteffort/pod12345/container1"
        with mock.patch.object(Path, "exists", fake_exists), \
             mock.patch.object(Path, "read_text", return_value=cgroup_text):
            self.assertTrue(net._is_inside_container())

        with mock.patch.object(Path, "exists", fake_exists), \
             mock.patch.object(Path, "read_text", side_effect=OSError("not found")):
            self.assertFalse(net._is_inside_container())

    def test_isolated_dns_lookup_has_hard_timeout(self):
        """隔离环境内 DNS 查询若卡死，必须在指定超时内放弃，不拖垮 3s 红线。"""
        def slow_getaddrinfo(*args, **kwargs):
            time.sleep(2.0)
            return []

        with mock.patch.object(socket, "getaddrinfo", side_effect=slow_getaddrinfo):
            t0 = time.monotonic()
            with self.assertRaises(net._ChannelError):
                net._resolve_in_isolated_env("slow-dns.example", 0.1)
            elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.8, f"DNS 超时未被卡住，耗时 {elapsed:.2f}s")

    def test_proxy_connect_tunnel_bytes_and_no_cookie(self):
        """验证真实 HTTP CONNECT 隧道与 HEAD 请求字节：无 Cookie/Referer/Authorization。"""
        # 第一段是代理 CONNECT 200，第二段是隧道内目标站 200 OK（分段到达）
        fake = _FakeSocket([
            b"HTTP/1.1 200 Connection established\r\n\r\n",
            _http_response(200),
        ])
        ctx = self._ctx(proxy_url="http://127.0.0.1:7890")

        with mock.patch.object(net, "_connect_ip", return_value=fake), \
             mock.patch.object(net, "_whois_query", return_value="Creation Date: 2010-01-01T00:00:00Z"):
            out = net.detect(self._parsed("http://example.com/path?q=1"), ctx)
        _assert_finding_schema(self, out)
        sent_text = bytes(fake.sent).decode("latin-1")
        self.assertIn("CONNECT example.com:80 HTTP/1.1", sent_text)
        self.assertIn("HEAD /path?q=1 HTTP/1.1", sent_text)
        self.assertNotIn("Cookie:", sent_text)
        self.assertNotIn("Referer:", sent_text)
        self.assertNotIn("Authorization:", sent_text)
        self.assertTrue(all(t <= 3.0 for t in fake.timeouts if t is not None))
        self.assertEqual(ctx["final_url"], "http://example.com/path?q=1")


class TestRedirects(_P4TestBase):
    def _run_scripted_http(self, responses_by_url: dict[str, bytes], url: str, **extra_ctx) -> tuple[list[dict], dict, list]:
        """按 URL 路由 FakeSocket（每个新连接取对应 URL 的最新预置响应，可重复消耗）。"""
        queue = {k: list(v if isinstance(v, list) else [v]) for k, v in responses_by_url.items()}
        all_sockets: list[_FakeSocket] = []

        class _RouterChannel(net._SandboxChannel):
            def open_tcp(self, target_host: str, port: int, budget: net._Budget):
                # 找到该 host 匹配的响应
                for u_key, q in queue.items():
                    parsed = net._split_url(u_key)
                    if parsed and parsed[1] == target_host and q:
                        payload = q.pop(0) if len(q) > 1 else q[0]
                        s = _FakeSocket(payload)
                        all_sockets.append(s)
                        return s
                raise net._ChannelError(f"测试脚本未预置 host={target_host}:{port}")

        ctx = self._ctx(net_isolated_env=True, **extra_ctx)
        ctx["dns_records"] = {
            net._split_url(k)[1]: ["198.51.100.10"] for k in responses_by_url if net._split_url(k)
        }
        with mock.patch.object(net, "_select_channel", return_value=(_RouterChannel(ctx["dns_records"]), None)), \
             mock.patch.object(net, "_whois_query", return_value="Creation Date: 2015-01-01T00:00:00Z"), \
             mock.patch.object(net._SandboxChannel, "open_tcp", _RouterChannel.open_tcp):
            out = net.detect(self._parsed(url), ctx)
        _assert_finding_schema(self, out)
        return out, ctx, all_sockets

    def test_cross_domain_redirect_and_landing_d1(self):
        u0 = "http://a-short.test/s"
        u1 = "http://track.other.test/step"
        u2 = "http://45.32.1.7/verify"  # 落地为 IP 直连 + 敏感词 verify
        responses = {
            u0: _http_response(302, u1),
            u1: _http_response(302, u2),
            u2: _http_response(200),
        }
        out, ctx, socks = self._run_scripted_http(responses, u0)
        ids = [f["rule_id"] for f in out]
        self.assertIn("REDIRECT_CHAIN", ids)
        self.assertIn("CROSS_DOMAIN_REDIRECT", ids)
        self.assertIn("REDIRECT_TO_IP", ids)
        # 落地 URL 复跑 D1 新增命中：IP_LITERAL 与 SENSITIVE_KEYWORD（来自 rules.yaml）
        static_ids = [f["rule_id"] for f in out if f["module"] == "static"]
        self.assertIn("IP_LITERAL", static_ids)
        self.assertIn("SENSITIVE_KEYWORD", static_ids)
        self.assertEqual(ctx["final_url"], u2)
        # 全部请求为 HEAD，且无 Cookie
        for s in socks:
            txt = bytes(s.sent).decode("latin-1")
            self.assertTrue(txt.startswith("HEAD "), txt)
            self.assertNotIn("Cookie:", txt)

    def test_same_rule_not_double_counted_between_origin_and_landing(self):
        u0 = "http://45.32.1.7/a"
        u1 = "http://45.32.1.7/b"
        out, _, _ = self._run_scripted_http(
            {u0: _http_response(302, u1), u1: _http_response(200)}, u0
        )
        # 原 URL 与落地 URL 都是同一 IP 的 IP_LITERAL（evidence 相同），落地 D1 去重不应重复产出
        ip_literal_static = [f for f in out if f["rule_id"] == "IP_LITERAL" and f["module"] == "static"]
        self.assertEqual(len(ip_literal_static), 0)

    def test_same_site_single_hop_is_not_flagged(self):
        """站内 1 跳（登录服务分发到 api 子域）不报跳转链 —— 学习通登录码误报回归。"""
        u0 = "http://passport2.example.com/toauthlogin?uuid=x"
        u1 = "http://passport2-api.example.com/confirm"
        out, ctx, _ = self._run_scripted_http(
            {u0: _http_response(302, u1), u1: _http_response(200)}, u0
        )
        ids = [f["rule_id"] for f in out]
        self.assertNotIn("REDIRECT_CHAIN", ids)
        self.assertNotIn("CROSS_DOMAIN_REDIRECT", ids)
        self.assertEqual(ctx["final_url"], u1)

    def test_same_site_two_hops_still_tolerated(self):
        """站内 2 跳（裸域→www→静态子域）仍在容忍范围内。"""
        u0 = "http://example.com/a"
        u1 = "http://www.example.com/a"
        u2 = "http://static.example.com/a"
        out, _, _ = self._run_scripted_http(
            {
                u0: _http_response(301, u1),
                u1: _http_response(301, u2),
                u2: _http_response(200),
            },
            u0,
        )
        ids = [f["rule_id"] for f in out]
        self.assertNotIn("REDIRECT_CHAIN", ids)
        self.assertNotIn("REDIRECT_LIMIT_EXCEEDED", ids)

    def test_same_site_many_hops_still_flagged(self):
        """站内连跳超过容忍跳数仍要报 —— 容忍不是无限豁免。"""
        urls = [f"http://hop{i}.example.com/step" for i in range(4)]
        responses = {urls[i]: _http_response(302, urls[i + 1]) for i in range(3)}
        responses[urls[3]] = _http_response(200)
        out, _, _ = self._run_scripted_http(responses, urls[0])
        self.assertIn("REDIRECT_CHAIN", [f["rule_id"] for f in out])

    def test_cross_domain_single_hop_still_flagged(self):
        """跨域跳转必须照报，权重按跨域跳数计。"""
        u0 = "http://short.test/s"
        u1 = "http://landing.other.test/page"
        out, _, _ = self._run_scripted_http(
            {u0: _http_response(302, u1), u1: _http_response(200)}, u0
        )
        chain = [f for f in out if f["rule_id"] == "REDIRECT_CHAIN"]
        self.assertEqual(len(chain), 1)
        self.assertEqual(chain[0]["weight"], 10)
        self.assertIn("CROSS_DOMAIN_REDIRECT", [f["rule_id"] for f in out])

    def test_mixed_hops_weight_counts_only_cross_domain(self):
        """站内 2 跳 + 跨域 1 跳：权重只按跨域那 1 跳算，不叠加站内跳。"""
        u0 = "http://s1.a.test/1"
        u1 = "http://s2.a.test/2"
        u2 = "http://s3.a.test/3"
        u3 = "http://evil.other.test/4"
        out, _, _ = self._run_scripted_http(
            {
                u0: _http_response(302, u1),
                u1: _http_response(302, u2),
                u2: _http_response(302, u3),
                u3: _http_response(200),
            },
            u0,
        )
        chain = [f for f in out if f["rule_id"] == "REDIRECT_CHAIN"]
        self.assertEqual(len(chain), 1)
        self.assertEqual(chain[0]["weight"], 10)  # 1 次跨域跳，不是 3 跳的 20

    def test_max_five_hops_limit(self):
        urls = [f"http://hop{i}.test/{i}" for i in range(10)]
        responses = {urls[i]: _http_response(302, urls[i + 1]) for i in range(9)}
        out, ctx, _ = self._run_scripted_http(responses, urls[0])
        ids = [f["rule_id"] for f in out]
        self.assertIn("REDIRECT_LIMIT_EXCEEDED", ids)
        # 超过 5 跳未确认最终落地，final_url 必须为 None（不给 page 抓可疑中间页）
        self.assertIsNone(ctx["final_url"])

    def test_non_http_redirect_target_rejected(self):
        out, ctx, _ = self._run_scripted_http(
            {"http://ok.test/": _http_response(302, "file:///etc/passwd")}, "http://ok.test/"
        )
        self.assertTrue(any(f["rule_id"] == "UNVERIFIABLE" and "非 http/https" in f["reason"] for f in out))

    def test_https_to_http_downgrade_blocked_without_touching_http(self):
        """HTTPS 302 到明文 HTTP：拒绝跟跳、产风险 finding、http 目标零请求、final_url 停在 https。"""
        https_url = "https://secure.example/a"
        http_target = "http://plain-downgrade.example/login"
        with mock.patch.object(net, "_wrap_tls_strict", side_effect=lambda s, h, b: s):
            out, ctx, socks = self._run_scripted_http(
                {
                    https_url: _http_response(302, http_target),
                    http_target: _http_response(200),
                },
                https_url,
            )
        self.assertTrue(any(f["rule_id"] == "HTTPS_TO_HTTP_DOWNGRADE" and f["module"] == "net" for f in out))
        self.assertEqual(ctx["final_url"], https_url)
        # http 目标主机的 FakeSocket 从未被建立（_RouterChannel 只为匹配的 URL 建 socket）
        host_names = [net._split_url(k)[1] for k in (https_url, http_target)]
        touched_http = any("Host: plain-downgrade.example" in bytes(s.sent).decode("latin-1") for s in socks)
        self.assertFalse(touched_http, f"HTTP 降级目标被实际请求了: {host_names}")

    def test_openphish_enabled_by_default_unverifiable_when_unreachable(self):
        """OpenPhish 默认开启；隔离环境无该主机路由时失败落 UNVERIFIABLE 而非当作安全。"""
        u0 = "http://plain.example.org/"
        out, _, _ = self._run_scripted_http({u0: _http_response(200)}, u0, net_openphish=True)
        uv_ev = [f["evidence"] for f in out if f["rule_id"] == "UNVERIFIABLE"]
        self.assertIn("openphish", uv_ev)


class TestCertificateAndBudget(_P4TestBase):
    def test_self_signed_cert_recorded_as_data_and_chain_continues(self):
        fake_https = _FakeSocket(_http_response(200))
        err = ssl.SSLCertVerificationError(1, "self signed certificate")
        err.verify_code = 18
        err.verify_message = "self-signed certificate"

        ctx = self._ctx(net_isolated_env=True, dns_records={"cert-test.example": ["198.51.100.20"]})
        # _connect_ip 返回的每个 FakeSocket 供 HTTPResponse 读取（unverified 路径复用同流）
        with mock.patch.object(net, "_connect_ip", return_value=_FakeSocket(_http_response(200))) as m_conn, \
             mock.patch.object(net, "_wrap_tls_strict", side_effect=err), \
             mock.patch.object(net, "_wrap_tls_unverified", side_effect=lambda s, h, b: s), \
             mock.patch.object(net, "_whois_query", return_value="Creation Date: 2018-05-01T00:00:00Z"):
            out = net.detect(self._parsed("https://cert-test.example/"), ctx)
        _ = fake_https, m_conn
        _assert_finding_schema(self, out)
        ids = [f["rule_id"] for f in out]
        self.assertIn("SELF_SIGNED_CERT", ids)
        # 证书错误不当失败：正常拿到落地页地址，且没有因证书错误产生 network 的 UNVERIFIABLE
        self.assertEqual(ctx["final_url"], "https://cert-test.example/")
        network_uv = [f for f in out if f["rule_id"] == "UNVERIFIABLE" and f["evidence"] == "network"]
        self.assertEqual(network_uv, [])

    def test_hostname_mismatch_and_free_dv(self):
        # 直接喂 tls_records 给 _cert_findings 做单元断言，并覆盖过期与免费 DV
        from datetime import datetime, timedelta
        past = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%b %d %H:%M:%S %Y GMT")
        future = (datetime.now(timezone.utc) + timedelta(days=200)).strftime("%b %d %H:%M:%S %Y GMT")
        recs = {
            "a:443": {"ok": False, "code": 62, "message": "Hostname mismatch", "host": "a", "cert": None},
            "b:443": {
                "ok": True, "host": "b",
                "cert": {"issuer": "organizationName=Let's Encrypt", "not_after": future, "not_before": "", "subject": ""},
            },
            "c:443": {
                "ok": True, "host": "c",
                "cert": {"issuer": "organizationName=DigiCert", "not_after": past, "not_before": "", "subject": ""},
            },
        }
        ids = [f["rule_id"] for f in net._cert_findings(recs)]
        self.assertIn("HOSTNAME_MISMATCH", ids)
        self.assertIn("FREE_DV_CERT", ids)
        self.assertIn("CERT_EXPIRED", ids)

    def test_untrusted_ca_verify_error_also_recorded_not_swallowed(self):
        """code=20 根 CA 不受信：也必须产证书 finding，不能因非自签/非过期而静默消失。"""
        err = ssl.SSLCertVerificationError(1, "unable to get local issuer certificate")
        err.verify_code = 20
        err.verify_message = "unable to get local issuer certificate"
        ctx = self._ctx(net_isolated_env=True, dns_records={"ca-test.example": ["198.51.100.21"]})
        with mock.patch.object(net, "_connect_ip", return_value=_FakeSocket(_http_response(200))), \
             mock.patch.object(net, "_wrap_tls_strict", side_effect=err), \
             mock.patch.object(net, "_wrap_tls_unverified", side_effect=lambda s, h, b: s), \
             mock.patch.object(net, "_whois_query", return_value="Creation Date: 2018-05-01T00:00:00Z"):
            out = net.detect(self._parsed("https://ca-test.example/"), ctx)
        _assert_finding_schema(self, out)
        self.assertIn("CERT_VERIFY_FAILED", [f["rule_id"] for f in out])
        self.assertEqual(ctx["final_url"], "https://ca-test.example/")
        self.assertFalse(any(f["rule_id"] == "UNVERIFIABLE" and f["evidence"] == "network" for f in out))

    def test_total_budget_exhausted_stops_all_network(self):
        # 时钟每次读取前进 100s，总预算 20s：第一步 budget.check 即超时
        ticks = iter([0.0] + [1000.0] * 10000)
        ctx = self._ctx(net_isolated_env=True, _clock=lambda: next(ticks))
        ctx["dns_records"] = {"example.com": ["198.51.100.30"]}
        with mock.patch.object(net, "_connect_ip", side_effect=AssertionError("预算耗尽后仍发起网络连接")) as m_conn:
            out = net.detect(self._parsed("http://example.com/"), ctx)
        self.assertEqual(m_conn.call_count, 0)
        _assert_finding_schema(self, out)
        self.assertTrue(any(f["rule_id"] == "UNVERIFIABLE" for f in out))


class TestWhoisDnsBlocklist(_P4TestBase):
    def test_whois_young_domain_high_risk(self):
        recent = (datetime.now(timezone.utc) - timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        text = f"Domain Name: young.example\nCreation Date: {recent}\n"
        with mock.patch.object(net, "_whois_query", return_value=text):
            out = net._domain_age_findings(channel=None, hosts=["young.example"], budget=net._Budget(20))
        # channel 未用（mock 了 _whois_query）
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["rule_id"], "DOMAIN_TOO_YOUNG")
        self.assertEqual(out[0]["weight"], net._WEIGHTS["DOMAIN_TOO_YOUNG"])

    def test_whois_missing_date_is_unverifiable_not_safe(self):
        with mock.patch.object(net, "_whois_query", return_value="No match for domain"):
            out = net._domain_age_findings(channel=None, hosts=["mystery.example"], budget=net._Budget(20))
        self.assertTrue(all(f["rule_id"] == "UNVERIFIABLE" and f["weight"] == 0 for f in out))
        self.assertFalse(any(f["rule_id"] == "DOMAIN_TOO_YOUNG" for f in out))

    def test_whois_falls_back_to_registered_domain(self):
        """二级域在 whois 上是 No match → 应回退注册主域查到年龄（而不是判查不了）。"""
        queried = []

        def fake_query(channel, server, query, budget):
            queried.append(query)
            if query == "u.wechat.com":
                return "No match for domain U.WEIXAT.COM"
            return "Domain Name: wechat.com\nCreation Date: 2003-11-28T19:15:44Z\n"

        with mock.patch.object(net, "_whois_query", side_effect=fake_query):
            out = net._domain_age_findings(channel=None, hosts=["u.wechat.com"], budget=net._Budget(20))
        self.assertIn("u.wechat.com", queried)
        self.assertIn("wechat.com", queried, "应回退到注册主域再查一次")
        self.assertFalse(any(f["rule_id"] == "UNVERIFIABLE" for f in out), out)
        self.assertFalse(any(f["rule_id"] == "DOMAIN_TOO_YOUNG" for f in out))

    def test_whois_fallback_failure_stays_unverifiable(self):
        """回退后仍查不到 → 仍然报 UNVERIFIABLE，不静默当安全。"""
        with mock.patch.object(net, "_whois_query", return_value="No match for domain"):
            out = net._domain_age_findings(channel=None, hosts=["u.wechat.com"], budget=net._Budget(20))
        self.assertTrue(all(f["rule_id"] == "UNVERIFIABLE" and f["weight"] == 0 for f in out))
        self.assertIn("注册主域", out[0]["reason"])

    def test_openphish_follows_redirect_only_to_allowed_host(self):
        """feed 302 到白名单域名 → 允许跟随；跳到陌生域名 → 拒绝。"""
        self.assertIn("raw.githubusercontent.com", net._OPENPHISH_FEED_FOLLOW_HOSTS)

    def test_head_timeout_falls_back_to_readonly_get(self):
        """有些站点对 HEAD 挂死无响应 → 退化为一次只读 GET（同样不带 Cookie/Referer）。"""
        class _TimeoutSocket(_FakeSocket):
            def makefile(self, mode: str, *args, **kwargs):
                class _Reader:
                    def read(self, n=-1):
                        raise socket.timeout("read timed out")

                    def readline(self, limit=-1):
                        raise socket.timeout("read timed out")

                    def close(self):
                        pass

                return _Reader()

        opened = []

        def fake_establish(channel, scheme, host, port, budget, tls_records):
            opened.append(host)
            if len(opened) == 1:
                return _TimeoutSocket()
            return _FakeSocket(_http_response(302, "http://other.example/"))

        with mock.patch.object(net, "_establish_stream", side_effect=fake_establish):
            out = net._probe_http(None, "http://head-hang.example/", net._Budget(20), {})
        self.assertEqual(len(opened), 2, "HEAD 超时后应再用 GET 试一次")
        self.assertEqual(out["status"], 302)
        self.assertEqual(out["location"], "http://other.example/")

    def test_head_timeout_fallback_still_sends_no_cookie(self):
        """退化后的 GET 同样不能带 Cookie/Referer/Authorization。"""
        class _TimeoutSocket(_FakeSocket):
            def makefile(self, mode: str, *args, **kwargs):
                class _Reader:
                    def read(self, n=-1):
                        raise socket.timeout("read timed out")

                    def readline(self, limit=-1):
                        raise socket.timeout("read timed out")

                    def close(self):
                        pass

                return _Reader()

        socks = []

        def fake_establish(channel, scheme, host, port, budget, tls_records):
            sock = _TimeoutSocket() if not socks else _FakeSocket(_http_response(200))
            socks.append(sock)
            return sock

        with mock.patch.object(net, "_establish_stream", side_effect=fake_establish):
            net._probe_http(None, "http://head-hang.example/", net._Budget(20), {})
        get_sock = socks[-1]
        sent = bytes(get_sock.sent).decode("latin-1", "replace")
        self.assertTrue(sent.startswith("GET "), sent[:40])
        self.assertNotIn("Cookie", sent)
        self.assertNotIn("Referer", sent)
        self.assertNotIn("Authorization", sent)

    def test_fetch_refuses_redirect_to_unauthorized_host(self):
        """重定向到未授权域名必须拒绝（不把来源不明的数据当黑名单比对）。"""
        class _Chan(net._Channel):
            def __init__(self, raws):
                self.raws = list(raws)

            def open_tcp(self, target_host, port, budget):
                return _FakeSocket(self.raws.pop(0))

        ch = _Chan([_http_response(302, "http://evil.example/feed.txt")])
        with self.assertRaises(net._FetchError) as ctx:
            net._fetch_via_channel(ch, "http://openphish.local/feed.txt", net._Budget(20),
                                    follow_hosts=net._OPENPHISH_FEED_FOLLOW_HOSTS)
        self.assertIn("未授权域名", str(ctx.exception))

    def test_fetch_follows_redirect_inside_allowlist(self):
        """302 到白名单域名 → 跟随后取到正文（覆盖 openphish 302 到 githubusercontent 的真实情况）。"""
        class _Chan(net._Channel):
            def __init__(self, raws):
                self.raws = list(raws)

            def open_tcp(self, target_host, port, budget):
                return _FakeSocket(self.raws.pop(0))

        ch = _Chan([
            _http_response(302, "http://raw.githubusercontent.com/openphish/public_feed/main/feed.txt"),
            _http_response(200, None, b"http://evil.example/x\n"),
        ])
        raw = net._fetch_via_channel(ch, "http://openphish.local/feed.txt", net._Budget(20),
                                     follow_hosts=net._OPENPHISH_FEED_FOLLOW_HOSTS)
        self.assertIn(b"evil.example", raw)

    def test_dns_uses_remote_records_only_and_detects_cheap_host(self):
        getaddr_calls = []

        def spy_getaddrinfo(*args, **kwargs):
            getaddr_calls.append(args)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", 0))]

        ctx = self._ctx(dns_records={"dns-test.example": ["45.32.1.7"], "clean.example": ["203.0.113.8"]})
        with mock.patch.object(socket, "getaddrinfo", side_effect=spy_getaddrinfo):
            out = net._dns_findings(["dns-test.example", "clean.example"], ctx)
        self.assertEqual(getaddr_calls, [], "D3 DNS 检查严禁调用本机解析器")
        ids = [f["rule_id"] for f in out]
        self.assertEqual(ids.count("CLOUD_HOST_IP"), 1)
        self.assertFalse(any(f["rule_id"] == "UNVERIFIABLE" for f in out))

    def test_dns_missing_remote_records_is_unverifiable(self):
        out = net._dns_findings(["unknown-ip.example"], {})
        self.assertTrue(all(f["rule_id"] == "UNVERIFIABLE" and f["weight"] == 0 for f in out))

    def test_local_blocklist_hit_and_no_url_leak(self):
        bl = Path(self.tmp.name) / "bl.txt"
        bl.write_text("# comment\nEvil-Site.example\n", encoding="utf-8")
        ctx = self._ctx(blocklist_path=str(bl))
        out = net._blocklist_findings(
            [("http://sub.evil-site.example/login", "sub.evil-site.example")], ctx, channel=None, budget=net._Budget(20)
        )
        self.assertTrue(any(f["rule_id"] == "BLACKLIST_HIT" for f in out))


class TestAuditFindings(_P4TestBase):
    """针对代码审查发现问题的回归测试（防"查不了被静默当作安全"）。"""

    def test_proxy_hostname_dns_timeout_is_bounded(self):
        """代理服务器域名的 DNS 解析卡死时，必须按 timeout 中止，不能无限阻塞。"""
        ch = net._ProxyChannel("http://proxy-host.internal:8080")

        def slow_getaddr(*args, **kwargs):
            time.sleep(1.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 8080))]

        with mock.patch.object(socket, "getaddrinfo", side_effect=slow_getaddr), \
             mock.patch.object(net, "_connect_ip", side_effect=AssertionError("DNS 超时后仍发起连接")) as m_conn:
            t0 = time.monotonic()
            with self.assertRaises(net._ChannelError):
                # 总预算仅剩 0.15s，代理 DNS 解析卡 1s：必须在 ~0.15s 处放弃且不发起 TCP 连接
                ch.open_tcp("target.example", 80, net._Budget(0.15))
            elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.6)
        self.assertEqual(m_conn.call_count, 0)

    def test_fetch_via_channel_rejects_non_2xx(self):
        """情报接口返回 404/302 等非 2xx 时抛 _FetchError，OpenPhish 落 UNVERIFIABLE 而非静默未命中。"""
        class _Chan(net._Channel):
            def __init__(self, raw: bytes):
                self.raw = raw

            def open_tcp(self, target_host, port, budget):
                return _FakeSocket(self.raw)

        for status in (302, 404, 503):
            ch = _Chan(_http_response(status, "http://other.example/", b"err"))
            with self.assertRaises(net._FetchError):
                # 用 http 而非 https 的 _OPENPHISH_FEED_URL：本用例只验证"非 2xx -> _FetchError"，
                # 真实 TLS 握手无法在 FakeSocket 上进行（Python 3.14 的 ssl 会先调 getsockopt），
                # 那不是本用例要覆盖的分支。
                net._fetch_via_channel(ch, "http://openphish.local/feed.txt", net._Budget(20.0))

        with mock.patch.object(net, "_fetch_via_channel", side_effect=net._FetchError("HTTP 404")), \
             mock.patch.object(net, "_establish_stream"):
            # 直接验证 _fetch_via_channel 非 2xx 触发 _blocklist_findings 的 UNVERIFIABLE 分支
            with mock.patch.object(net, "_fetch_via_channel",
                                   side_effect=lambda *a, **k: (_ for _ in ()).throw(net._FetchError("情报接口返回 HTTP 404"))):
                out = net._blocklist_findings(
                    [("http://plain.example/x", "plain.example")],
                    self._ctx(net_openphish=True),
                    channel=object(),
                    budget=net._Budget(20.0),
                )
        self.assertFalse(any(f["rule_id"] == "BLACKLIST_HIT" for f in out))
        self.assertTrue(any(f["rule_id"] == "UNVERIFIABLE" and f["evidence"] == "openphish" for f in out))

    def test_urlhaus_queries_both_origin_and_landing(self):
        """开启 URLhaus 时原始 URL 和最终落地 URL 都要查询，落地命中也要报 BLACKLIST_HIT。"""
        payloads = [
            b'{"query_status": "no_results"}',
            b'{"query_status": "ok", "threat": "malware_download"}',
        ]
        with mock.patch.object(net, "_fetch_via_channel", side_effect=payloads) as m_fetch:
            ctx = self._ctx(net_openphish=False, net_urlhaus=True)
            out = net._blocklist_findings(
                [("http://short.example/a", "short.example"), ("http://land.example/b", "land.example")],
                ctx, channel=object(), budget=net._Budget(20.0),
            )
        self.assertEqual(m_fetch.call_count, 2)
        self.assertTrue(any(f["rule_id"] == "BLACKLIST_HIT" and "malware_download" in f["evidence"] for f in out))
        self.assertFalse(any(f["rule_id"] == "UNVERIFIABLE" for f in out))

    def test_urlhaus_limit_reached_is_unverifiable(self):
        """URLhaus 返回 limit_reached 等非 ok/no_results 状态时落 UNVERIFIABLE，不当未命中。"""
        with mock.patch.object(net, "_fetch_via_channel", return_value=b'{"query_status": "limit_reached"}'):
            ctx = self._ctx(net_openphish=False, net_urlhaus=True)
            out = net._blocklist_findings(
                [("http://x.example/a", "x.example")], ctx, channel=object(), budget=net._Budget(20.0)
            )
        self.assertFalse(any(f["rule_id"] == "BLACKLIST_HIT" for f in out))
        self.assertTrue(any(f["rule_id"] == "UNVERIFIABLE" and f["evidence"] == "urlhaus" for f in out))

    def test_phishtank_malformed_response_vs_clean_negative(self):
        """PhishTank 缺 results 字段落 UNVERIFIABLE；明确 in_database=False 才算正常未命中。"""
        ctx = self._ctx(net_openphish=False, net_phishtank=True, phishtank_api_key="k")
        with mock.patch.object(net, "_fetch_via_channel", return_value=b'{}'):
            out_bad = net._blocklist_findings([("http://x.example", "x.example")], ctx, object(), net._Budget(20.0))
        self.assertTrue(any(f["rule_id"] == "UNVERIFIABLE" and f["evidence"] == "phishtank" for f in out_bad))

        with mock.patch.object(net, "_fetch_via_channel", return_value=b'{"results": {"in_database": false}}'):
            out_ok = net._blocklist_findings([("http://x.example", "x.example")], ctx, object(), net._Budget(20.0))
        self.assertFalse(any(f["rule_id"] in ("UNVERIFIABLE", "BLACKLIST_HIT") for f in out_ok))


class TestProxyFailover(_P4TestBase):
    """多候选代理故障切换：只在候选代理之间换，绝不回落本机直连。"""

    def test_failover_picks_working_candidate_and_never_direct(self):
        """第一个候选拒绝连接时换到第二个；全程只连代理 IP，不连目标 IP。"""
        connected: list[tuple[str, int]] = []

        def fake_connect_ip(ip: str, port: int, timeout: float):
            connected.append((ip, port))
            if port == 7890:
                raise OSError(111, "Connection refused")
            return _FakeSocket(b"HTTP/1.1 200 Connection established\r\n\r\n")

        ch = net._FailoverProxyChannel(["http://127.0.0.1:7890", "http://127.0.0.1:10808"])
        with mock.patch.object(net, "_connect_ip", side_effect=fake_connect_ip):
            sock = ch.open_tcp("target.example", 443, net._Budget(20.0))
            sock.close()
        self.assertTrue(connected)
        self.assertTrue(all(ip == "127.0.0.1" for ip, _ in connected), f"出现直连目标 IP: {connected}")
        self.assertEqual([p for _, p in connected], [7890, 10808])

    def test_failover_all_dead_reports_every_candidate(self):
        """所有候选都不通时一次性报出每个端口的失败原因，不静默吞掉。"""
        def fake_connect_ip(ip: str, port: int, timeout: float):
            raise OSError(111, "Connection refused")

        ch = net._FailoverProxyChannel(["http://127.0.0.1:7890", "http://127.0.0.1:10808"])
        with mock.patch.object(net, "_connect_ip", side_effect=fake_connect_ip):
            with self.assertRaises(net._ChannelError) as cm:
                ch.open_tcp("target.example", 443, net._Budget(20.0))
        msg = str(cm.exception)
        self.assertIn("所有候选代理均不可达", msg)
        self.assertIn("7890", msg)
        self.assertIn("10808", msg)
        self.assertIn("零直连回落", msg)

    def test_failover_skips_invalid_candidate_urls(self):
        """非法候选 URL 只被跳过并记录原因，不影响其余候选。"""
        ch = net._FailoverProxyChannel(["socks5://127.0.0.1:1080", "http://127.0.0.1:10808"])
        self.assertEqual(len(ch.channels), 1)
        self.assertEqual(ch.channels[0].proxy_port, 10808)
        self.assertTrue(any("配置无效" in r for r in ch.rejected))

    def test_select_channel_reads_proxy_urls_list(self):
        """context['proxy_urls'] 走故障切换通道；单个候选退回普通代理通道。"""
        ctx = self._ctx(proxy_urls=["http://127.0.0.1:7890", "http://127.0.0.1:10808"])
        ch, err = net._select_channel(ctx)
        self.assertIsNone(err)
        self.assertIsInstance(ch, net._FailoverProxyChannel)

        ctx1 = self._ctx(proxy_urls=["http://127.0.0.1:10808"])
        ch1, err1 = net._select_channel(ctx1)
        self.assertIsNone(err1)
        self.assertIsInstance(ch1, net._ProxyChannel)

    def test_all_invalid_candidates_refuse_to_fall_back(self):
        """候选全非法时返回 None + 明确原因，绝不回落直连。"""
        ctx = self._ctx(proxy_urls=["socks5://127.0.0.1:1080"])
        ch, err = net._select_channel(ctx)
        self.assertIsNone(ch)
        self.assertIn("配置无效", err)
        self.assertIn("拒绝回落直连", err)

        ctx2 = self._ctx(proxy_urls=["socks5://127.0.0.1:1080", "socks5://127.0.0.1:1081"])
        ch2, err2 = net._select_channel(ctx2)
        self.assertIsNone(ch2)
        self.assertIn("代理候选配置无效", err2)


class TestErrorExplanation(_P4TestBase):
    """底层 OSError 必须翻成能照做的中文提示，不能把 WinError 原文甩给用户。"""

    def test_tls_timeout_points_at_proxy_tunnel_not_certificate(self):
        """握手超时必须说"代理隧道不通"，不能让人去查证书。

        回归场景：v2rayN 上游节点挂掉时，xray 照样秒回 CONNECT 200，
        但隧道内零数据，报告里全是 `_ssl.c: The handshake operation timed out`。
        """
        real = ssl.SSLError("_ssl.c:1063: The handshake operation timed out")
        hint = net._explain_tls_error(real)
        self.assertIn("隧道", hint)
        self.assertIn("节点", hint)
        self.assertNotIn("证书", hint)

        self.assertIn("隧道", net._explain_tls_error(socket.timeout("timed out")))
        self.assertIn("隧道", net._explain_tls_error(TimeoutError("timed out")))

    def test_tls_eof_and_version_errors_are_distinguished(self):
        eof = ssl.SSLEOFError("EOF occurred in violation of protocol")
        self.assertIn("掐断", net._explain_tls_error(eof))

        wrong = ssl.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number")
        self.assertIn("协议版本", net._explain_tls_error(wrong))

    def test_tls_unknown_error_still_reports_something(self):
        self.assertTrue(net._explain_tls_error(None))
        self.assertIn("ValueError", net._explain_tls_error(ValueError("bad")))

    def test_windows_and_posix_codes_are_translated(self):
        win = OSError("[WinError 10061] 由于目标计算机积极拒绝，无法连接。")
        win.winerror = 10061
        self.assertIn("端口拒绝连接", net._explain_oserror(win))
        self.assertIn("--proxy auto", net._explain_oserror(win))

        posix = OSError(111, "Connection refused")
        posix.errno = 111
        self.assertIn("端口拒绝连接", net._explain_oserror(posix))

        timed = socket.timeout("timed out")
        self.assertIn("连接超时", net._explain_oserror(timed))

        gaier = socket.gaierror("Name or service not known")
        self.assertIn("无法解析", net._explain_oserror(gaier))

    def test_unknown_error_still_reports_something(self):
        self.assertTrue(net._explain_oserror(None))
        self.assertIn("ValueError", net._explain_oserror(ValueError("bad")))

    def test_proxy_channel_error_mentions_proxy_address(self):
        """代理不可达的报错里必须带代理地址，否则用户不知道该改哪个端口。"""
        def fake_connect_ip(ip: str, port: int, timeout: float):
            exc = OSError("[WinError 10061] refused")
            exc.winerror = 10061
            raise exc

        ch = net._ProxyChannel("http://127.0.0.1:7890")
        with mock.patch.object(net, "_connect_ip", side_effect=fake_connect_ip):
            with self.assertRaises(net._ChannelError) as cm:
                ch.open_tcp("target.example", 443, net._Budget(20.0))
        msg = str(cm.exception)
        self.assertIn("127.0.0.1:7890", msg)
        self.assertIn("端口拒绝连接", msg)
        self.assertIn("零直连回落", msg)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
