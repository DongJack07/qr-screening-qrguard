# -*- coding: utf-8 -*-
"""P4 网络取证（D2 跳转链 + D3 域名与证书）—— 主人：D
契约见 docs/interfaces.md 第 3 节：detect(parsed, context) -> list[dict]，
本模块 finding 固定五键 module / rule_id / weight / reason / evidence 且 module="net"
（落地 URL 复跑 D1 时复用 static.detect 的结果，其 module 保持 "static" 以便溯源）。

============================= 安全访问原则 =============================
"timeout=3，永不裸连" 拆成四件事落实：
1. 连接超时：TCP connect、TLS 握手、HTTP 响应读写每段独立 <= _STEP_TIMEOUT(3s)；
   超时只 settimeout 到具体 socket，禁用全局 socket.setdefaulttimeout；
2. 总预算：一次 detect 共吃一个 deadline（默认 20s，context["net_time_budget"] 可调），
   每步实际超时 = min(3s, 剩余预算)，预算耗尽立即停止剩余网络动作并落 UNVERIFIABLE；
3. 零直连回落：所有出站只走唯一的 _Channel 抽象（_ProxyChannel / _SandboxChannel）；
   代理不可达/CONNECT 被拒绝不回落本机直连；https 失败绝不降级成明文 http；
4. 零 DNS 泄露：底层 _connect_ip 只接受 IP 字面量，目标域名绝不传给本机解析器；
   - 代理模式：CONNECT 把域名原样交给代理远端解析，本机只解析代理服务器自身地址；
   - 隔离模式：只 connect IP 字面量；域名 IP 优先取 context["dns_records"]，缺省在隔离
     环境边界内解析（带 3s 超时），解析不发生在本机/宿主机；
   - D3 的 DNS 检查优先消费 context["dns_records"]；隔离环境下缺省在隔离边界内解析；
     非隔离的严格模式绝不解析目标域名，落 UNVERIFIABLE。

另三条红线：
- allow_redirects=False：手写 HTTP/1.1 请求（http.client 只解析响应，不自动跟跳），
  手动跟跳最多 5 跳，且只跟 http/https；禁止从 HTTPS 降级跳到明文 HTTP（拒绝跟跳）；
- 不执行 JS、不提交任何表单、不带 Cookie：目标站点只发 HEAD（405/501 补一次只读 GET
  且不读响应体），绝不向目标站点 POST，不带 Cookie / Referer / Authorization；
- 证书错误当数据记录不当失败：先严格 TLS 握手，证书错误记 verify_code/verify_message
  产出对应风险 finding，再经同一通道用不校验证书的上下文继续只读跳转取证；
- 高风险样本放到 docker / 云服务器里跑：默认严格模式（无代理且未显式声明隔离环境）
  一律 UNVERIFIABLE 且不发起任何出站连接；本机自测全部 mock / 本地回环。

黑名单的克制原则：
- 本地库：默认读取 qrguard/rules/blocklist.txt（可选存在），不外发任何数据；
- OpenPhish：默认下载公开 feed 在本地比对（GET，不向第三方发送被检 URL）；
- URLhaus 单条查询需 POST 且会把 URL 发给第三方，默认关闭（context["net_urlhaus"]=True 才启用）；
- PhishTank 需 API key，未开启开关或未提供 key 不查询。

context 支持的扩展键（均为可选，不改动契约字段）：
  net_time_budget: float      总预算秒数，默认 20
  proxy_url: str              http 代理地址，如 "http://127.0.0.1:7890"（或环境变量 QRGUARD_PROXY）
  proxy_urls: list[str]       多个候选代理，按序故障切换（只在候选代理之间换，绝不回落直连）；
                              队长的 `--proxy auto` 把探测结果放这里
  net_isolated_env: bool      显式声明当前运行在隔离环境（docker/云服务器），允许无代理直连 IP
                              （也可用环境变量 QRGUARD_ISOLATED_ENV=1，方便 docker run -e 注入，
                              无需修改队长的 __main__.py；本机默认不设即为严格模式零出站）
  net_require_container: bool 默认 False；为 True（或 QRGUARD_REQUIRE_CONTAINER=1）时强制核验
                              进程位于真实容器内（/.dockerenv 等），否则拒绝隔离直连并落 UNVERIFIABLE
  dns_records: dict           {host: [ip, ...]}，可选的远端预解析 IP 覆盖（优先于隔离环境内 DNS）
  blocklist_path: str         本地黑名单文件路径覆盖
  net_openphish: bool         默认 True，下载 OpenPhish feed 本地比对
  net_urlhaus: bool           默认 False，是否查询 URLhaus 单条接口（需 POST 且外发 URL）
  phishtank_api_key: str      提供后且在 net_phishtank=True 时查询 PhishTank
  net_phishtank: bool         默认 False
  _clock: callable            仅测试注入单调时钟用，默认 time.monotonic
"""
from __future__ import annotations

import base64
import errno
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit

from .. import parse as _parse
from . import static

# ---------------- 安全策略常量（P4 红线） ----------------
_STEP_TIMEOUT = 3.0          # 单步连接/握手/读写硬上限（秒）
_DEFAULT_BUDGET = 20.0       # 一次 detect 的总预算默认秒数
_MAX_HOPS = 5                # 手动跟跳最多 5 跳
# 同注册域内的跳转容忍跳数：不超过该值的纯站内跳转不报 REDIRECT_CHAIN
_SAME_SITE_HOP_TOLERANCE = 2
_MAX_HEADER_BYTES = 16 * 1024
_MAX_FEED_BYTES = 1024 * 1024
_DOMAIN_AGE_DAYS = 90        # 域名注册不足 3 个月（90 天）

_BLOCKLIST_PATH = Path(__file__).resolve().parent.parent / "rules" / "blocklist.txt"
_OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
# feed 现在 302 到 raw.githubusercontent.com 分发；只允许在这几个域名内跟随重定向
_OPENPHISH_FEED_FOLLOW_HOSTS = frozenset({
    "openphish.com",
    "www.openphish.com",
    "raw.githubusercontent.com",
    "githubusercontent.com",
})
_URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
_PHISHTANK_API_URL = "https://check.phishtank.com/api.php"

_USER_AGENT = "qrguard/1.0 (read-only security check)"

# weight 先写常量，P7 统一收编（集中在此便于队长收编）
_WEIGHTS = {
    "REDIRECT_CHAIN": 10,            # 按跨域跳数计，第 2 跳起每多一跳 +5，封顶 25
    "CROSS_DOMAIN_REDIRECT": 20,
    "REDIRECT_LIMIT_EXCEEDED": 25,
    "HTTPS_TO_HTTP_DOWNGRADE": 30,
    "REDIRECT_TO_IP": 25,
    "DOMAIN_TOO_YOUNG": 40,
    "SELF_SIGNED_CERT": 35,
    "HOSTNAME_MISMATCH": 35,
    "CERT_EXPIRED": 20,
    "CERT_VERIFY_FAILED": 25,
    "FREE_DV_CERT": 10,
    "CLOUD_HOST_IP": 10,
    "BLACKLIST_HIT": 50,
}

# 常见免费 DV 证书签发方（低权重线索，不等于恶意）
_FREE_DV_ISSUERS = (
    "let's encrypt", "letsencrypt", "zerossl", "buypass", "google trust services",
)

# 常见廉价云 / VPS 网段（有限样本、低权重线索；不使用 GitHub Pages 等正规共享站段）
_CHEAP_HOST_CIDRS = tuple(
    ipaddress.ip_network(c)
    for c in (
        "45.32.0.0/16",      # Vultr
        "192.3.0.0/16",      # ColoCrossing 廉价 VPS
        "23.95.0.0/16",      # ColoCrossing 廉价 VPS
        "172.245.0.0/16",    # ColoCrossing 廉价 VPS
    )
)

# 常见二级公共后缀（用于跨域判断的注册域近似）
_TWO_PART_SUFFIXES = frozenset({
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "co.uk", "org.uk", "ac.uk", "co.jp", "ne.jp", "or.jp", "co.kr",
    "co.in", "com.au", "net.au", "org.au", "com.hk", "com.tw", "com.sg",
})

# 常见 TLD 的 whois 服务器（未收录的 TLD 先问 IANA 拿 referral）
_TLD_WHOIS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.publicinterestregistry.org",
    "info": "whois.afilias.net",
    "biz": "whois.nic.biz",
    "cn": "whois.cnnic.cn",
    "io": "whois.nic.io",
    "me": "whois.nic.me",
    "co": "whois.nic.co",
    "top": "whois.nic.top",
    "xyz": "whois.nic.xyz",
    "ru": "whois.tcinet.ru",
}
_WHOIS_CREATION_RE = re.compile(
    r"^\s*(?:creation date|created date|created on|created|registered on|"
    r"registration time|domain name commencement date)\s*:\s*(.+?)\s*$",
    re.IGNORECASE | re.MULTILINE,
)


# ================================ 异常类型 ================================

class _BudgetExceeded(Exception):
    """总预算耗尽：立即停止一切网络动作。"""


class _ChannelError(Exception):
    """通道建立失败：禁止回落直连。"""


class _FetchError(Exception):
    """单跳 HTTP/TLS 只读取证失败（证书校验错误不在此列，证书错误当数据）。"""


class _FetchTimeout(_FetchError):
    """单跳请求读超时（可退化为只读 GET 重试；与其他失败区分开）。"""


# ================================ 预算时钟 ================================

class _Budget:
    """单调时钟 deadline：所有出站共用同一个总预算。"""

    def __init__(self, total: float, clock=None, step_timeout: float | None = None):
        self.clock = clock or time.monotonic
        self.total = max(0.0, float(total))
        self.deadline = self.clock() + self.total
        # 单步超时：默认 3s；可用 context["net_step_timeout"] 按网络环境调大
        # （境内直连境外大站时 3s 常常不够，导致本该完成的检查被判"未完成"）
        self.step = float(step_timeout) if step_timeout else _STEP_TIMEOUT

    def remaining(self) -> float:
        return self.deadline - self.clock()

    def step_timeout(self) -> float:
        rem = self.remaining()
        if rem <= 0:
            raise _BudgetExceeded("网络取证总预算耗尽")
        return max(0.001, min(self.step, rem))

    def check(self) -> None:
        self.step_timeout()


# ================================ 底层 TCP（绝不解析目标域名） ================================

def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _connect_ip(ip: str, port: int, timeout: float) -> socket.socket:
    """只对 IP 字面量 connect，全程不调用 getaddrinfo（零目标域名 DNS 查询）。"""
    ip_clean = ip.strip("[]")
    ipaddress.ip_address(ip_clean)  # 非 IP 直接抛 ValueError，从代码上杜绝把域名交给 socket
    family = socket.AF_INET6 if ":" in ip_clean else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((ip_clean, port))
        return sock
    except Exception:
        sock.close()
        raise


def _explain_oserror(exc: BaseException | None) -> str:
    """把裸 OSError 翻成能直接照做的中文提示（Windows WinError / POSIX errno 双覆盖）。

    之前代理不可达直接把 `[WinError 10061] 由于目标计算机积极拒绝` 抛进报告，
    队长看不出是"代理没启动"还是"端口填错"。这里按错误码给出结论 + 下一步。
    """
    if exc is None:
        return "未知错误（未捕获到底层异常）"
    if isinstance(exc, socket.gaierror):
        return "代理地址无法解析（检查代理 URL 里的主机名）"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "连接超时 —— 端口没有监听、被防火墙静默丢弃，或该端口不是 HTTP 代理"
    win = getattr(exc, "winerror", None)
    err = getattr(exc, "errno", None)
    # Windows 的 errno 常量被重映射（如 ECONNREFUSED=107），不能只靠 errno 判；
    # 这里把 WinError / POSIX 原始码 / 本平台 errno 三套都收进来。
    codes = {c for c in (win, err) if c is not None}
    if codes & {10061, 111, errno.ECONNREFUSED}:
        return "端口拒绝连接 —— 代理客户端（v2rayN / Clash 等）没启动，或端口填错；可用 --proxy auto 自动探测"
    if codes & {10060, 110, errno.ETIMEDOUT}:
        return "连接超时 —— 端口被防火墙静默丢弃，或该端口不是 HTTP 代理"
    if codes & {10013, 13, errno.EACCES}:
        return "被本机安全软件 / 防火墙拦截"
    if codes & {10054, 104, errno.ECONNRESET}:
        return "连接被对端重置 —— 该端口可能不是 HTTP 代理（例如是 SOCKS 端口）"
    return f"{exc.__class__.__name__}: {exc}"


def _explain_tls_error(exc: BaseException | None) -> str:
    """把 TLS 握手异常翻成能照做的结论。

    2026-12-30 队长授权：握手超时十有八九不是证书问题，而是**代理隧道断了**——
    v2rayN / xray 这类客户端对上游节点不可达的目标域名照样秒回 `CONNECT 200`，
    但隧道里一个字节都回不来，最终表现就是 `_ssl.c: The handshake operation timed out`。
    旧文案只写「TLS 握手失败（非证书校验类）」，队长会误以为是证书问题去查证书。
    """
    if exc is None:
        return "未知错误（未捕获到底层异常）"
    text = str(exc)
    timed_out = isinstance(exc, (socket.timeout, TimeoutError)) or "timed out" in text.lower()
    if timed_out:
        return (
            "握手超时 —— 代理隧道大概率不通：客户端对上游节点不可达的目标域名照样秒回 "
            "CONNECT 200，但隧道内无任何数据。换个节点或更新订阅后重试"
            "（走代理时也可能只是该目标站点响应慢，可调大 --net-step-timeout）"
        )
    if isinstance(exc, ssl.SSLEOFError) or "EOF occurred" in text:
        return "握手被对端中途掐断 —— 隧道建起来但数据没回来，多为代理上游节点不稳"
    if isinstance(exc, ssl.SSLError) and "WRONG_VERSION" in text.upper():
        return "协议版本不匹配 —— 该端口可能不是 TLS 服务，或被中间设备改写了流量"
    return f"{exc.__class__.__name__}: {exc}"


def _read_until(sock: socket.socket, marker: bytes, limit: int, budget: _Budget) -> bytes:
    buf = bytearray()
    while marker not in buf:
        budget.check()
        sock.settimeout(budget.step_timeout())
        chunk = sock.recv(min(4096, max(1, limit - len(buf))))
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > limit:
            raise _ChannelError("响应头超过大小上限")
    return bytes(buf)


# ================================ 通道层（唯一出站口子） ================================

class _Channel:
    """通道抽象：所有出站连接必须经 open_tcp，实现方保证‘零直连回落’。"""

    def open_tcp(self, target_host: str, port: int, budget: _Budget) -> socket.socket:
        raise NotImplementedError


class _ProxyChannel(_Channel):
    """HTTP CONNECT 代理隧道：目标域名交给代理远端解析，本机不查目标 DNS。"""

    def __init__(self, proxy_url: str):
        parts = urlsplit(proxy_url)
        if parts.scheme.lower() not in ("http", "") or not parts.hostname:
            raise ValueError(f"仅支持 http 代理 URL: {proxy_url!r}")
        self.proxy_host = parts.hostname.strip("[]")
        self.proxy_port = parts.port or 8080
        # 故障切换时用更短的探测超时：候选代理一多，逐个等满 3s 会把总预算烧光。
        self.max_timeout: float | None = None
        self._auth_header = ""
        if parts.username is not None:
            cred = f"{parts.username}:{parts.password or ''}".encode("utf-8")
            token = base64.b64encode(cred).decode("ascii")
            self._auth_header = f"Proxy-Authorization: Basic {token}\r\n"

    def _connect_timeout(self, budget: _Budget) -> float:
        t = budget.step_timeout()
        if self.max_timeout is not None:
            t = min(t, float(self.max_timeout))
        return max(0.001, t)

    def _proxy_ips(self, timeout: float) -> list[str]:
        # 只解析代理服务器自身地址（不泄露目标域名）；代理是 IP 字面量时零解析；
        # 代理域名解析同样受 timeout 硬约束（卡死也不突破 3s / 总预算）。
        if _is_ip_literal(self.proxy_host):
            return [self.proxy_host]
        try:
            return _resolve_in_isolated_env(self.proxy_host, timeout, port=self.proxy_port)
        except _ChannelError as exc:
            raise _ChannelError(f"代理服务器地址解析失败/超时: {exc}") from exc

    def open_tcp(self, target_host: str, port: int, budget: _Budget) -> socket.socket:
        last_exc: Exception | None = None
        ips = self._proxy_ips(self._connect_timeout(budget))
        for ip in ips:
            budget.check()
            sock = None
            try:
                sock = _connect_ip(ip, self.proxy_port, self._connect_timeout(budget))
                target_clean = target_host.strip("[]")
                hostport = f"[{target_clean}]:{port}" if ":" in target_clean else f"{target_clean}:{port}"
                req = (
                    f"CONNECT {hostport} HTTP/1.1\r\n"
                    f"Host: {hostport}\r\n"
                    f"{self._auth_header}"
                    "\r\n"
                ).encode("ascii")
                sock.settimeout(self._connect_timeout(budget))
                sock.sendall(req)
                resp_head = _read_until(sock, b"\r\n\r\n", _MAX_HEADER_BYTES, budget)
                status_line = resp_head.split(b"\r\n", 1)[0]
                parts = status_line.split()
                if len(parts) < 2 or parts[1] != b"200":
                    raise _ChannelError(
                        f"代理 {self.proxy_host}:{self.proxy_port} CONNECT 拒绝: "
                        f"{status_line.decode('latin-1', 'replace')}"
                    )
                return sock
            except (_BudgetExceeded, _ChannelError):
                if sock is not None:
                    sock.close()
                raise
            except (OSError, socket.timeout, TimeoutError) as exc:
                last_exc = exc
                if sock is not None:
                    sock.close()
                continue  # 只尝试下一个代理 IP，绝不回落直连目标
        raise _ChannelError(
            f"代理 {self.proxy_host}:{self.proxy_port} 不可达：{_explain_oserror(last_exc)}"
            "（零直连回落，未直连目标）"
        )


class _FailoverProxyChannel(_Channel):
    """多个候选代理之间故障切换：只在候选代理之间换，**绝不回落本机直连**。

    代理客户端（v2rayN / Clash / 系统代理）端口不固定，队长的 `--proxy auto`
    会给出一串候选。这里按序试，成功的那条会被记住并优先复用，
    失败原因全部保留，最终报错时一次说清哪个端口为什么不行。
    """

    def __init__(self, proxy_urls: list[str], failover_timeout: float = 1.5):
        self.channels: list[_ProxyChannel] = []
        self.rejected: list[str] = []
        for url in proxy_urls:
            try:
                ch = _ProxyChannel(url)
            except Exception as exc:  # noqa: BLE001 - 单个候选非法不影响其他候选
                self.rejected.append(f"{url} 配置无效: {exc}")
                continue
            self.channels.append(ch)
        self._preferred = 0
        self.failover_timeout = failover_timeout

    def open_tcp(self, target_host: str, port: int, budget: _Budget) -> socket.socket:
        if not self.channels:
            detail = "；".join(self.rejected) if self.rejected else "候选列表为空"
            raise _ChannelError(f"没有可用的代理候选（零直连回落，未直连目标）：{detail}")
        errors: list[str] = []
        order = [self._preferred] + [i for i in range(len(self.channels)) if i != self._preferred]
        for idx in order:
            ch = self.channels[idx]
            if idx != self._preferred:
                ch.max_timeout = self.failover_timeout
            try:
                sock = ch.open_tcp(target_host, port, budget)
            except _BudgetExceeded:
                raise
            except _ChannelError as exc:
                errors.append(str(exc))
                continue
            finally:
                if idx != self._preferred:
                    ch.max_timeout = None
            self._preferred = idx
            return sock
        raise _ChannelError("所有候选代理均不可达（零直连回落，未直连目标）：" + "；".join(errors))


def _truthy_flag(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "yes")


def _is_isolated_env(context: dict) -> bool:
    """是否显式声明处于隔离环境（docker/云服务器）：context 或环境变量二选一，默认 False。"""
    return _truthy_flag(context.get("net_isolated_env")) or _truthy_flag(os.environ.get("QRGUARD_ISOLATED_ENV"))


def _is_inside_container() -> bool:
    """检测当前进程是否真实运行在容器内（docker / podman / k8s 等），用于防止宿主机误直连。"""
    for marker in ("/.dockerenv", "/run/.containerenv"):
        if Path(marker).exists():
            return True
    for cgroup_file in ("/proc/1/cgroup", "/proc/self/cgroup"):
        try:
            text = Path(cgroup_file).read_text(encoding="utf-8", errors="ignore").lower()
        except OSError:
            continue
        if any(tag in text for tag in ("docker", "kubepods", "containerd", "podman", "lxc")):
            return True
    return False


def _is_require_container(context: dict) -> bool:
    """是否强制核验容器身份（镜像默认开启）：防止在宿主机误声明隔离环境后直连。"""
    if "net_require_container" in context:
        return _truthy_flag(context.get("net_require_container"))
    return _truthy_flag(os.environ.get("QRGUARD_REQUIRE_CONTAINER"))


def _resolve_in_isolated_env(host: str, timeout: float, port: int | None = None) -> list[str]:
    """带硬超时的 getaddrinfo 封装：用于隔离边界内目标解析，或仅解析代理服务器自身地址。

    getaddrinfo 原生不受 socket.settimeout 约束，可能无限阻塞；用 daemon 线程 + join(timeout)
    卡死等待上限，超时即放弃并抛 _ChannelError，绝不突破 3s / 总预算红线。
    """
    result: list[str] = []
    error: list[Exception] = []

    def _worker():
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            ips = []
            for info in infos:
                ip = info[4][0]
                if ip not in ips:
                    ips.append(ip)
            result.extend(ips)
        except Exception as exc:  # noqa: BLE001 - 线程内异常回传主线程处理
            error.append(exc)

    t = threading.Thread(target=_worker, daemon=True, name="qrguard-isolated-dns")
    t.start()
    t.join(max(0.01, timeout))
    if t.is_alive():
        raise _ChannelError(f"隔离环境内 DNS 解析 {host} 超过 {timeout:.2f}s 超时，已放弃")
    if error:
        raise _ChannelError(f"隔离环境内 DNS 解析 {host} 失败: {error[0]}")
    if not result:
        raise _ChannelError(f"隔离环境内 DNS 解析 {host} 无 A/AAAA 记录")
    return result


class _SandboxChannel(_Channel):
    """隔离环境直连：只 connect IP；IP 优先取 dns_records，缺省在隔离环境边界内解析（带超时）。"""

    def __init__(self, dns_records: dict | None):
        self.dns_records = dns_records if isinstance(dns_records, dict) else {}

    def _target_ips(self, host: str, timeout: float = _STEP_TIMEOUT) -> list[str]:
        h = host.strip("[]")
        if _is_ip_literal(h):
            return [h]
        records = self.dns_records.get(h) or self.dns_records.get(h.lower()) or []
        ips = []
        for item in records:
            try:
                ipaddress.ip_address(str(item).strip("[]"))
                ips.append(str(item).strip("[]"))
            except ValueError:
                continue
        if ips:
            return ips
        # 没有外部喂入的 IP 时，在隔离环境边界内解析（容器/云主机内解析，本机/宿主机零泄露）
        return _resolve_in_isolated_env(h, min(timeout, _STEP_TIMEOUT))

    def open_tcp(self, target_host: str, port: int, budget: _Budget) -> socket.socket:
        last_exc: Exception | None = None
        for ip in self._target_ips(target_host, budget.step_timeout()):
            budget.check()
            try:
                return _connect_ip(ip, port, budget.step_timeout())
            except (OSError, socket.timeout, TimeoutError) as exc:
                last_exc = exc
                continue
        raise _ChannelError(f"目标 IP 均不可达: {last_exc}")


# ================================ HTTP/TLS 只读探测 ================================

def _split_url(url: str):
    try:
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").strip("[]")
        if scheme not in ("http", "https") or not host:
            return None
        port = parts.port or (443 if scheme == "https" else 80)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        default_port = 443 if scheme == "https" else 80
        host_hdr = host if port == default_port else f"{host}:{port}"
        return scheme, host, port, target, host_hdr
    except ValueError:
        return None


def _wrap_tls_strict(sock: socket.socket, host: str, budget: _Budget) -> socket.socket:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    sock.settimeout(budget.step_timeout())
    return ctx.wrap_socket(sock, server_hostname=host)


def _wrap_tls_unverified(sock: socket.socket, host: str, budget: _Budget) -> socket.socket:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock.settimeout(budget.step_timeout())
    return ctx.wrap_socket(sock, server_hostname=host)


def _summarize_cert(cert: dict) -> dict:
    def _name_pairs(rdns):
        out = []
        for group in rdns or ():
            for k, v in group:
                out.append(f"{k}={v}")
        return ", ".join(out)

    return {
        "subject": _name_pairs(cert.get("subject")),
        "issuer": _name_pairs(cert.get("issuer")),
        "not_before": cert.get("notBefore", ""),
        "not_after": cert.get("notAfter", ""),
    }


def _establish_stream(channel: _Channel, scheme: str, host: str, port: int, budget: _Budget,
                      tls_records: dict) -> socket.socket:
    """建通道（https 包 TLS）；证书错误记录为数据并换不校验上下文继续，不当中断失败。"""
    key = f"{host}:{port}"
    raw_sock = channel.open_tcp(host, port, budget)
    if scheme != "https":
        return raw_sock

    try:
        tls = _wrap_tls_strict(raw_sock, host, budget)
        try:
            cert = tls.getpeercert()
        except Exception:
            cert = {}
        tls_records.setdefault(key, {"ok": True, "cert": _summarize_cert(cert), "host": host})
        return tls
    except ssl.SSLCertVerificationError as exc:
        code = getattr(exc, "verify_code", None)
        message = getattr(exc, "verify_message", "") or str(exc)
        raw_sock.close()
        tls_records.setdefault(key, {
            "ok": False, "code": code, "message": message, "host": host, "cert": None,
        })
    except (ssl.SSLError, OSError, socket.timeout, TimeoutError) as exc:
        # 非证书类 TLS 故障（协议不兼容、握手中断、隧道断）：属于查不了，绝不降级成明文 http
        raw_sock.close()
        hint = _explain_tls_error(exc)
        tls_records.setdefault(key, {
            "ok": None, "code": None, "host": host, "cert": None,
            "message": f"TLS 握手失败（非证书校验类）: {hint}",
        })
        raise _FetchError(f"TLS 握手失败: {hint}") from exc

    # 证书错误之后：重新经同一通道建立隧道，用不校验 context 继续只读取证（证书风险已记录）
    sock2 = channel.open_tcp(host, port, budget)
    try:
        return _wrap_tls_unverified(sock2, host, budget)
    except (ssl.SSLError, OSError, socket.timeout, TimeoutError) as exc:
        sock2.close()
        raise _FetchError(f"不校验证书的只读 TLS 建流失败: {_explain_tls_error(exc)}") from exc


def _send_head_request(sock: socket.socket, target: str, host_hdr: str, method: str,
                       budget: _Budget) -> tuple[int, str | None]:
    sock.settimeout(budget.step_timeout())
    req = (
        f"{method} {target} HTTP/1.1\r\n"
        f"Host: {host_hdr}\r\n"
        f"User-Agent: {_USER_AGENT}\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("latin-1", "ignore")
    sock.sendall(req)
    resp = http.client.HTTPResponse(sock, method=method)
    try:
        resp.begin()
        status = resp.status
        location = resp.getheader("Location")
    except (socket.timeout, TimeoutError) as exc:
        raise _FetchTimeout(f"响应读取超时: {exc}") from exc
    except (http.client.HTTPException, OSError) as exc:
        raise _FetchError(f"响应读取失败: {exc}") from exc
    finally:
        try:
            resp.close()
        except Exception:
            pass
    # 不读响应体、不执行 JS
    return status, location


def _probe_http(channel: _Channel, url: str, budget: _Budget, tls_records: dict) -> dict:
    """单次只读请求：allow_redirects=False（不自动跟跳），不带 Cookie/Referer/Authorization。"""
    budget.check()
    parsed = _split_url(url)
    if parsed is None:
        raise _FetchError("非 http/https 或缺少有效主机的 URL")
    scheme, host, port, target, host_hdr = parsed

    sock = None
    try:
        sock = _establish_stream(channel, scheme, host, port, budget, tls_records)
        status = None
        location = None
        try:
            status, location = _send_head_request(sock, target, host_hdr, "HEAD", budget)
        except _FetchTimeout:
            # 有些站点/CDN 对 HEAD 不返回任何响应（连接挂死）。退化为一次只读 GET：
            # 同样不带 Cookie/Referer/Authorization、不读响应体、不执行 JS，安全姿态不变。
            status = None
        if status is None or status in (405, 501):
            sock.close()
            sock = _establish_stream(channel, scheme, host, port, budget, tls_records)
            status, location = _send_head_request(sock, target, host_hdr, "GET", budget)
        return {"url": url, "status": status, "location": location}
    except _ChannelError:
        raise
    except _BudgetExceeded:
        raise
    except _FetchError:
        raise
    except (OSError, socket.timeout, TimeoutError) as exc:
        raise _FetchError(f"网络连接失败: {exc}") from exc
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# ================================ 辅助函数 ================================

def _registrable_domain(host: str | None) -> str:
    if not host:
        return ""
    h = host.strip().rstrip(".").lower()
    if _is_ip_literal(h):
        return h
    labels = [x for x in h.split(".") if x]
    if len(labels) <= 2:
        return h
    tail2 = ".".join(labels[-2:])
    if tail2 in _TWO_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail2


def _parse_dt(raw: str):
    s = raw.strip()
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        pass
    for fmt, n in (("%Y-%m-%d", 10), ("%Y/%m/%d", 10), ("%d-%b-%Y", 11)):
        try:
            return datetime.strptime(s[:n], fmt)
        except ValueError:
            continue
    for fmt in ("%d-%b-%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s[:19], fmt)
        except ValueError:
            continue
    return None


def _parse_not_after(value: str):
    try:
        dt = datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y %Z")
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
    except ValueError:
        return None


def _is_free_dv(issuer: str) -> bool:
    low = issuer.lower()
    return any(k in low for k in _FREE_DV_ISSUERS)


def _finding(rule_id: str, reason: str, evidence: str, weight: int | None = None) -> dict:
    return {
        "module": "net",
        "rule_id": rule_id,
        "weight": _WEIGHTS[rule_id] if weight is None else weight,
        "reason": reason,
        "evidence": evidence or rule_id,
    }


def _unverifiable(item: str, detail: str, not_applicable: bool = False) -> dict:
    """net 模块的"未完成核验"。

    not_applicable=True 表示该维度按安全策略/内容形态**不适用**（例如严格模式
    禁止本机 DNS 解析、非 http/https 内容没有落地页可查），而不是"查了没结论"。
    P7 评分层据此区分"查不了"与"不适用"：不适用不参与 unknown 判定。
    """
    return {
        "module": "net",
        "rule_id": "UNVERIFIABLE",
        "weight": 0,
        "reason": f"{item} 未完成核验：{detail}（查不了不等于安全）",
        "evidence": item,
        "not_applicable": bool(not_applicable),
    }


def _redirect_chain_weight(hops: int) -> int:
    return min(25, _WEIGHTS["REDIRECT_CHAIN"] + 5 * max(0, hops - 1))


def _is_same_site_hop(from_url: str, to_url: str) -> bool:
    """这一跳是否留在同一个注册域内。

    2026-12-30 队长授权：同注册域内的跳转属于站点自身行为（http→https 升级、
    www 与裸域归一、登录/接口服务分发到 api 子域），不构成"跳转链混淆"信号。
    跨域风险由 CROSS_DOMAIN_REDIRECT 单独判定，两条规则不再重复计分。
    """
    a = _split_url(from_url)
    b = _split_url(to_url)
    if not a or not b:
        return False
    ra = _registrable_domain(a[1])
    rb = _registrable_domain(b[1])
    return bool(ra) and ra == rb


# ================================ D2：跳转链 ================================

def _follow_redirects(initial_url: str, channel: _Channel, budget: _Budget, tls_records: dict) -> dict:
    """手动跟跳最多 5 跳；只跟 http/https；返回跳转链与最后确认的地址。"""
    current = initial_url
    hops: list[dict] = []
    downgrades: list[dict] = []
    limit_exceeded = False
    error: str | None = None
    budget_exceeded = False
    last_ok_url: str | None = None

    for _ in range(_MAX_HOPS + 1):
        try:
            budget.check()
            res = _probe_http(channel, current, budget, tls_records)
        except _BudgetExceeded:
            budget_exceeded = True
            break
        except _ChannelError as exc:
            error = str(exc)
            break
        except _FetchError as exc:
            error = str(exc)
            break

        last_ok_url = current
        location = res.get("location")
        status = res["status"]
        if status in (301, 302, 303, 307, 308) and location:
            if len(hops) >= _MAX_HOPS:
                limit_exceeded = True
                break
            next_url = urljoin(current, location)
            sp_next = _split_url(next_url)
            if sp_next is None:
                error = f"重定向到非 http/https 地址，已拒绝跟跳: {next_url[:80]}"
                break
            cur_scheme = (_split_url(current) or ("http",))[0]
            if cur_scheme == "https" and sp_next[0] == "http":
                # 禁止 HTTPS 降级到明文 HTTP：不发出请求，停在已确认的 https 地址
                downgrades.append({"from": current, "to": next_url, "status": status})
                break
            hops.append({"from": current, "to": next_url, "status": status})
            current = next_url
            continue
        break

    return {
        "hops": hops,
        "downgrades": downgrades,
        "limit_exceeded": limit_exceeded,
        "error": error,
        "budget_exceeded": budget_exceeded,
        "final_url": last_ok_url,
        "stopped_url": current,
    }


def _redirect_findings(chain: dict, origin_host: str) -> list[dict]:
    findings: list[dict] = []
    hops = chain["hops"]
    if hops:
        cross_hops = [h for h in hops if not _is_same_site_hop(h["from"], h["to"])]
        same_site_count = len(hops) - len(cross_hops)
        # 2026-12-30 队长授权：只在"跨域跳"或"站内连跳超 2 次"时报跳转链。
        # 同注册域内的 1–2 跳（http→https、www↔裸域、登录服务分发到 api 子域）是
        # 站点自身行为，旧口径一律计分把学习通登录码这类正常码推成了可疑。
        if cross_hops or same_site_count > _SAME_SITE_HOP_TOLERANCE:
            counted = len(cross_hops) if cross_hops else same_site_count
            seq = " → ".join([h["from"] for h in hops] + [hops[-1]["to"]])
            note = (
                f"其中跨域 {len(cross_hops)} 跳、站内 {same_site_count} 跳"
                if cross_hops and same_site_count
                else ("全部为站内跳转" if same_site_count == len(hops) else "")
            )
            findings.append(_finding(
                "REDIRECT_CHAIN",
                f"链接发生 {len(hops)} 次跳转（链路共 {len(hops) + 1} 环）"
                + (f"，{note}" if note else ""),
                f"{len(hops)} 次跳转: {seq[:240]}",
                weight=_redirect_chain_weight(counted),
            ))
    domains: list[str] = []
    visit_urls = [h["from"] for h in hops] + ([hops[-1]["to"]] if hops else [])
    for host in [origin_host] + [(_split_url(u) or (None, "", None, None, None))[1] for u in visit_urls]:
        rd = _registrable_domain(host)
        if rd and rd not in domains:
            domains.append(rd)
    if len(domains) >= 2:
        findings.append(_finding(
            "CROSS_DOMAIN_REDIRECT",
            "跳转跨多个不同域名，落地站点与扫码所见域名不一致",
            "跨域: " + " → ".join(domains),
        ))
    if chain["limit_exceeded"]:
        findings.append(_finding(
            "REDIRECT_LIMIT_EXCEEDED",
            f"跳转超过 {_MAX_HOPS} 跳上限仍未落地，疑似跳转链混淆",
            f"超过 {_MAX_HOPS} 跳: {chain['stopped_url'][:120]}",
        ))
    for d in chain.get("downgrades", []):
        findings.append(_finding(
            "HTTPS_TO_HTTP_DOWNGRADE",
            "HTTPS 链接降级跳转到明文 HTTP，连接失去加密保护（已拒绝跟跳）",
            f"{d['from']} -> {d['to']}",
        ))
    return findings


# ================================ D2 落地 URL 复跑 D1 ================================

def _landing_static_findings(initial_url: str, final_url: str | None, context: dict) -> list[dict]:
    if not final_url or final_url == initial_url:
        return []
    try:
        base_parsed = _parse.parse_payload(initial_url)
        land_parsed = _parse.parse_payload(final_url)
        base_hits = {(f["rule_id"], f["evidence"]) for f in static.detect(base_parsed, context)}
        land_hits = static.detect(land_parsed, context)
    except Exception as exc:
        return [_unverifiable("landing_static", f"落地 URL 复跑 D1 异常: {exc}")]
    # 只报落地地址新增的静态风险，避免与 P3 对原 URL 的判定重复计分
    return [f for f in land_hits if (f.get("rule_id"), f.get("evidence")) not in base_hits]


# ================================ D3a：域名年龄 whois ================================

def _whois_server_for(host: str) -> str:
    tld = host.rstrip(".").lower().rsplit(".", 1)[-1]
    return _TLD_WHOIS.get(tld, "whois.iana.org")


def _whois_query(channel: _Channel, server: str, query: str, budget: _Budget) -> str:
    sock = channel.open_tcp(server, 43, budget)
    try:
        sock.settimeout(budget.step_timeout())
        sock.sendall((query + "\r\n").encode("utf-8"))
        chunks = []
        total = 0
        while total < 512 * 1024:
            budget.check()
            sock.settimeout(budget.step_timeout())
            try:
                data = sock.recv(16384)
            except socket.timeout:
                if not chunks:
                    raise _ChannelError(
                        f"whois 服务器 {server} 读取超时（未收到任何响应）"
                        "—— 若走代理，多为代理隧道不通（上游节点不可达），"
                        "先确认其他联网项是否同样超时"
                    )
                break
            if not data:
                break
            chunks.append(data)
            total += len(data)
        return b"".join(chunks).decode("utf-8", "replace")
    except OSError as exc:
        raise _ChannelError(f"whois 读取失败: {exc}") from exc
    finally:
        sock.close()


def _whois_created_age_days(channel: _Channel, host: str, budget: _Budget) -> int | None:
    server = _whois_server_for(host)
    text = _whois_query(channel, server, host, budget)
    if server == "whois.iana.org":
        m = re.search(r"^\s*whois\s*:\s*(\S+)\s*$", text, re.IGNORECASE | re.MULTILINE)
        if m:
            text = _whois_query(channel, m.group(1), host, budget)
    m = _WHOIS_CREATION_RE.search(text)
    if not m:
        return None
    dt = _parse_dt(m.group(1))
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)  # whois 时间未标时区时按 UTC 处理，避免本机时区偏差
    now = datetime.now(timezone.utc)
    return int((now - dt).total_seconds() // 86400)


def _registered_domain_of(host: str) -> str | None:
    """取注册主域：whois 服务器只认注册主域，直接查二级域会返回 No match。"""
    try:
        parsed = _parse.parse_payload(f"https://{host}")
    except Exception:
        return None
    reg = str(parsed.get("registered_domain") or "").strip().lower().rstrip(".")
    return reg or None


def _domain_age_findings(channel: _Channel, hosts: list[str], budget: _Budget) -> list[dict]:
    findings: list[dict] = []
    for host in hosts:
        if _is_ip_literal(host):
            continue
        reg: str | None = None
        try:
            budget.check()
            age = _whois_created_age_days(channel, host, budget)
            if age is None:
                # 二级域在 whois 上查不到（No match）→ 回退到注册主域再查一次
                reg = _registered_domain_of(host)
                if reg and reg != host.lower().rstrip("."):
                    budget.check()
                    age = _whois_created_age_days(channel, reg, budget)
        except _BudgetExceeded:
            findings.append(_unverifiable("whois", f"查询 {host} 时总预算耗尽"))
            break
        except Exception as exc:
            findings.append(_unverifiable("whois", f"{host}: {exc}"))
            continue
        if age is None:
            suffix = f"（注册主域 {reg} 亦未查到）" if reg else ""
            findings.append(_unverifiable("whois", f"{host} 未查到注册时间，无法判断域名年龄{suffix}"))
        elif age < _DOMAIN_AGE_DAYS:
            findings.append(_finding(
                "DOMAIN_TOO_YOUNG",
                f"域名注册仅 {max(0, age)} 天（不足 3 个月），高危线索",
                f"{host} 注册 {age} 天",
            ))
    return findings


# ================================ D3b：TLS 证书 ================================

def _cert_findings(tls_records: dict) -> list[dict]:
    findings: list[dict] = []
    for rec in tls_records.values():
        if rec.get("ok") is True:
            cert = rec.get("cert") or {}
            issuer = cert.get("issuer", "")
            not_after = _parse_not_after(cert.get("not_after", ""))
            if not_after is not None and not_after < datetime.now(timezone.utc):
                findings.append(_finding(
                    "CERT_EXPIRED",
                    "TLS 证书已过期",
                    f"{rec.get('host')} 证书到期于 {cert.get('not_after')}",
                ))
            if _is_free_dv(issuer):
                findings.append(_finding(
                    "FREE_DV_CERT",
                    "使用免费 DV 证书（仅作线索，不等于恶意）",
                    f"{rec.get('host')}: {issuer[:80]}",
                ))
            continue

        if rec.get("ok") is None:
            findings.append(_unverifiable("tls", f"{rec.get('host')}: {rec.get('message')}"))
            continue

        code = rec.get("code")
        msg = (rec.get("message") or "").lower()
        host = rec.get("host", "")
        matched = False
        if code in (18, 19) or "self-signed" in msg or "self signed" in msg:
            matched = True
            findings.append(_finding(
                "SELF_SIGNED_CERT",
                "TLS 证书为自签证书，无法证明站点身份",
                f"{host}: code={code} {rec.get('message')}",
            ))
        if code in (62, 64) or "hostname mismatch" in msg or "doesn't match" in msg or "ip address mismatch" in msg:
            matched = True
            findings.append(_finding(
                "HOSTNAME_MISMATCH",
                "TLS 证书主体与访问域名不符",
                f"{host}: code={code} {rec.get('message')}",
            ))
        if code == 10 or "expired" in msg:
            matched = True
            findings.append(_finding(
                "CERT_EXPIRED",
                "TLS 证书已过期",
                f"{host}: code={code} {rec.get('message')}",
            ))
        if not matched:
            # 兜底：其余 SSLCertVerificationError（如 code=20 根 CA 不受信、code=9 证书未生效等）
            # 一律作为证书风险数据记录，绝不静默吞掉
            findings.append(_finding(
                "CERT_VERIFY_FAILED",
                f"TLS 证书校验未通过（其他证书信任问题，verify_code={code}）",
                f"{host}: code={code} {rec.get('message')}",
            ))
    return findings


# ================================ D3c：DNS（零本机泄露） ================================

def _dns_findings(hosts: list[str], context: dict) -> list[dict]:
    findings: list[dict] = []
    records = context.get("dns_records")
    records = records if isinstance(records, dict) else {}
    isolated = _is_isolated_env(context)
    for host in hosts:
        if _is_ip_literal(host):
            continue
        ips = records.get(host) or records.get(host.lower())
        if not ips and isolated:
            # 隔离环境（docker/云服务器）内解析不违反零 DNS 泄露（解析留在隔离边界内）
            try:
                ips = _resolve_in_isolated_env(host, _STEP_TIMEOUT)
            except _ChannelError as exc:
                findings.append(_unverifiable("dns", str(exc)))
                continue
        if not ips:
            # 严格模式按零 DNS 泄露策略**不做**本机解析，属于"不适用"而非"查不了"
            findings.append(_unverifiable(
                "dns",
                f"严格模式禁止本机解析 {host}（零 DNS 泄露），且未提供 dns_records",
                not_applicable=True,
            ))
            continue
        cheap_ips = []
        for ip in ips:
            try:
                addr = ipaddress.ip_address(str(ip).strip("[]"))
            except ValueError:
                continue
            if any(addr in net for net in _CHEAP_HOST_CIDRS):
                cheap_ips.append(str(ip))
        if cheap_ips:
            findings.append(_finding(
                "CLOUD_HOST_IP",
                "域名解析指向常见廉价云/VPS 网段（仅作低权重线索）",
                f"{host} -> {', '.join(cheap_ips[:3])}",
            ))
    return findings


# ================================ D3d：黑名单 ================================

def _load_local_blocklist(path: Path) -> tuple[list[str], str | None]:
    if not path.exists():
        return [], None
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [], str(exc)
    entries = [ln.strip().lower() for ln in lines if ln.strip() and not ln.strip().startswith("#")]
    return entries, None


def _match_blocklist(entries: list[str], urls_and_hosts: list[tuple[str, str]]) -> str | None:
    for entry in entries:
        for url, host in urls_and_hosts:
            u_low = url.lower()
            h_norm = (host or "").strip().rstrip(".").lower()
            if u_low == entry or h_norm == entry or h_norm.endswith("." + entry):
                return f"{host} 命中黑名单项 {entry}"
    return None


def _safe_close(resp) -> None:
    """关闭 HTTPResponse：某些 socket 实现（测试替身）没有 flush，关闭失败不应影响主流程。"""
    try:
        resp.close()
    except Exception:
        pass


def _fetch_via_channel(channel: _Channel, url: str, budget: _Budget, method: str = "GET",
                       body: bytes | None = None, max_bytes: int = _MAX_FEED_BYTES,
                       follow_hosts: "frozenset[str] | set[str] | None" = None,
                       max_hops: int = 3) -> bytes:
    """经通道向黑名单情报接口请求（非目标站点），全程受预算与 3s 单步超时约束。

    follow_hosts 非空时允许跟随 3xx：情报源换域名分发是常态
    （openphish.com/feed.txt 现在 302 到 raw.githubusercontent.com），
    但**只允许跳到白名单域名**，跳到陌生域名一律拒绝跟随——
    绝不把来源不明的数据当黑名单比对，也不把 3xx 错误页当查询成功。
    """
    budget.check()
    hops = 0
    allowed = {h.lower() for h in follow_hosts} if follow_hosts else set()
    while True:
        parsed = _split_url(url)
        if parsed is None:
            raise _FetchError("非法情报接口 URL")
        scheme, host, port, target, host_hdr = parsed
        sock = _establish_stream(channel, scheme, host, port, budget, {})
        try:
            sock.settimeout(budget.step_timeout())
            headers = f"{method} {target} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {_USER_AGENT}\r\n"
            if body is not None:
                headers += f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n"
            headers += "Connection: close\r\n\r\n"
            sock.sendall(headers.encode("latin-1") + (body or b""))
            resp = http.client.HTTPResponse(sock, method=method)
            resp.begin()
            if 300 <= resp.status < 400 and allowed:
                location = resp.getheader("Location") or ""
                _safe_close(resp)
                if not location:
                    raise _FetchError(f"情报接口返回 HTTP {resp.status} 但没有 Location 头")
                if hops >= max_hops:
                    raise _FetchError(f"情报接口重定向次数过多（超过 {max_hops} 跳）")
                nxt = urljoin(url, location)
                nparsed = _split_url(nxt)
                if nparsed is None:
                    raise _FetchError("情报接口重定向地址非法")
                nhost = nparsed[1].lower()
                if nhost not in allowed:
                    raise _FetchError(f"情报接口重定向到未授权域名 {nhost}（拒绝跟随）")
                url = nxt
                hops += 1
                continue
            if not (200 <= resp.status < 300):
                # 非 2xx（如 302/403/404/503）绝不把错误页当黑名单数据继续比对（防止静默当作未命中）
                raise _FetchError(f"情报接口返回 HTTP {resp.status}（未当作查询成功）")
            chunks = []
            read = 0
            while read < max_bytes:
                budget.check()
                sock.settimeout(budget.step_timeout())
                chunk = resp.read(min(65536, max_bytes - read))
                if not chunk:
                    break
                chunks.append(chunk)
                read += len(chunk)
            _safe_close(resp)
            return b"".join(chunks)
        except (http.client.HTTPException, OSError, socket.timeout, TimeoutError) as exc:
            raise _FetchError(f"情报接口读取失败: {exc}") from exc
        finally:
            sock.close()


def _blocklist_findings(urls_and_hosts: list[tuple[str, str]], context: dict, channel: _Channel | None,
                        budget: _Budget) -> list[dict]:
    findings: list[dict] = []
    path = Path(context.get("blocklist_path") or _BLOCKLIST_PATH)
    local_entries, err = _load_local_blocklist(path)
    if err:
        findings.append(_unverifiable("blocklist", f"本地黑名单读取失败: {err}"))
    hit = _match_blocklist(local_entries, urls_and_hosts)
    if hit:
        findings.append(_finding("BLACKLIST_HIT", "命中本地恶意 URL/域名黑名单", hit))

    if channel is None:
        if context.get("net_openphish", True):
            findings.append(_unverifiable("openphish", "无可用网络通道，未完成 OpenPhish 在线比对"))
        return findings

    if context.get("net_openphish", True):
        try:
            raw = _fetch_via_channel(channel, _OPENPHISH_FEED_URL, budget,
                                     follow_hosts=_OPENPHISH_FEED_FOLLOW_HOSTS)
            feed_lines = [ln.strip().lower() for ln in raw.decode("utf-8", "replace").splitlines() if ln.strip()]
            hit = _match_blocklist(feed_lines, urls_and_hosts)
            if hit:
                findings.append(_finding("BLACKLIST_HIT", "命中 OpenPhish 钓鱼黑名单", hit))
        except Exception as exc:
            findings.append(_unverifiable("openphish", f"OpenPhish feed 获取/比对失败: {exc}"))

    target_urls = list(dict.fromkeys(u for u, _ in urls_and_hosts if u))

    if context.get("net_urlhaus", False):
        for idx, u in enumerate(target_urls):
            if budget.remaining() <= 0:
                findings.append(_unverifiable("urlhaus", "查询 URLhaus 时总预算耗尽，剩余 URL 未查"))
                break
            try:
                body = urlencode({"url": u}).encode("ascii")
                raw = _fetch_via_channel(channel, _URLHAUS_API_URL, budget, method="POST", body=body)
                data = json.loads(raw.decode("utf-8", "replace") or "{}")
                status = data.get("query_status") if isinstance(data, dict) else None
                if status == "ok":
                    findings.append(_finding(
                        "BLACKLIST_HIT", "命中 URLhaus 恶意 URL 黑名单",
                        f"URLhaus: {data.get('threat', 'malware')} ({u[:80]})",
                    ))
                elif status != "no_results":
                    # limit_reached / invalid_url / 格式异常等一律视为查不了，不当未命中
                    raise _FetchError(f"URLhaus 返回非明确结果状态 query_status={status!r}")
            except Exception as exc:
                findings.append(_unverifiable("urlhaus", f"第 {idx + 1} 个 URL 查询失败: {exc}"))

    if context.get("net_phishtank", False) and context.get("phishtank_api_key"):
        for idx, u in enumerate(target_urls):
            if budget.remaining() <= 0:
                findings.append(_unverifiable("phishtank", "查询 PhishTank 时总预算耗尽，剩余 URL 未查"))
                break
            try:
                body = urlencode({
                    "url": u,
                    "format": "json",
                    "api_key": str(context["phishtank_api_key"]),
                }).encode("ascii")
                raw = _fetch_via_channel(channel, _PHISHTANK_API_URL, budget, method="POST", body=body)
                data = json.loads(raw.decode("utf-8", "replace") or "{}")
                res = data.get("results") if isinstance(data, dict) else None
                if not isinstance(res, dict) or "in_database" not in res:
                    raise _FetchError("PhishTank 响应缺少 results.in_database 字段（非明确查询结果）")
                if res.get("in_database"):
                    findings.append(_finding(
                        "BLACKLIST_HIT", "命中 PhishTank 钓鱼黑名单",
                        f"PhishTank in_database=True ({u[:80]})",
                    ))
            except Exception as exc:
                findings.append(_unverifiable("phishtank", f"第 {idx + 1} 个 URL 查询失败: {exc}"))

    return findings


# ================================ 主入口 ================================

def _select_channel(context: dict) -> tuple[_Channel | None, str | None]:
    """通道选择：代理优先；其次显式声明的隔离环境；否则严格模式拒绝触网（零直连回落）。

    代理来源按优先级：context["proxy_urls"]（候选列表，队长 --proxy auto 探测结果）
    → context["proxy_url"] → 环境变量 QRGUARD_PROXY。
    多个候选时只在候选代理之间故障切换，**绝不回落本机直连**。
    """
    raw_urls = context.get("proxy_urls")
    if isinstance(raw_urls, (list, tuple)):
        urls = [str(u).strip() for u in raw_urls if str(u).strip()]
    else:
        urls = []
    single = context.get("proxy_url") or os.environ.get("QRGUARD_PROXY")
    if single and str(single).strip() not in urls:
        urls.append(str(single).strip())

    if urls:
        if len(urls) == 1:
            try:
                return _ProxyChannel(urls[0]), None
            except Exception as exc:
                return None, f"代理配置无效（拒绝回落直连）: {exc}"
        failover = _FailoverProxyChannel(urls)
        if not failover.channels:
            return None, "所有代理候选配置无效（拒绝回落直连）：" + "；".join(failover.rejected)
        return failover, None
    if _is_isolated_env(context):
        if _is_require_container(context) and not _is_inside_container():
            return None, "声明了隔离环境，但未检测到容器运行时特征（/.dockerenv 等），拒绝在潜在宿主机直连"
        return _SandboxChannel(context.get("dns_records")), None
    return None, "未配置代理且未声明隔离环境（net_isolated_env=True 或 QRGUARD_ISOLATED_ENV=1），默认严格模式禁止本机直连"


def detect(parsed: dict, context: dict | None) -> list[dict]:
    """联网只读取证入口（D2 跳转链 + D3 域名与证书）。"""
    context = context if isinstance(context, dict) else {}
    if not isinstance(parsed, dict) or parsed.get("kind") != "url":
        return []

    raw = str(parsed.get("raw") or "")
    scheme = str(parsed.get("scheme") or (raw.split(":", 1)[0] if ":" in raw else "")).lower()
    origin_host = str(parsed.get("host") or "").strip()
    if scheme not in ("http", "https"):
        context["final_url"] = None
        return [_unverifiable("network", f"scheme={scheme or '空'} 非 http/https，联网取证不适用",
                              not_applicable=True)]
    sp = _split_url(raw)
    if sp is None or not origin_host:
        context["final_url"] = None
        return [_unverifiable("network", "raw 无法解析出合法的 http/https 主机", not_applicable=True)]
    _, origin_host, _, _, _ = sp

    clock = context.get("_clock") or time.monotonic
    try:
        step_timeout = float(context.get("net_step_timeout") or _STEP_TIMEOUT)
    except (TypeError, ValueError):
        step_timeout = _STEP_TIMEOUT
    budget = _Budget(float(context.get("net_time_budget", _DEFAULT_BUDGET)), clock=clock,
                     step_timeout=step_timeout)

    channel, channel_err = _select_channel(context)

    if channel is None:
        # 严格模式：本机零出站，查不了 != 安全
        context["final_url"] = None
        findings = [_unverifiable("network", channel_err or "无可用安全通道")]
        findings.append(_unverifiable("dns", "严格模式不做本机目标 DNS 解析（零 DNS 泄露）",
                                      not_applicable=True))
        findings.extend(_blocklist_findings([(raw, origin_host)], context, None, budget))
        return findings

    # ---- D2：手动逐跳跟 ----
    tls_records: dict = {}
    chain = _follow_redirects(raw, channel, budget, tls_records)
    findings: list[dict] = _redirect_findings(chain, origin_host)

    if chain["limit_exceeded"]:
        context["final_url"] = None  # 落地不可信/未确认，不交给 page 去抓
    else:
        context["final_url"] = chain["final_url"]
    final_url = context.get("final_url")

    if chain["error"]:
        findings.append(_unverifiable("network", f"跳转链在 {chain['stopped_url'][:80]} 中断: {chain['error']}"))
    if chain["budget_exceeded"]:
        findings.append(_unverifiable("network", "跳转链跟跳因总预算耗尽中止"))

    # ---- D2 落地 URL 再跑一遍 D1（只取新增风险） ----
    findings.extend(_landing_static_findings(raw, final_url, context))

    final_host = (_split_url(final_url) or (None, "", None, None, None))[1] if final_url else ""
    if final_host and _is_ip_literal(final_host):
        findings.append(_finding("REDIRECT_TO_IP", "最终落地主机为 IP 地址直连", f"落地 IP: {final_host}"))

    # ---- D3：证书（tls_records 在跟跳与情报请求中已采集） ----
    findings.extend(_cert_findings(tls_records))

    hosts_to_check = list(dict.fromkeys([origin_host, final_host] if final_host else [origin_host]))
    findings.extend(_domain_age_findings(channel, hosts_to_check, budget))
    findings.extend(_dns_findings(hosts_to_check, context))

    urls_and_hosts = [(raw, origin_host)]
    if final_url and final_url != raw:
        urls_and_hosts.append((final_url, final_host or origin_host))
    findings.extend(_blocklist_findings(urls_and_hosts, context, channel, budget))

    return findings
