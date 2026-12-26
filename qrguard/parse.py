# -*- coding: utf-8 -*-
"""P2 解析层 —— 主人：B
契约见 docs/interfaces.md 第 2 节。

职责边界（只做 C1~C7 分流与结构化，不做 D1~D6 风险判定）：
  C1 http / https    -> kind="url"，解析真实 host / 端口 / registered_domain / path / query
  C2 WIFI:           -> kind="wifi"，单独解析分号格式（支持 \\; \\: 转义），提取 ssid/auth/password/hidden
  C3 tel: / sms:     -> kind="tel" / "sms"，提取 phone、body
  C4 vCard / MECARD  -> kind="vcard"，提取 name/phone/email，字段长度设上限防超大字段撑爆解析器
  C5 支付码/收款码    -> 常见支付 scheme 或支付短链：payment_app 打标（D5 凭此接手，金额等在 query 里）
  C6 纯文本 / 二进制  -> kind="text"，note="非链接"，直接放行给上层提示
  C7 未知 scheme     -> kind="unknown"，保留 scheme 原名小写，不猜

输出固定 schema（所有分支键集合完全一致；缺省值 None，契约 URL query 缺省 {}）：
  契约键：kind, raw, scheme, host, registered_domain, path, query
  附加键（规则允许加字段，未改名/删字段）：
    port, ssid, auth, password, hidden, phone, body, name, email,
    payment_app, note, truncated
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, unquote_plus

# C4 防御性上限：防超大字段撑爆解析器（只截断存储值，不做 D6 风险打分）
_MAX_FIELD_LEN = 4096
_MAX_VCARD_LINES = 2000
# query 参数数量上限：防十万级参数拖垮解析器
_MAX_QUERY_FIELDS = 256

# 常见二级公共后缀（无需第三方 tldextract 依赖，覆盖常见域名即可）
_TWO_PART_SUFFIXES = frozenset({
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "ac.kr", "go.kr",
    "co.in", "net.in", "org.in", "gen.in", "firm.in",
    "com.au", "net.au", "org.au", "edu.au",
    "com.hk", "org.hk", "edu.hk", "com.tw", "org.tw", "com.sg", "com.my",
    "co.nz", "org.nz", "com.br", "com.tr", "com.ru", "co.za", "co.th",
})

_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")

# C5 常见支付 URI scheme -> 支付平台标识
_PAYMENT_SCHEMES = {
    "alipay": "alipay",
    "alipays": "alipay",
    "weixin": "wechat",
    "wechat": "wechat",
    "wechatpay": "wechat",
    "wxp": "wechat",
    "unionpay": "unionpay",
    "upi": "upi",
    "paypal": "paypal",
    "venmo": "venmo",
    "cashapp": "cashapp",
}

# http(s) 下常见官方收款/支付短链域名后缀 -> 支付平台标识
_PAYMENT_HOSTS = (
    ("alipay.com", "alipay"),
    ("alipay.net", "alipay"),
    ("weixin.qq.com", "wechat"),
    ("wechatpay.cn", "wechat"),
    ("pay.weixin.qq.com", "wechat"),
    ("unionpay.com", "unionpay"),
    ("95516.com", "unionpay"),
    ("paypal.com", "paypal"),
    ("paypal.me", "paypal"),
)


def _base_result(raw: str, kind: str, scheme: str | None = None) -> dict:
    """固定 schema：任何分支返回的键集合完全一致。"""
    return {
        "kind": kind,
        "raw": raw,
        "scheme": scheme,
        "host": None,
        "registered_domain": None,
        "path": None,
        "query": None,
        # 以下为按契约规则 5.3 新增的附加字段
        "port": None,
        "ssid": None,
        "auth": None,
        "password": None,
        "hidden": None,
        "phone": None,
        "body": None,
        "name": None,
        "email": None,
        "payment_app": None,
        "note": None,
        "truncated": False,
    }


def _cap(value: str | None, result: dict) -> str | None:
    """超长字段截断存储，保护下游解析器内存。"""
    if value is not None and len(value) > _MAX_FIELD_LEN:
        result["truncated"] = True
        return value[:_MAX_FIELD_LEN]
    return value


def _registered_domain(host: str | None) -> str | None:
    """取注册主域（不含子域名）；IP 直连或单标签主机返回其本身。"""
    if not host:
        return None
    h = host.strip().rstrip(".").lower()
    if not h:
        return None
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    labels = [seg for seg in h.split(".") if seg]
    if len(labels) <= 2:
        return h
    last_two = ".".join(labels[-2:])
    if last_two in _TWO_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _safe_unquote(value: str, plus: bool = False) -> str:
    """安全百分号解码：非法 % 或非 UTF-8 字节不抛错。"""
    try:
        return (unquote_plus if plus else unquote)(value, encoding="utf-8", errors="replace")
    except Exception:
        return value


def _parse_qs_dict(qs: str) -> dict:
    """自写有上限的 query 解析（不依赖 urllib.parse_qs 的无上限行为）。

    仅按 & 分隔（不拆 ;，避免值里的分号被误切）；单值给字符串，重复参数给列表。
    """
    result: dict = {}
    # split 限定 maxsplit，避免为丢弃的尾部参数白白分配十万个子串
    for pair in qs.split("&", _MAX_QUERY_FIELDS)[:_MAX_QUERY_FIELDS]:
        if not pair:
            continue
        raw_k, _, raw_v = pair.partition("=")
        k = _safe_unquote(raw_k, plus=True)
        v = _safe_unquote(raw_v, plus=True)
        if k in result:
            old = result[k]
            if isinstance(old, list):
                old.append(v)
            else:
                result[k] = [old, v]
        else:
            result[k] = v
    return result


def _normalize_host(host: str | None) -> str | None:
    if not host:
        return None
    h = host.strip().rstrip(".").lower()
    if not h:
        return None
    try:
        # IDN 域名尝试转可读形式，失败保留 punycode/原样
        if "xn--" in h:
            h = h.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        pass
    return h


def _payment_app_for(scheme: str, host: str | None) -> str | None:
    if scheme in _PAYMENT_SCHEMES:
        return _PAYMENT_SCHEMES[scheme]
    if host:
        for domain, app in _PAYMENT_HOSTS:
            if host == domain or host.endswith("." + domain):
                return app
    return None


# ---------- C1 http / https & C5 支付 URI ----------


def _split_host_port(hostport: str) -> tuple[str | None, int | None]:
    """从 authority 的 host:port 段提取主机和端口（支持 [IPv6]、防畸形端口抛错）。"""
    port: int | None = None
    host_part = hostport
    if hostport.startswith("["):
        end = hostport.find("]")
        if end != -1:
            host_part = hostport[1:end]
            tail = hostport[end + 1:]
            if tail.startswith(":") and tail[1:].isdigit():
                p = int(tail[1:])
                port = p if 0 <= p <= 65535 else None
        else:
            # 未闭合的 [：去掉方括号原样给 host，不抛异常
            host_part = hostport.lstrip("[")
    elif hostport.count(":") == 1:
        host_part, _, port_str = hostport.partition(":")
        if port_str.isdigit():
            p = int(port_str)
            port = p if 0 <= p <= 65535 else None
    # 多个冒号且非 [IPv6]：视为未加括号的裸 IPv6，整段作 host
    return _normalize_host(host_part), port


def _parse_uri(text: str, scheme: str, kind: str = "url") -> dict:
    """手写按浏览器语义切分 URI，不用 urllib.urlsplit 一把梭。

    避开三类真实坑：
    1. urlsplit 遇全角字符（如＠）NFKC 校验直接抛 ValueError，导致 host 丢失；
    2. http(s) 下反斜杠 \\@ 混淆：浏览器把 \\ 当路径分隔，urlsplit 却把 \\ 后的域当真主机；
    3. 端口非数字/超范围时访问 .port 抛 ValueError。
    """
    result = _base_result(text, kind, scheme)

    # 浏览器解析前会先去掉首尾控制字符/空格，并移除字符串内所有 \\t \\r \\n
    u = "".join(ch for ch in text if ch not in "\t\r\n").strip("".join(chr(i) for i in range(0x21)))
    _, sep, rest = u.partition(":")
    if not sep:
        return result

    if scheme in ("http", "https"):
        # WHATWG special scheme：scheme 后连续 / 和 \\ 都视作 authority 起始
        after_slashes = rest.lstrip("/\\")
        end = len(after_slashes)
        for i, ch in enumerate(after_slashes):
            if ch in "/\\?#":
                end = i
                break
        authority = after_slashes[:end]
        remainder = after_slashes[end:].replace("\\", "/")
    else:
        # 非特殊 scheme（支付 URI 等）：authority 只到 / ? # 为止
        after_slashes = rest.lstrip("/")
        end = len(after_slashes)
        for i, ch in enumerate(after_slashes):
            if ch in "/?#":
                end = i
                break
        authority = after_slashes[:end]
        remainder = after_slashes[end:]

    # @ 陷阱：只认最后一个 @ 之后的真实主机（userinfo 里的 @ 忽略）
    hostport = authority.rsplit("@", 1)[-1]
    host, port = _split_host_port(hostport)
    result["host"] = host
    result["port"] = port
    result["registered_domain"] = _registered_domain(host)

    # 去掉 fragment 后拆 path / query
    no_frag = remainder.split("#", 1)[0]
    path_part, q_sep, query_str = no_frag.partition("?")
    result["path"] = path_part
    result["query"] = _parse_qs_dict(query_str) if q_sep else {}

    result["payment_app"] = _payment_app_for(scheme, host)
    return result


# ---------- C2 WIFI ----------


def _split_escaped(text: str, sep: str = ";") -> list[str]:
    """按未转义分隔符切分，支持反斜杠转义（\\; \\: \\\\ \\,）。"""
    parts, buf, escaped = [], [], False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == sep:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if escaped:
        buf.append("\\")
    parts.append("".join(buf))
    return parts


def _parse_wifi(text: str) -> dict:
    result = _base_result(text, "wifi", "wifi")
    # 注意：不对 body 整体 strip，避免吃掉密码/SSID 首尾空格；不做百分号解码
    body = text[len("WIFI:"):]
    for item in _split_escaped(body, ";"):
        if not item:
            continue
        key, sep, val = item.partition(":")
        if not sep:
            continue
        k = key.strip().upper()
        # 已知键首个生效，防不规范尾巴覆盖 SSID/密码
        if k == "S" and result["ssid"] is None:
            result["ssid"] = _cap(val, result)
        elif k == "T" and result["auth"] is None:
            result["auth"] = _cap(val.strip(), result)
        elif k == "P" and result["password"] is None:
            result["password"] = _cap(val, result)
        elif k == "H" and result["hidden"] is None:
            result["hidden"] = val.strip().lower() in ("true", "1", "yes")
    return result


# ---------- C3 tel / sms ----------


def _parse_tel(text: str, scheme: str) -> dict:
    result = _base_result(text, scheme, scheme)
    rest = text[len(scheme) + 1:].strip()
    number, sep, qs = rest.partition("?")
    result["phone"] = _cap(_safe_unquote(number).strip(), result)
    if sep and scheme == "sms":
        q = _parse_qs_dict(qs)
        result["query"] = q
        body = q.get("body")
        if isinstance(body, str):
            result["body"] = _cap(body, result)
        elif isinstance(body, list) and body:
            result["body"] = _cap(str(body[0]), result)
    return result


# ---------- C4 vCard / MECARD ----------


def _parse_vcard(text: str) -> dict:
    result = _base_result(text, "vcard", "vcard")
    # 展开 vCard 折行（CRLF/LF + 空白续行），并限制行数与单行长度
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines: list[str] = []
    for raw_line in normalized.split("\n")[:_MAX_VCARD_LINES]:
        if raw_line[:1] in (" ", "\t") and lines:
            lines[-1] += raw_line[1:]
        else:
            lines.append(raw_line)

    for line in lines:
        if ":" not in line:
            continue
        head, val = line.split(":", 1)
        prop = head.split(";", 1)[0].strip().upper()
        val = val.strip()
        if prop == "FN" or (prop == "N" and result["name"] is None):
            result["name"] = _cap(val, result)
        elif prop == "TEL" and result["phone"] is None:
            result["phone"] = _cap(val, result)
        elif prop == "EMAIL" and result["email"] is None:
            result["email"] = _cap(val, result)
    return result


def _parse_mecard(text: str) -> dict:
    result = _base_result(text, "vcard", "mecard")
    body = text[len("MECARD:"):]
    for item in _split_escaped(body, ";"):
        if not item.strip():
            continue
        key, sep, val = item.partition(":")
        if not sep:
            continue
        k = key.strip().upper()
        if k == "N":
            result["name"] = _cap(val, result)
        elif k == "TEL" and result["phone"] is None:
            result["phone"] = _cap(val, result)
        elif k == "EMAIL" and result["email"] is None:
            result["email"] = _cap(val, result)
    return result


# ---------- 主入口 ----------


def parse_payload(text: str) -> dict:
    """二维码字符串 -> 结构化 dict（只做 C1~C7 分流，不做 D1~D6 风险判定）。

    要求：
    1. 按 scheme 分流：url / wifi / tel / sms / vcard / text / unknown；
    2. WIFI:T:WPA;S:ssid;P:pass;; 是分号格式，单独写解析，别用 urllib 一把梭；
    3. @ 陷阱：host 取 @ 之后的真实主机；
    4. 没有的字段填 null，不许省略字段。
    """
    raw = text if isinstance(text, str) else ("" if text is None else str(text))
    s_left = raw.lstrip("\ufeff").lstrip()
    s = s_left.rstrip()

    if not s:
        result = _base_result(raw, "text", None)
        result["note"] = "非链接"
        return result

    upper = s_left.upper()
    # C2 WIFI（二维码标准 WIFI: 前缀，先于通用 scheme 判断；传 s_left 保留密码末尾空格）
    if upper.startswith("WIFI:"):
        result = _parse_wifi(s_left)
    # C4 vCard / MECARD
    elif upper.startswith("BEGIN:VCARD"):
        result = _parse_vcard(s)
    elif upper.startswith("MECARD:"):
        result = _parse_mecard(s)
    else:
        m = _SCHEME_RE.match(s)
        if not m:
            # C6 纯文本 / 二进制（无 scheme 前缀）
            result = _base_result(raw, "text", None)
            result["note"] = "非链接"
        else:
            scheme = m.group(1).lower()
            if scheme in ("http", "https"):
                # C1 http / https（http 支付短链也走这里，额外带 payment_app）
                result = _parse_uri(s, scheme, kind="url")
            elif scheme in _PAYMENT_SCHEMES:
                # C5 非 http 支付 URI
                result = _parse_uri(s, scheme, kind="url")
            elif scheme in ("tel", "sms"):
                # C3 tel: / sms:
                result = _parse_tel(s, scheme)
            else:
                # C7 未知 scheme：标 unknown 不猜；保留真实 scheme 供下游识别
                result = _base_result(raw, "unknown", scheme)

    result["raw"] = raw
    return result
