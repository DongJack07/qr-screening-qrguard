# -*- coding: utf-8 -*-
"""P3 URL 静态特征 —— 主人：C
契约见 docs/interfaces.md 第 3 节。规则一律写进 rules/rules.yaml，不许写死在代码里。

detect(parsed, context) -> list[dict]，纯文本规则、不联网。
每条规则独立命中、独立给分、独立给理由；返回 finding 字段固定：
  module / rule_id / weight / reason / evidence。

规则库维护约定：
- 代码只做通用匹配，不按具体 rule_id 写分支；域名、关键词、端口、阈值全在 YAML；
- 主机类规则读取 parsed["host"]（parse 已按 @ 之后取真实主机）；AT_TRAP 与 PUNYCODE_IDN 查原始
  authority（后者兼容上游 parse 把 xn-- 转成 Unicode 的实现）；
- 规则 enabled=false 时跳过；lists 里的清单在加载时替换进正则占位符；
- 规则库加载失败或单条规则配置异常时返回 rule_id="UNVERIFIABLE"、weight=0，不当安全。
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import yaml

# rules.yaml 与本文件的相对位置：qrguard/detect/static.py -> qrguard/rules/rules.yaml
_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "rules.yaml"

# raw 切段：authority = scheme 之后到第一个 / ? # 之前；rest = 其余全部（path+query+fragment）
_SEGMENT_RE = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://)?(?P<authority>[^/?#]*)(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)

# 百分号编码三元组（只取两位十六进制，便于判断解码后的字节是不是 ASCII）
_ENCODED_BYTE_RE = re.compile(r"%([0-9A-Fa-f]{2})")

# 一次性令牌值的字符集：hex / base64url / 常见签名串
_TOKEN_VALUE_RE = re.compile(r"^[A-Za-z0-9_\-.=+/]+$")

# 懒加载 + 按文件修改时间失效：避免每次扫码读盘，也便于测试动态改 YAML
_rules_cache: dict | None = None
_rules_cache_source: Path | None = None
_rules_cache_mtime_ns: int | None = None


def _load_rules() -> dict:
    """读取并实例化规则库；文件变化后自动重新加载。"""
    global _rules_cache, _rules_cache_source, _rules_cache_mtime_ns
    mtime_ns = _RULES_PATH.stat().st_mtime_ns
    if (
        _rules_cache is None
        or _rules_cache_source != _RULES_PATH
        or _rules_cache_mtime_ns != mtime_ns
    ):
        with _RULES_PATH.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        if not isinstance(data, dict):
            raise ValueError("rules.yaml 顶层必须是映射")
        _rules_cache = _materialize(data)
        _rules_cache_source = _RULES_PATH
        _rules_cache_mtime_ns = mtime_ns
    return _rules_cache


def _expand_list(values: list) -> str:
    """清单转义后拼成正则交替组（按长度降序，避免短词吃掉长词前缀）。
    必须包 (?:...) 非捕获组：否则交替项会脱离 pattern 里前后锚点的约束，
    中间项变成无锚点子串匹配（如 microsoft.com 含 t.co 被误判短链）。
    空清单返回空串，由调用方的 (?!) 兜底为永不命中。
    """
    items = sorted((re.escape(str(v).lower()) for v in values if v), key=len, reverse=True)
    if not items:
        return ""
    return "(?:" + "|".join(items) + ")"


def _materialize(data: dict) -> dict:
    """把 rules.yaml 的 lists 展开到 pattern 占位符中。"""
    lists = data.get("lists", {}) or {}
    placeholders = {
        "<SHORT_DOMAINS>": _expand_list(lists.get("short_domains", [])),
        "<RISKY_TLDS>": _expand_list(lists.get("risky_tlds", [])),
        "<SENSITIVE_WORDS>": _expand_list(lists.get("sensitive_words", [])),
    }
    rules = data.get("rules", []) or []
    if not isinstance(rules, list):
        raise ValueError("rules 必须是列表")

    for rule in rules:
        pattern = rule.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            continue
        for token, expanded in placeholders.items():
            if token in pattern:
                # 清单为空时用永不命中的组，避免把尖括号占位符当普通字符静默匹配
                pattern = pattern.replace(token, expanded or "(?!)")
        rule["pattern"] = pattern
    return data


def _field(parsed: dict, field_name: str) -> str:
    """按规则声明的字段取值；缺失或非字符串一律按空串处理。

    除 parsed 自带字段外，另支持两个从 raw 派生的位置字段（2026-12-30 队长授权，
    用于"敏感词出现在哪一段"的权重分档）：
      authority    —— scheme 之后、第一个 / ? # 之前的整段（含 userinfo）
      path_query   —— authority 之后的全部内容（path + ?query + #fragment）
    规则库仍然只声明字段名，位置判断逻辑不写进 YAML。
    """
    if field_name in ("authority", "path_query"):
        raw = parsed.get("raw")
        if not isinstance(raw, str) or not raw:
            return ""
        m = _SEGMENT_RE.match(raw)
        if not m:
            return ""
        return m.group("authority") if field_name == "authority" else m.group("rest")
    value = parsed.get(field_name)
    return value if isinstance(value, str) else ""


def _threshold(rule: dict, thresholds: dict, key: str = "threshold"):
    name = rule.get(key)
    if not name or name not in thresholds:
        raise ValueError(f"规则 {rule.get('id', '')} 引用了不存在的阈值配置: {name!r}")
    return thresholds[name]


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _effective_port(parsed: dict) -> int | None:
    """优先用 parsed['port'] 扩展字段；契约示例未带该字段时从 raw 的 authority 兜底。"""
    port = parsed.get("port")
    if isinstance(port, int) and not isinstance(port, bool):
        return port

    raw = _field(parsed, "raw")
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/\\?#]*)", raw, re.IGNORECASE)
    if not m:
        return None
    hostport = m.group(1).rsplit("@", 1)[-1]
    if hostport.startswith("["):
        end = hostport.find("]")
        tail = hostport[end + 1:] if end != -1 else ""
        port_str = tail[1:] if tail.startswith(":") else ""
    elif hostport.count(":") == 1:
        port_str = hostport.partition(":")[2]
    else:
        port_str = ""

    if port_str.isdigit():
        value = int(port_str)
        if 0 <= value <= 65535:
            return value
    return None


# ---------- 通用检查器：按检查类型分派，绝不按具体 rule_id 分支 ----------


def _looks_like_one_time_token(value: str, min_len: int, min_distinct: int) -> bool:
    """参数值是否像一次性随机令牌。

    判据：长度够 + 字符集像随机串 + 不同字符数够多。
    最后一条用来排除 `token=AAAAAAAAAAAAAAAAAAAAAAAA` 这类占位/填充串。
    """
    if len(value) < min_len or not _TOKEN_VALUE_RE.match(value):
        return False
    return len(set(value.lower())) >= min_distinct


def _check_login_grant_token(parsed: dict, thresholds: dict, lists: dict) -> tuple[bool, str]:
    """登录/授权令牌码：端点像登录授权 + 参数里有一次性令牌，两者同时满足才命中。

    2026-12-30 队长授权：登录授权码的风险模型跟普通链接不一样——它指向的站点
    可能完全正常（passport2.chaoxing.com 是真的学习通），风险在于"扫它等于把
    账号登录权交给对方"，取决于扫码人是不是被骗着扫的。所以这类码要单独识别并计分，
    而不是靠"敏感词 + 编码占比"这类通用规则误伤出来。

    单一条件不命中，避免误伤：
      - 只有 /login 没有令牌参数 → 普通登录页链接，不判
      - 只有令牌参数没有登录端点 → 普通带 token 的分享链接，不判
    """
    raw = _field(parsed, "raw")
    if not raw:
        return False, ""
    m = _SEGMENT_RE.match(raw)
    if not m:
        return False, ""
    authority = (m.group("authority") or "").lower()
    rest = m.group("rest") or ""

    endpoint_words = [str(w).lower() for w in (lists.get("login_endpoint_words") or []) if w]
    token_params = {str(p).lower() for p in (lists.get("login_token_params") or []) if p}
    if not endpoint_words or not token_params:
        return False, ""

    endpoint_hit = next((w for w in endpoint_words if w in authority or w in rest.lower()), "")
    if not endpoint_hit:
        return False, ""

    try:
        query = urlsplit(raw).query
    except ValueError:
        return False, ""
    if not query:
        return False, ""

    min_len = int(thresholds.get("login_token_min_length", 16))
    min_distinct = int(thresholds.get("login_token_min_distinct_chars", 8))
    for name, value in parse_qsl(query, keep_blank_values=False):
        if name.lower() not in token_params:
            continue
        if _looks_like_one_time_token(value, min_len, min_distinct):
            masked = value[:6] + "…" + value[-4:] if len(value) > 12 else value[:6] + "…"
            return True, f"端点词={endpoint_hit}；令牌参数 {name}={masked}（{len(value)} 字符）"
    return False, ""


def _check_hit(rule: dict, parsed: dict, thresholds: dict, lists: dict | None = None) -> tuple[bool, str]:
    """执行 YAML 中 check 字段声明的通用检查，返回 (是否命中, evidence)。"""
    check = rule.get("check")
    field_name = rule.get("field", "raw")
    value = _field(parsed, field_name)

    if check == "login_grant_token":
        return _check_login_grant_token(parsed, thresholds, lists or {})

    if check == "port_not_in":
        port = _effective_port(parsed)
        if port is None:
            return False, ""
        standard = set(_threshold(rule, thresholds, "list"))
        if port not in standard:
            return True, f":{port}"
        return False, ""

    if check == "domain_labels_gt":
        host = value.rstrip(".").lower()
        if not host or _is_ip(host) or "." not in host:
            return False, ""
        labels = [seg for seg in host.split(".") if seg]
        max_labels = _threshold(rule, thresholds)
        if len(labels) > max_labels:
            return True, host
        return False, ""

    if check == "length_gt":
        max_len = _threshold(rule, thresholds)
        if len(value) > max_len:
            return True, f"{len(value)} 字符"
        return False, ""

    if check == "encoding_ratio_gte":
        if not value:
            return False, ""
        # 口径（2026-12-30 队长授权修正）：只统计"编码了本来不需要编码的 ASCII 字符"
        # 的三元组；解码后是非 ASCII（中文等 UTF-8 字节）的三元组**不计**。
        #
        # 原因：非 ASCII 字符放进 URL 必须按 RFC 3986 百分号编码，属于规范行为而非混淆；
        # 旧口径把这类编码也算进去，等于把所有"带中文参数的正常网站"（学习通登录码、
        # 百度中文搜索、微信开放平台中文回调…）一律判成"疑似隐藏真实地址"。
        # 真正的混淆信号是把 A 写成 %41、把 . 写成 %2e、把 % 写成 %25 这类
        # "本来可以不编码却偏要编码"的写法，恶意样本一条都不会漏。
        enc_count = sum(1 for h in _ENCODED_BYTE_RE.findall(value) if int(h, 16) < 0x80)
        ratio = (enc_count * 3) / max(1, len(value))
        threshold = _threshold(rule, thresholds)
        if ratio >= threshold:
            return True, f"非必要编码占比 {ratio:.0%}"
        return False, ""

    raise ValueError(f"规则 {rule.get('id', '')} 使用了未支持的 check 类型: {check!r}")


def _finding(rule: dict, evidence: str) -> dict:
    return {
        "module": "static",
        "rule_id": rule["id"],
        "weight": rule.get("weight", 0),
        "reason": rule.get("reason", ""),
        "evidence": evidence,
    }


def _unverifiable(reason: str, evidence: str = "") -> dict:
    return {
        "module": "static",
        "rule_id": "UNVERIFIABLE",
        "weight": 0,
        "reason": reason,
        "evidence": evidence,
    }


def detect(parsed: dict, context: dict | None = None) -> list[dict]:
    """纯文本规则检测，不联网；每条规则独立匹配、独立产出 finding。

    只对 kind=url 的载荷做静态判定；非链接（wifi/tel/vcard/text/unknown）直接返回空。
    """
    if not isinstance(parsed, dict) or parsed.get("kind") != "url":
        return []

    try:
        rules_doc = _load_rules()
    except (OSError, yaml.YAMLError, ValueError) as exc:
        return [_unverifiable(f"静态规则库加载失败，未完成静态判定：{exc}")]

    findings: list[dict] = []
    rules = rules_doc.get("rules", []) or []
    thresholds = rules_doc.get("thresholds", {}) or {}
    lists = rules_doc.get("lists", {}) or {}

    for rule in rules:
        if not isinstance(rule, dict) or rule.get("enabled", True) is False:
            continue
        rule_id = str(rule.get("id", ""))
        rule_type = rule.get("type", "regex")

        try:
            if not rule_id:
                raise ValueError("规则缺少 id")
            if rule_type == "regex":
                text = _field(parsed, rule.get("field", "raw"))
                if not text:
                    continue
                pattern = rule.get("pattern")
                if not isinstance(pattern, str) or not pattern:
                    raise ValueError(f"规则 {rule_id} 缺少有效 pattern")
                m = re.search(pattern, text, re.IGNORECASE)
                if m:
                    findings.append(_finding(rule, m.group(0)))
            elif rule_type == "check":
                hit, evidence = _check_hit(rule, parsed, thresholds, lists)
                if hit:
                    findings.append(_finding(rule, evidence))
            else:
                raise ValueError(f"规则 {rule_id} 的 type 不支持: {rule_type!r}")
        except (re.error, ValueError, KeyError, TypeError) as exc:
            findings.append(_unverifiable(f"规则 {rule_id} 配置异常，未参与判定：{exc}", rule_id))

    return findings
