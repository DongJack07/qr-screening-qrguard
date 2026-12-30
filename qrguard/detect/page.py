# -*- coding: utf-8 -*-
"""P5 落地页分析 —— 主人：E
契约见 docs/interfaces.md 第 3 节。依赖 D 写入的 context["final_url"]，
D 没写完就用假数据：{"final_url": "http://tp.example.cn/login"}。

安全抓取与结构解析分离：抓取层只负责取得原始内容；结构层只接收 raw_html，
提取跨域表单、密码框、iframe、meta refresh 和 JS location 特征并保留证据。
结构解析不发起网络请求，也不执行 JavaScript。
"""
from __future__ import annotations

import http.client
import re
import socket
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from . import net

_MAX_BODY_BYTES = 1024 * 1024
_FETCH_BUDGET_SECONDS = 3.0
_READ_CHUNK_BYTES = 64 * 1024
_CROSS_DOMAIN_FORM_WEIGHT = 25
_MARKER_WEIGHT = 0
_MAX_EVIDENCE_CHARS = 500
# SUSPICIOUS_IMAGE_PATTERN 的量级门槛（2026-12-30 队长授权）：
# 登录页 / 落地页挂一张 logo、一张 banner 没写 alt 是常态，不构成"文本图片化"线索。
_IMAGE_PATTERN_MIN_COUNT = 3         # 图片总数低于该值直接不判
_IMAGE_PATTERN_MIN_MISSING_ALT = 2   # 缺 alt 的图片至少这么多张
_IMAGE_PATTERN_MIN_ALT_RATIO = 0.6   # 缺 alt 占全部图片的比例下限
_CHARSET_RE = re.compile(r"charset\s*=\s*['\"]?\s*([a-zA-Z0-9._-]+)", re.IGNORECASE)
_JS_LOCATION_RE = re.compile(
    r"(?:(?:window|self|top|parent|document)\s*\.\s*)*"
    r"location(?:\s*\.\s*(?:href|replace|assign))?\s*(?:=|\()",
    re.IGNORECASE,
)
_URGENCY_WORDS = ("冻结", "异常", "24小时内", "24 小时内", "立即验证", "退款")
_SENSITIVE_FIELD_NAMES = ("card", "cvv", "idcard", "password")
_DEFAULT_BRAND_LEXICON = {
    "工商银行": {
        "domains": ("icbc.com.cn",),
        "languages": ("zh",),
    },
    "微信支付": {
        "domains": ("weixin.qq.com", "pay.weixin.qq.com"),
        "languages": ("zh",),
    },
}


def _empty_fetch_result(url: str) -> dict:
    """抓取层与后续解析层之间的内部结果；body 始终保留原始字节。"""
    return {
        "url": url,
        "status": None,
        "content_type": "",
        "content_kind": "other",
        "category": "other",
        "location": None,
        "body": b"",
        "raw_html": "",
        "truncated": False,
        "error": None,
    }


def _content_kind(content_type: str) -> str:
    """只按响应声明的 Content-Type 分流，不根据文件扩展名猜测。"""
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime in ("text/html", "application/xhtml+xml"):
        return "html"
    if mime == "application/vnd.android.package-archive":
        return "apk"
    if mime in ("application/zip", "application/x-zip-compressed"):
        return "zip"
    return "other"


def _decode_html(body: bytes, content_type: str) -> str:
    """按响应声明的 charset 解码；未声明或声明无效时使用 UTF-8 替换解码。"""
    match = _CHARSET_RE.search(content_type)
    if match:
        try:
            return body.decode(match.group(1))
        except (LookupError, UnicodeDecodeError):
            pass
    return body.decode("utf-8", "replace")


def _read_body_limited(resp: http.client.HTTPResponse, budget: net._Budget) -> tuple[bytes, bool]:
    """最多保存 1MB；额外最多读 1 字节用于确认是否截断。"""
    chunks: list[bytes] = []
    size = 0
    truncated = False
    while size <= _MAX_BODY_BYTES:
        budget.check()
        chunk = resp.read(min(_READ_CHUNK_BYTES, _MAX_BODY_BYTES + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
        if size > _MAX_BODY_BYTES:
            truncated = True
            break
    body = b"".join(chunks)
    if len(body) > _MAX_BODY_BYTES:
        body = body[:_MAX_BODY_BYTES]
    return body, truncated


def _fetch_with_channel(channel: net._Channel, url: str, budget: net._Budget) -> dict:
    """通过 P4 安全通道发一次 GET；任何 HTTP 状态都不自动跟随 Location。"""
    result = _empty_fetch_result(url)
    parts = net._split_url(url)
    if parts is None:
        raise net._FetchError("落地页 URL 不是合法的 http/https 地址")
    scheme, host, port, target, host_hdr = parts

    sock = None
    resp = None
    try:
        budget.check()
        # 证书错误由 P4 通道记录并处理；P5 不因此增加第二次 HTTP 请求。
        sock = net._establish_stream(channel, scheme, host, port, budget, {})
        sock.settimeout(budget.step_timeout())
        request = (
            f"GET {target} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"User-Agent: {net._USER_AGENT}\r\n"
            "Accept: text/html,application/xhtml+xml,application/octet-stream;q=0.8,*/*;q=0.5\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("latin-1", "ignore")
        sock.sendall(request)

        resp = http.client.HTTPResponse(sock, method="GET")
        resp.begin()
        result["status"] = resp.status
        result["content_type"] = resp.getheader("Content-Type") or ""
        result["content_kind"] = _content_kind(result["content_type"])
        result["location"] = resp.getheader("Location")
        result["body"], result["truncated"] = _read_body_limited(resp, budget)
        result["category"] = result["content_kind"]
        if result["category"] == "html":
            result["raw_html"] = _decode_html(result["body"], result["content_type"])
        return result
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _fetch_page(url: str, context: dict | None = None) -> dict:
    """抓取原始落地页；严格限制 3 秒总预算、1 次请求和 1MB 响应体。"""
    result = _empty_fetch_result(url)
    context = context if isinstance(context, dict) else {}
    try:
        budget = net._Budget(
            _FETCH_BUDGET_SECONDS,
            clock=context.get("_clock") or time.monotonic,
        )
        channel, channel_err = net._select_channel(context)
        if channel is None:
            raise net._ChannelError(channel_err or "无可用安全通道")
        return _fetch_with_channel(channel, url, budget)
    except (
        net._BudgetExceeded,
        net._ChannelError,
        net._FetchError,
        http.client.HTTPException,
        OSError,
        socket.timeout,
        TimeoutError,
    ) as exc:
        result["error"] = str(exc) or exc.__class__.__name__
        return result
    except Exception as exc:
        # 抓取边界不能把异常抛给总入口，也不能把失败当作空页面或安全页面。
        result["error"] = f"{exc.__class__.__name__}: {exc}"
        return result


def _clip_evidence(value: object) -> str:
    text = re.sub(r"\s+", " ", str(value)).strip()
    if len(text) > _MAX_EVIDENCE_CHARS:
        return text[:_MAX_EVIDENCE_CHARS - 1] + "…"
    return text


def _feature(rule_id: str, weight: int, reason: str, evidence: str) -> dict:
    """结构特征同时作为标准 finding 输出；0 分项仍是明确的风险标记。"""
    return {
        "module": "page",
        "rule_id": rule_id,
        "weight": weight,
        "reason": reason,
        "evidence": _clip_evidence(evidence),
    }


class _StructureParser(HTMLParser):
    """只收集结构，不请求 src/action，也不执行 script 内容。"""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.form_actions: list[str | None] = []
        self.password_fields: list[str] = []
        self.iframes: list[str | None] = []
        self.meta_refreshes: list[str] = []
        self.scripts: list[str] = []
        self._script_parts: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]):
        tag = tag.lower()
        values = {key.lower(): value or "" for key, value in attrs}
        if tag == "form":
            self.form_actions.append(values.get("action"))
        elif tag == "input" and values.get("type", "").strip().lower() == "password":
            self.password_fields.append(
                values.get("name") or values.get("id") or "(未命名密码字段)"
            )
        elif tag == "iframe":
            self.iframes.append(values.get("src"))
        elif tag == "meta" and values.get("http-equiv", "").strip().lower() == "refresh":
            self.meta_refreshes.append(values.get("content", ""))
        elif tag == "script":
            self._finish_script()
            self._script_parts = []

    def handle_data(self, data: str):
        if self._script_parts is not None:
            self._script_parts.append(data)

    def handle_endtag(self, tag: str):
        if tag.lower() == "script":
            self._finish_script()

    def _finish_script(self):
        if self._script_parts is not None:
            self.scripts.append("".join(self._script_parts))
            self._script_parts = None

    def finish(self):
        # 截断 HTML 可能缺少 </script>，仍保留已抓到的脚本原文供静态匹配。
        self._finish_script()


def _url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").strip("[]").lower()
    except ValueError:
        return ""


def _domain_key(host: str) -> str:
    return net._registrable_domain(host) or host.rstrip(".").lower()


def _cross_domain_forms(form_actions: list[str | None], page_url: str) -> list[str]:
    page_host = _url_host(page_url)
    page_domain = _domain_key(page_host)
    evidence: list[str] = []
    for raw_action in form_actions:
        action = (raw_action or "").strip()
        if not action:
            continue
        try:
            target = urljoin(page_url, action)
            parts = urlsplit(target)
        except ValueError:
            continue
        if parts.scheme.lower() not in ("http", "https"):
            continue
        target_host = (parts.hostname or "").strip("[]").lower()
        if not target_host:
            continue
        target_domain = _domain_key(target_host)
        if page_domain and target_domain != page_domain:
            evidence.append(
                f"action={action!r} -> {target}；页面域={page_domain}，提交域={target_domain}"
            )
    return evidence


def extract_structure_features(raw_html: str, page_url: str, category: str = "html") -> list[dict]:
    """从 safe_fetcher 的 raw_html 提取结构特征；纯函数，无网络、无 JS 执行。

    同类多个命中合并为一条，防止多个跨域表单重复加分。跨域表单带 25 分，
    其余结构特征以 weight=0 的风险标记交给 P7。
    """
    if category != "html" or not isinstance(raw_html, str):
        return []

    parser = _StructureParser()
    try:
        parser.feed(raw_html)
        parser.close()
        parser.finish()
    except Exception as exc:
        return [_unverifiable("HTML 结构解析失败，未完成结构检查", _clip_evidence(exc))]

    findings: list[dict] = []

    cross_domain = _cross_domain_forms(parser.form_actions, page_url)
    if cross_domain:
        findings.append(_feature(
            "CROSS_DOMAIN_FORM",
            _CROSS_DOMAIN_FORM_WEIGHT,
            "表单提交到第三方域，存在凭据或敏感数据外发风险",
            " | ".join(cross_domain),
        ))

    try:
        page_scheme = urlsplit(page_url).scheme.lower()
    except ValueError:
        page_scheme = ""
    if parser.password_fields and page_scheme != "https":
        findings.append(_feature(
            "PASSWORD_WITHOUT_HTTPS",
            _MARKER_WEIGHT,
            "非 HTTPS 页面包含密码输入框，存在凭据传输风险",
            f"页面协议={page_scheme or '未知'}；字段={', '.join(parser.password_fields)}",
        ))

    if parser.iframes:
        iframe_evidence = []
        for raw_src in parser.iframes:
            src = (raw_src or "").strip()
            absolute = urljoin(page_url, src) if src else ""
            host = _url_host(absolute) if absolute else ""
            iframe_evidence.append(f"src={src or '(空)'}，域={host or '(未指定)'}")
        findings.append(_feature(
            "IFRAME_EMBED",
            _MARKER_WEIGHT,
            "页面包含 iframe，存在第三方内容嵌入或套壳风险",
            f"iframe 数量={len(parser.iframes)}；" + " | ".join(iframe_evidence),
        ))

    if parser.meta_refreshes:
        findings.append(_feature(
            "META_REFRESH",
            _MARKER_WEIGHT,
            "页面声明 meta refresh 跳转，已标记但未跟随",
            " | ".join(f"content={item!r}" for item in parser.meta_refreshes),
        ))

    js_evidence = []
    for script in parser.scripts:
        for match in _JS_LOCATION_RE.finditer(script):
            js_evidence.append(script[match.start():match.start() + 200])
    if js_evidence:
        findings.append(_feature(
            "JS_LOCATION_REDIRECT",
            _MARKER_WEIGHT,
            "脚本包含 location 跳转代码，已静态标记且未执行",
            " | ".join(js_evidence),
        ))

    return findings


class _TextParser(HTMLParser):
    """提取可见文本、标题、表单字段名和语言声明，忽略脚本/样式正文。"""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.h1_parts: list[str] = []
        self.visible_parts: list[str] = []
        self.input_fields: list[dict[str, str]] = []
        self.html_lang = ""
        self._in_title = False
        self._in_h1 = False
        self._suppressed_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]):
        tag = tag.lower()
        values = {key.lower(): value or "" for key, value in attrs}
        if tag in ("script", "style"):
            self._suppressed_depth += 1
        elif tag == "title":
            self._in_title = True
        elif tag == "h1":
            self._in_h1 = True
        elif tag == "html":
            self.html_lang = values.get("lang", "").strip()
        elif tag == "input":
            self.input_fields.append(values)

    def handle_endtag(self, tag: str):
        tag = tag.lower()
        if tag in ("script", "style"):
            self._suppressed_depth = max(0, self._suppressed_depth - 1)
        elif tag == "title":
            self._in_title = False
        elif tag == "h1":
            self._in_h1 = False

    def handle_data(self, data: str):
        if self._suppressed_depth:
            return
        self.visible_parts.append(data)
        if self._in_title:
            self.title_parts.append(data)
        if self._in_h1:
            self.h1_parts.append(data)


def _normalize_text(value: object) -> str:
    return re.sub(r"\s+", " ", str(value)).strip()


def _text_snippet(text: str, start: int, end: int, radius: int = 70) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    prefix = "…" if left else ""
    suffix = "…" if right < len(text) else ""
    return f"{prefix}{text[left:right]}{suffix}"


def _sensitive_field_term(value: str) -> str | None:
    # 支持 user_password、card-number，以及 cardNumber/passwordHash 等常见写法。
    spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", value)
    tokens = re.split(r"[^A-Za-z0-9]+", spaced.lower())
    for token in tokens:
        if not token:
            continue
        for name in _SENSITIVE_FIELD_NAMES:
            if token == name or token.startswith(name) and token[len(name):].isdigit():
                return name
        if token in ("cardnumber", "cardno", "cardnum", "idcardnumber", "passwordhash"):
            for name in _SENSITIVE_FIELD_NAMES:
                if token.startswith(name):
                    return name
    return None


def _brand_records(brand_lexicon: dict | None) -> list[tuple[str, tuple[str, ...], tuple[str, ...]]]:
    lexicon = _DEFAULT_BRAND_LEXICON if brand_lexicon is None else brand_lexicon
    if not isinstance(lexicon, dict):
        return []
    records = []
    for brand, config in lexicon.items():
        if not isinstance(brand, str) or not brand.strip():
            continue
        if isinstance(config, dict):
            domains = config.get("domains", ())
            languages = config.get("languages", ())
        else:
            domains = config
            languages = ()
        if isinstance(domains, str):
            domains = (domains,)
        if isinstance(languages, str):
            languages = (languages,)
        if not isinstance(domains, (list, tuple, set, frozenset)):
            domains = ()
        if not isinstance(languages, (list, tuple, set, frozenset)):
            languages = ()
        clean_domains = tuple(
            str(item).strip().rstrip(".").lower() for item in domains if str(item).strip()
        )
        clean_languages = tuple(
            str(item).strip().lower().split("-", 1)[0].split("_", 1)[0]
            for item in languages if str(item).strip()
        )
        records.append((brand.strip(), clean_domains, clean_languages))
    return records


def _is_official_host(host: str, domains: tuple[str, ...]) -> bool:
    host = host.rstrip(".").lower()
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _page_language(declared_lang: str, visible_text: str) -> tuple[str, str]:
    if declared_lang.strip():
        code = declared_lang.strip().lower().split("-", 1)[0].split("_", 1)[0]
        return code, f"html lang={declared_lang!r}"
    if re.search(r"[\u3400-\u9fff]", visible_text):
        return "zh", "可见文本包含中文"
    latin_letters = re.findall(r"[A-Za-z]", visible_text)
    if len(latin_letters) >= 20:
        return "en", "可见文本以拉丁字母为主"
    return "", "语言证据不足"


def extract_text_features(
    raw_html: str,
    page_url: str,
    brand_lexicon: dict | None = None,
    category: str = "html",
) -> list[dict]:
    """静态文本特征提取；所有结果 weight=0，分数完全交给 P7。

    可选品牌词库格式：{品牌: {"domains": [官方域], "languages": [常用语言]}}。
    传 None 使用内置的工商银行/微信支付小样例，传 {} 可关闭品牌专项比对。
    """
    if category != "html" or not isinstance(raw_html, str):
        return []

    parser = _TextParser()
    try:
        parser.feed(raw_html)
        parser.close()
    except Exception as exc:
        return [_unverifiable("HTML 文本解析失败，未完成文本检查", _clip_evidence(exc))]

    title = _normalize_text(" ".join(parser.title_parts))
    h1 = _normalize_text(" ".join(parser.h1_parts))
    visible_text = _normalize_text(" ".join(parser.visible_parts))
    findings: list[dict] = []

    brand_evidence = []
    language_evidence = []
    page_host = _url_host(page_url)
    actual_language, language_source = _page_language(parser.html_lang, visible_text)
    headings = (("title", title), ("h1", h1))
    for brand, official_domains, expected_languages in _brand_records(brand_lexicon):
        matched_headings = [
            f"{kind}={text!r}" for kind, text in headings
            if text and brand.lower() in text.lower()
        ]
        if not matched_headings:
            continue
        if not _is_official_host(page_host, official_domains):
            brand_evidence.append(
                f"品牌={brand}；页面域={page_host or '未知'}；官方域={', '.join(official_domains) or '未配置'}；"
                + " | ".join(matched_headings)
            )
        if (
            expected_languages
            and actual_language
            and actual_language not in expected_languages
        ):
            language_evidence.append(
                f"品牌={brand}；期望语言={', '.join(expected_languages)}；实际={actual_language}；"
                f"依据={language_source}；" + " | ".join(matched_headings)
            )

    if brand_evidence:
        findings.append(_feature(
            "BRAND_IMPERSONATION",
            _MARKER_WEIGHT,
            "标题或主标题提及知名品牌，但当前页面不在品牌官方域",
            " | ".join(brand_evidence),
        ))

    urgency_evidence = []
    for word in _URGENCY_WORDS:
        match = re.search(re.escape(word), visible_text, re.IGNORECASE)
        if match:
            urgency_evidence.append(
                f"命中={word!r}；原文={_text_snippet(visible_text, match.start(), match.end())!r}"
            )
    if urgency_evidence:
        findings.append(_feature(
            "URGENCY_KEYWORD",
            _MARKER_WEIGHT,
            "页面包含冻结、异常、限时验证或退款等诱导/催办词",
            " | ".join(urgency_evidence),
        ))

    field_evidence = []
    for attrs in parser.input_fields:
        for attr_name in ("name", "id"):
            value = attrs.get(attr_name, "")
            term = _sensitive_field_term(value)
            if term:
                field_evidence.append(f"{attr_name}={value!r}；类型={term}")
    if field_evidence:
        findings.append(_feature(
            "SENSITIVE_FORM_FIELD",
            _MARKER_WEIGHT,
            "表单字段名涉及银行卡、安全码、身份证或密码等敏感信息",
            " | ".join(field_evidence),
        ))

    if language_evidence:
        findings.append(_feature(
            "BRAND_LANGUAGE_MISMATCH",
            _MARKER_WEIGHT,
            "页面语言与标题所涉品牌的常用语言不一致",
            " | ".join(language_evidence),
        ))

    return findings


class _ResourceParser(HTMLParser):
    """只静态收集图片与下载链接，不下载资源、不执行脚本。"""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.image_urls: list[str] = []
        self.image_alt_texts: list[str] = []
        self.download_urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]):
        tag = tag.lower()
        values = {key.lower(): value or "" for key, value in attrs}
        href = values.get("href", "").strip()
        src = values.get("src", "").strip()
        if tag == "img":
            if src:
                self.image_urls.append(src)
            self.image_alt_texts.append(values.get("alt", "").strip())
        elif tag in ("a", "area") and href:
            if re.search(r"\.(?:apk|exe|zip)(?:[?#].*)?$", href, re.IGNORECASE):
                self.download_urls.append(href)


def _download_kind(url: str) -> str:
    match = re.search(r"\.(apk|exe|zip)(?:[?#].*)?$", url, re.IGNORECASE)
    return match.group(1).lower() if match else ""


def extract_resource_features(raw_html: str, page_url: str, category: str = "html") -> list[dict]:
    """静态提取资源特征；不下载图片或文件，不产生分数。"""
    if category != "html" or not isinstance(raw_html, str):
        return []

    parser = _ResourceParser()
    try:
        parser.feed(raw_html)
        parser.close()
    except Exception as exc:
        return [_unverifiable("HTML 资源解析失败，未完成资源检查", _clip_evidence(exc))]

    findings: list[dict] = []

    if parser.download_urls:
        evidence = []
        for raw in parser.download_urls:
            absolute = urljoin(page_url, raw)
            kind = _download_kind(raw) or _download_kind(absolute)
            evidence.append(f"链接={raw!r} -> {absolute!r}；类型={kind}")
        findings.append(_feature(
            "FORCED_DOWNLOAD_LINK",
            _MARKER_WEIGHT,
            "页面包含 .apk / .exe / .zip 下载链接，可能诱导安装或下载恶意文件",
            " | ".join(evidence),
        ))

    if parser.image_urls:
        absolute_hosts: list[str] = []
        for raw in parser.image_urls:
            absolute = urljoin(page_url, raw)
            host = _url_host(absolute)
            if host:
                absolute_hosts.append(host)
        page_key = _domain_key(_url_host(page_url))
        # 外部域按注册域比较：同站的 cdn / static 子域不算外部资源
        external_hosts = [h for h in absolute_hosts if _domain_key(h) != page_key]
        distinct_external = list(dict.fromkeys(external_hosts))
        total = len(parser.image_urls)
        if len(parser.image_urls) == len(parser.image_alt_texts):
            missing_alt = sum(1 for alt in parser.image_alt_texts if not alt)
        else:
            missing_alt = 0
        evidence = []
        # 2026-12-30 队长授权：旧口径只要有 1 张外部图或 1 张缺 alt 就给线索，
        # 登录页一张 logo 没写 alt 是常态，把学习通登录码这类正常页推成了可疑。
        # 现在要求"量级"：图片够多且缺 alt 占比够高，才算正文图片化；
        # 单一外部域也要求全部图片集中且数量达标，才算模板图。
        if total >= _IMAGE_PATTERN_MIN_COUNT and missing_alt >= _IMAGE_PATTERN_MIN_MISSING_ALT:
            ratio = missing_alt / total
            if ratio >= _IMAGE_PATTERN_MIN_ALT_RATIO:
                evidence.append(
                    f"图片共 {total} 张，其中 {missing_alt} 张缺少 alt 文本"
                    f"（占比 {ratio:.0%}），正文信息可能被图片化"
                )
        if (
            total >= _IMAGE_PATTERN_MIN_COUNT
            and distinct_external
            and len(external_hosts) == total
            and len(distinct_external) == 1
        ):
            evidence.append(f"全部 {total} 张图片指向同一外部 CDN/域：{distinct_external[0]}")
        if evidence:
            findings.append(_feature(
                "SUSPICIOUS_IMAGE_PATTERN",
                _MARKER_WEIGHT,
                "图片资源集中于单一外部域或缺少替代文本，存在模板图/文本图片化线索",
                "；".join(evidence),
            ))

    return findings


def _unverifiable(reason: str, evidence: str) -> dict:
    return {
        "module": "page",
        "rule_id": "UNVERIFIABLE",
        "weight": 0,
        "reason": reason,
        "evidence": evidence,
    }


def detect(parsed: dict, context: dict) -> list[dict]:
    """抓取成功后依次做结构特征与文本特征提取；分数与分级交给 P7。"""
    if not isinstance(parsed, dict) or parsed.get("kind") != "url":
        return []
    context = context if isinstance(context, dict) else {}
    url = context.get("final_url")
    if not isinstance(url, str) or not url.strip():
        return [_unverifiable("未取得落地页地址，未完成页面内容检查", "final_url 为空")]

    fetched = _fetch_page(url.strip(), context)
    if fetched["error"]:
        return [_unverifiable("落地页抓取失败，未完成页面内容检查", fetched["error"])]

    if fetched["category"] != "html":
        return []

    findings = extract_structure_features(fetched["raw_html"], url.strip(), fetched["category"])
    brand_lexicon = context.get("brand_lexicon")
    findings.extend(
        extract_text_features(fetched["raw_html"], url.strip(), brand_lexicon, fetched["category"])
    )
    findings.extend(extract_resource_features(fetched["raw_html"], url.strip(), fetched["category"]))
    return findings
