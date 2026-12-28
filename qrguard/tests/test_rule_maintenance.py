# -*- coding: utf-8 -*-
"""规则库维护自检（独立于 P3 用例回归）—— 主人：C

用法：
    python -m qrguard.tests.test_rule_maintenance
    或  python qrguard/tests/test_rule_maintenance.py

检查两类内容：
1. 静态审查：schema、ID 唯一与命名、正则有效且不匹配空串、清单去重、阈值合法、
   enabled 规则有正向用例、用例引用合法、非 URL 与良性样本齐备；
2. 动态演练（只在内存副本上改配置，绝不改磁盘 YAML）：
   enabled 下线、lists 扩充与正则转义、threshold 调整、weight/reason 同步、
   坏规则落 UNVERIFIABLE 且不拖累健康规则。
"""
from __future__ import annotations

import contextlib
import copy
import re
import sys
from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from qrguard.detect import static  # noqa: E402

_CASES_PATH = Path(__file__).resolve().parent / "static_cases.yaml"
_ID_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_PLACEHOLDER_RE = re.compile(r"<[A-Z_]+>")
_PLACEHOLDER_LISTS = {
    "<SHORT_DOMAINS>": "short_domains",
    "<RISKY_TLDS>": "risky_tlds",
    "<SENSITIVE_WORDS>": "sensitive_words",
}
_ALLOWED_FIELDS = {"raw", "host", "path", "port"}
_ALLOWED_CHECK_LISTS = {
    "port_not_in": "list",
    "domain_labels_gt": "threshold",
    "length_gt": "threshold",
    "encoding_ratio_gte": "threshold",
}
_ALLOWED_LEVELS = {"malicious", "neutral", "benign"}


def _read_yaml(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def audit_rules_and_cases(data: dict, cases: list[dict]) -> list[str]:
    """静态审查规则库与测试集的对应关系，返回全部问题（不遇第一个错就停）。"""
    errors: list[str] = []
    if not isinstance(data.get("version"), int) or data["version"] < 1:
        errors.append("rules.yaml 需要正整数 version，供规则变更评审与回滚追踪")

    thresholds = data.get("thresholds")
    if not isinstance(thresholds, dict):
        errors.append("thresholds 必须是映射")
        thresholds = {}

    max_len = thresholds.get("max_url_length")
    if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len <= 0:
        errors.append("thresholds.max_url_length 必须是正整数")
    max_labels = thresholds.get("max_subdomain_labels")
    if isinstance(max_labels, bool) or not isinstance(max_labels, int) or max_labels < 1:
        errors.append("thresholds.max_subdomain_labels 必须是 >=1 的整数")
    ratio = thresholds.get("encoding_ratio")
    if isinstance(ratio, bool) or not isinstance(ratio, (int, float)) or not (0 < ratio <= 1):
        errors.append("thresholds.encoding_ratio 必须在 (0, 1] 区间")
    ports = thresholds.get("standard_ports")
    if (
        not isinstance(ports, list)
        or not ports
        or any(isinstance(p, bool) or not isinstance(p, int) or not (1 <= p <= 65535) for p in ports)
        or len(ports) != len(set(ports))
    ):
        errors.append("thresholds.standard_ports 必须是非空、无重复、范围 1..65535 的端口整数列表")

    lists = data.get("lists")
    if not isinstance(lists, dict):
        errors.append("lists 必须是映射")
        lists = {}
    for key in _PLACEHOLDER_LISTS.values():
        values = lists.get(key)
        if not isinstance(values, list) or not values:
            errors.append(f"lists.{key} 必须是非空列表")
            continue
        cleaned = [v.strip().lower() for v in values if isinstance(v, str) and v.strip()]
        if len(cleaned) != len(values):
            errors.append(f"lists.{key} 存在空值或非字符串项")
        if len(cleaned) != len(set(cleaned)):
            errors.append(f"lists.{key} 存在重复项（忽略大小写与首尾空格）")

    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        errors.append("rules 必须是非空列表")
        raw_rules = []

    try:
        materialized = static._materialize(copy.deepcopy(data))
        mat_rules = {
            r.get("id"): r for r in materialized.get("rules", []) if isinstance(r, dict)
        }
    except Exception as exc:
        errors.append(f"规则占位符实例化失败: {exc}")
        mat_rules = {}

    ids: list[str] = []
    enabled_ids: set[str] = set()
    for idx, rule in enumerate(raw_rules, start=1):
        label = f"rules[{idx}]"
        if not isinstance(rule, dict):
            errors.append(f"{label} 不是映射")
            continue
        rid = rule.get("id")
        label = f"规则 {rid or idx}"
        if not isinstance(rid, str) or not _ID_RE.fullmatch(rid) or rid == "UNVERIFIABLE":
            errors.append(f"{label}: id 须为大写蛇形命名且不能占用保留字 UNVERIFIABLE")
        else:
            ids.append(rid)

        enabled = rule.get("enabled")
        if not isinstance(enabled, bool):
            errors.append(f"{label}: enabled 必须是 true/false")
        elif enabled and isinstance(rid, str):
            enabled_ids.add(rid)

        if rule.get("type") not in ("regex", "check"):
            errors.append(f"{label}: type 只能是 regex 或 check")
        if rule.get("field") not in _ALLOWED_FIELDS:
            errors.append(f"{label}: field 必须是 {sorted(_ALLOWED_FIELDS)} 之一")

        weight = rule.get("weight")
        if isinstance(weight, bool) or not isinstance(weight, (int, float)) or weight <= 0:
            errors.append(f"{label}: 正常规则的 weight 必须是正数（weight=0 仅留给 UNVERIFIABLE）")
        if not isinstance(rule.get("reason"), str) or not rule["reason"].strip():
            errors.append(f"{label}: reason 不能为空")
        tags = rule.get("tags")
        if not isinstance(tags, list) or not tags or not all(isinstance(t, str) and t for t in tags):
            errors.append(f"{label}: tags 必须是非空字符串列表")

        if rule.get("type") == "regex":
            pattern = rule.get("pattern")
            if not isinstance(pattern, str) or not pattern:
                errors.append(f"{label}: regex 规则缺少非空 pattern")
            else:
                for token in _PLACEHOLDER_RE.findall(pattern):
                    if token not in _PLACEHOLDER_LISTS:
                        errors.append(f"{label}: 未知清单占位符 {token}")
                mat_pattern = (mat_rules.get(rid) or {}).get("pattern", "")
                if _PLACEHOLDER_RE.search(mat_pattern):
                    errors.append(f"{label}: 占位符未能完整展开: {mat_pattern[:60]}")
                try:
                    compiled = re.compile(mat_pattern, re.IGNORECASE)
                    if compiled.search("") is not None:
                        errors.append(f"{label}: pattern 能匹配空字符串，会导致所有 URL 误命中")
                except re.error as exc:
                    errors.append(f"{label}: pattern 编译失败: {exc}")
        elif rule.get("type") == "check":
            check = rule.get("check")
            ref_key = _ALLOWED_CHECK_LISTS.get(check)
            if ref_key is None:
                errors.append(f"{label}: 未支持的通用 check={check!r}")
            elif not rule.get(ref_key):
                errors.append(f"{label}: check={check} 缺少 {ref_key} 配置引用")
            elif rule[ref_key] not in thresholds:
                errors.append(f"{label}: {ref_key}={rule[ref_key]!r} 在 thresholds 中不存在")

    if len(ids) != len(set(ids)):
        duplicates = sorted({rid for rid in ids if ids.count(rid) > 1})
        errors.append(f"规则 id 重复: {duplicates}")

    known_ids = set(ids)
    positive_covered: set[str] = set()
    level_counts = {level: 0 for level in _ALLOWED_LEVELS}
    if not isinstance(cases, list) or not cases:
        errors.append("static_cases.yaml 的 cases 不能为空")
        cases = []

    for idx, case in enumerate(cases, start=1):
        label = f"用例[{idx}]"
        if not isinstance(case, dict):
            errors.append(f"{label} 不是映射")
            continue
        if not isinstance(case.get("text"), str) or not case["text"]:
            errors.append(f"{label}: text 必须是非空字符串")
        level = case.get("level_hint")
        if level not in _ALLOWED_LEVELS:
            errors.append(f"{label}: level_hint 须为 {sorted(_ALLOWED_LEVELS)} 之一")
        else:
            level_counts[level] += 1

        expected = case.get("expect")
        if not isinstance(expected, list) or not all(isinstance(x, str) for x in expected):
            errors.append(f"{label}: expect 必须是规则 id 字符串列表")
            continue
        if len(expected) != len(set(expected)):
            errors.append(f"{label}: expect 内有重复规则 id")
        unknown = set(expected) - known_ids
        if unknown:
            errors.append(f"{label}: expect 引用了不存在的规则 {sorted(unknown)}")
        positive_covered.update(set(expected) & enabled_ids)

    uncovered = sorted(enabled_ids - positive_covered)
    if uncovered:
        errors.append(f"以下启用规则没有任何正向测试用例覆盖: {uncovered}")
    for level in ("malicious", "benign"):
        if level_counts[level] == 0:
            errors.append(f"测试集缺少 {level} 用例")

    return errors


@contextlib.contextmanager
def _patched_rules(doc: dict):
    """只替换内存中的规则加载器，深拷贝保证测试不污染源数据。"""
    original = static._load_rules
    snapshot = copy.deepcopy(doc)
    static._load_rules = lambda: static._materialize(copy.deepcopy(snapshot))
    try:
        yield
    finally:
        static._load_rules = original


def _ids(findings: list[dict]) -> set[str]:
    return {f["rule_id"] for f in findings}


def _dynamic_checks(raw_doc: dict) -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []

    def run(name, fn):
        try:
            fn()
            results.append((name, True, ""))
        except Exception as exc:
            results.append((name, False, str(exc)))

    def check_enabled_toggle():
        doc = copy.deepcopy(raw_doc)
        for r in doc["rules"]:
            if r["id"] == "SHORT_LINK":
                r["enabled"] = False
        with _patched_rules(doc):
            out = static.detect({"kind": "url", "raw": "https://t.co/abc", "host": "t.co"}, {})
        assert "SHORT_LINK" not in _ids(out), f"enabled=false 仍命中: {out}"

    def check_list_edit_and_escape():
        doc = copy.deepcopy(raw_doc)
        doc["lists"]["short_domains"].append("foo+bar.example")
        with _patched_rules(doc):
            hit = static.detect(
                {"kind": "url", "raw": "https://foo+bar.example/x", "host": "foo+bar.example"}, {}
            )
            miss = static.detect(
                {"kind": "url", "raw": "https://fooXbar.example/x", "host": "fooXbar.example"}, {}
            )
        assert "SHORT_LINK" in _ids(hit), f"lists 新增域名未生效: {hit}"
        assert "SHORT_LINK" not in _ids(miss), f"清单中的正则元字符未被转义: {miss}"

    def check_threshold_edit():
        doc = copy.deepcopy(raw_doc)
        raw_url = "https://www.example.com/"
        # length_gt 语义为严格“超过”：把上限调到 URL 长度减 1，必然触发
        doc["thresholds"]["max_url_length"] = len(raw_url) - 1
        with _patched_rules(doc):
            out = static.detect({"kind": "url", "raw": raw_url, "host": "www.example.com"}, {})
        assert "OVERLONG_URL" in _ids(out), f"阈值修改未生效: {out}"

    def check_weight_reason_edit():
        doc = copy.deepcopy(raw_doc)
        for r in doc["rules"]:
            if r["id"] == "IP_LITERAL":
                r["weight"] = 33
                r["reason"] = "维护演练：自定义权重与理由"
        with _patched_rules(doc):
            out = static.detect({"kind": "url", "raw": "http://45.32.1.7/", "host": "45.32.1.7"}, {})
        ip_hits = [f for f in out if f["rule_id"] == "IP_LITERAL"]
        assert len(ip_hits) == 1, f"IP_LITERAL 命中数异常: {out}"
        assert ip_hits[0]["weight"] == 33 and ip_hits[0]["reason"] == "维护演练：自定义权重与理由", out

    def check_fault_isolation_and_unverifiable():
        doc = copy.deepcopy(raw_doc)
        base_ip = next(r for r in doc["rules"] if r["id"] == "IP_LITERAL")
        bad_regex = dict(base_ip, id="BROKEN_REGEX", pattern="[", weight=99)
        bad_check = {
            "id": "BROKEN_CHECK", "type": "check", "check": "not_exists", "field": "raw",
            "weight": 88, "reason": "坏配置", "enabled": True,
        }
        doc["rules"] = [bad_regex, bad_check, copy.deepcopy(base_ip)]
        with _patched_rules(doc):
            out = static.detect({"kind": "url", "raw": "http://45.32.1.7/", "host": "45.32.1.7"}, {})
        ids = [f["rule_id"] for f in out]
        assert ids.count("IP_LITERAL") == 1, f"坏规则拖垮了健康规则: {out}"
        assert ids.count("UNVERIFIABLE") == 2 and "BROKEN_REGEX" not in ids and "BROKEN_CHECK" not in ids, out
        unverifiable = [f for f in out if f["rule_id"] == "UNVERIFIABLE"]
        assert all(f["weight"] == 0 for f in unverifiable), out
        assert sum(f["weight"] for f in out) == base_ip["weight"], f"坏规则权重泄漏: {out}"

    def check_empty_list_degrades_safely():
        doc = copy.deepcopy(raw_doc)
        doc["lists"]["short_domains"] = []
        with _patched_rules(doc):
            out = static.detect({"kind": "url", "raw": "https://t.co/abc", "host": "t.co"}, {})
        assert "SHORT_LINK" not in _ids(out) and "UNVERIFIABLE" not in _ids(out), out

    run("enabled=false 下线规则立即生效", check_enabled_toggle)
    run("lists 增项无需改代码且自动转义正则符号", check_list_edit_and_escape)
    run("thresholds 调参无需改代码", check_threshold_edit)
    run("weight / reason 修改后同步到 finding", check_weight_reason_edit)
    run("坏规则独立落 UNVERIFIABLE 且不吞健康规则", check_fault_isolation_and_unverifiable)
    run("清单临时置空时规则不爆炸也不误报", check_empty_list_degrades_safely)
    return results


def main() -> int:
    raw_doc = _read_yaml(static._RULES_PATH)
    cases_doc = _read_yaml(_CASES_PATH)
    cases = cases_doc.get("cases", []) if isinstance(cases_doc, dict) else []

    print("== 1. 规则库与用例静态审查 ==")
    audit_errors = audit_rules_and_cases(raw_doc, cases)
    if audit_errors:
        for err in audit_errors:
            print(f"[FAIL] {err}")
    else:
        enabled_count = sum(1 for r in raw_doc.get("rules", []) if r.get("enabled", True))
        print(f"[PASS] schema/正则/清单/阈值/唯一 ID/覆盖追溯全部通过（启用规则 {enabled_count} 条，用例 {len(cases)} 条）")

    print("\n== 2. 维护操作动态演练（内存副本，不改 YAML 文件） ==")
    dynamic_results = _dynamic_checks(raw_doc)
    for name, ok, detail in dynamic_results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f" -> {detail}"))

    failed_dynamic = sum(1 for _, ok, _ in dynamic_results if not ok)
    print("=" * 70)
    if audit_errors or failed_dynamic:
        print(f"维护自检失败：静态问题 {len(audit_errors)} 个，动态失败 {failed_dynamic} 项")
        return 1
    print(f"规则库维护自检全部通过：静态审查 1 组 + 动态演练 {len(dynamic_results)}/{len(dynamic_results)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
