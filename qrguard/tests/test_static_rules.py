# -*- coding: utf-8 -*-
"""P8 静态层规则回归测试 —— 主人：C

用法：
    python -m qrguard.tests.test_static_rules
    或  python tests/test_static_rules.py

读取 tests/static_cases.yaml，对每条用例跑 parse + static，比对期望命中的规则集合。
退出码：0 全部通过；1 有用例失败。该脚本只依赖项目内模块，不依赖 pytest。
"""
from __future__ import annotations

import socket
import sys
from pathlib import Path

import yaml

# 兼容两种运行方式：python -m qrguard.tests.test_static_rules / 直接跑脚本
_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from qrguard.parse import parse_payload  # noqa: E402
from qrguard.detect import static  # noqa: E402

_CASES_PATH = Path(__file__).resolve().parent / "static_cases.yaml"


def _load_cases() -> list[dict]:
    with _CASES_PATH.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("cases", []) or []


def _load_rules_raw() -> dict:
    with static._RULES_PATH.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _rule_meta(rules_doc: dict | None = None) -> dict[str, dict]:
    data = rules_doc if rules_doc is not None else _load_rules_raw()
    return {
        r["id"]: r
        for r in data.get("rules", [])
        if isinstance(r, dict) and r.get("id") and r.get("enabled", True) is not False
    }


def _validate_findings(findings: list[dict], meta: dict[str, dict]) -> list[str]:
    """校验契约字段，以及 weight/reason 是否确实来自 rules.yaml（而非代码写死）。"""
    errors: list[str] = []
    required_keys = {"module", "rule_id", "weight", "reason", "evidence"}
    ids = [f.get("rule_id") for f in findings]
    if len(ids) != len(set(ids)):
        errors.append(f"同一规则重复产出 finding: {ids}")

    for f in findings:
        if set(f) != required_keys:
            errors.append(f"finding 字段不符契约: {sorted(f)}")
            continue
        if f["module"] != "static":
            errors.append(f"module 错误: {f['module']}")
        if not isinstance(f["evidence"], str) or not f["evidence"]:
            errors.append(f"evidence 必须是非空字符串: {f}")
        if f["rule_id"] == "UNVERIFIABLE":
            if f["weight"] != 0:
                errors.append(f"UNVERIFIABLE 不应加分: {f}")
            continue
        rule = meta.get(f["rule_id"])
        if rule is None:
            errors.append(f"未知或未启用的 rule_id: {f['rule_id']}")
        elif f["weight"] != rule.get("weight") or f["reason"] != rule.get("reason"):
            errors.append(f"weight/reason 与 rules.yaml 不一致: {f['rule_id']}")
    return errors


def _contract_boundary_checks() -> list[str]:
    """直接喂接口文档中的 parsed 结构（不带 B 的 port 扩展），并验证纯离线、多码独立。"""
    errors: list[str] = []

    def call(parsed, context=None):
        original_socket = socket.socket

        def forbid_network(*args, **kwargs):
            raise AssertionError("P3 是纯文本静态检测，禁止联网")

        socket.socket = forbid_network
        try:
            return static.detect(parsed, context)
        except AssertionError as exc:
            if "禁止联网" in str(exc):
                errors.append(str(exc))
                return []
            raise
        finally:
            socket.socket = original_socket

    # 1) 契约示例原样字段：@ 陷阱 + 独立理由/权重
    at_example = {
        "kind": "url",
        "raw": "http://www.bank.com@evil.cn/verify",
        "scheme": "http",
        "host": "evil.cn",
        "registered_domain": "evil.cn",
        "path": "/verify",
        "query": {},
    }
    out = call(at_example)
    ids = {f["rule_id"] for f in out}
    if ids != {"AT_TRAP", "SENSITIVE_KEYWORD"} or _validate_findings(out, _rule_meta()):
        errors.append(f"契约 @ 示例检测异常: {out}")

    # 2) 没有扩展 port 字段时，非标端口仍能从 authority 检出；且假端口在 userinfo 里不误判
    no_port_field = dict(at_example, raw="http://bank.example:8081/secure", host="bank.example")
    if "NONSTANDARD_PORT" not in {f["rule_id"] for f in call(no_port_field)}:
        errors.append("缺少 port 扩展字段时未从 raw authority 检出非标端口")

    fake_port = dict(at_example, raw="http://u:9999@example.com/a", host="example.com", port=None)
    if "NONSTANDARD_PORT" in {f["rule_id"] for f in call(fake_port)}:
        errors.append("userinfo 里的 :9999 被误当真实端口")

    # 3) 非 URL 即使 raw 长得像 URL 也不打 URL 静态规则；context 传 None/含 final_url 均不影响纯文本判定
    for kind in ("wifi", "tel", "sms", "vcard", "text", "unknown"):
        got = call({"kind": kind, "raw": "http://45.32.1.7/login"}, {"final_url": "http://45.32.1.7/login"})
        if got != []:
            errors.append(f"非 URL kind={kind} 被误打静态规则: {got}")
    normal_with_final = dict(at_example, raw="https://www.example.com/", host="www.example.com")
    got = call(normal_with_final, {"final_url": "http://45.32.1.7/"})
    if got != []:
        errors.append(f"静态层越界使用了 context.final_url 或误判正常链接: {got}")

    # 4) 兼容上游 parse 将 xn-- 转成 Unicode host 的实现：raw 原文 authority 仍能检出 PUNYCODE_IDN
    idna_host = dict(
        at_example,
        raw="https://xn--bcher-kva.example.org/",
        host="bücher.example.org",
        registered_domain="bücher.example.org",
    )
    if "PUNYCODE_IDN" not in {f["rule_id"] for f in call(idna_host)}:
        errors.append("host 已被上游转成 Unicode 时 PUNYCODE_IDN 漏报")

    # 5) 编码占比口径：%XX 三元组占字符比例 >=25% 才命中（25 个字符中 3 个三元组=9 字符占 36% 命中；
    #    12 个三元组在 140 字符中占 36% 命中；10 个三元组在 150 字符中占 20% 不命中）
    low_ratio_raw = "https://www.example.com/?d=" + ("A" * 108) + ("%2e" * 10)  # 总长 138，30/138≈21.7%
    low_ratio = dict(at_example, raw=low_ratio_raw, host="www.example.com")
    if "EXCESSIVE_ENCODING" in {f["rule_id"] for f in call(low_ratio)}:
        errors.append("编码字符占比低于阈值却误报 EXCESSIVE_ENCODING")

    return errors


def main() -> int:
    cases = _load_cases()
    total = len(cases)
    passed = 0
    failures: list[str] = []
    rules_doc = _load_rules_raw()
    meta = _rule_meta(rules_doc)
    all_known_ids = {r.get("id") for r in rules_doc.get("rules", []) if isinstance(r, dict)}
    disabled_ids = all_known_ids - set(meta)
    if disabled_ids:
        print(f"[INFO] 当前已停用规则（测试期望自动扣除）: {sorted(disabled_ids)}")

    for idx, case in enumerate(cases, start=1):
        text = case["text"]
        raw_expected = set(case.get("expect", []))
        unknown = raw_expected - all_known_ids
        if unknown:
            print(f"[FAIL] 用例引用了不存在的规则: {sorted(unknown)}")
            failures.append(f"用例引用不存在的规则: {sorted(unknown)}")
            continue
        expected = raw_expected - disabled_ids
        parsed = parse_payload(text)
        findings = static.detect(parsed, {})
        actual = {f["rule_id"] for f in findings}

        # 严格比对：漏报和多报都算失败；良性用例期望空集合即必须零命中
        missing = expected - actual
        unexpected = actual - expected
        contract_errors = _validate_findings(findings, meta)
        ok = not missing and not unexpected and not contract_errors
        status = "PASS" if ok else "FAIL"
        if ok:
            passed += 1
        else:
            failures.append(
                f"[{idx}] {case.get('note', '')}\n"
                f"    text: {text[:80]}\n"
                f"    未命中: {sorted(missing)} | 多命中: {sorted(unexpected)} | "
                f"契约问题: {contract_errors} | 实际命中: {sorted(actual)}"
            )

        print(f"[{status}] {idx:2d}/{len(cases)} {case.get('level_hint', '?'):9s} "
              f"expect={sorted(expected)} actual={sorted(actual)}")

    print("=" * 70)
    boundary_errors = _contract_boundary_checks()
    if boundary_errors:
        print(f"P3 契约边界检查未通过（{len(boundary_errors)} 项）：")
        for err in boundary_errors:
            print(f"  - {err}")
    else:
        print("P3 契约边界检查通过（纯离线 / 契约示例直喂 / 非标端口兜底 / 非 URL 与 final_url 隔离）")

    print(f"通过 {passed}/{total}")
    if failures or boundary_errors:
        if failures:
            print("\n失败用例：")
            for f in failures:
                print(f)
        return 1
    print("P3 行为测试全部通过 ✅")
    return 0


if __name__ == "__main__":
    sys.exit(main())
