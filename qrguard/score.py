# -*- coding: utf-8 -*-
"""P7 评分 —— 主人：A（队长）
契约见 docs/interfaces.md 第 4 节。

规则
----
* 加权累加：findings 自带 weight（static/net/forensic 已填）；page 模块按契约
  上交 weight=0 的标记，分值由 score_config.yaml 的 page_weights 收编。
* 一票否决：score_config.yaml 的 veto 清单命中任意一条 → level=high、score=100。
* 封顶：非否决情况总分封顶 cap（默认 100）。
* UNVERIFIABLE（查不了）不加分，但逐条收进输出的 unverifiable 明细；
  score=0 且存在 UNVERIFIABLE → level=unknown（查不了 ≠ 安全）。
  **两条例外**（2026-12-30 增补）：
  1. 该维度对本内容"不适用"（如 weixin:// 这类应用 URI 没有落地页可查）→ 不推 unknown；
  2. 命中可信名单（score_config.yaml 的 trusted_domains / trusted_schemes）→ 不推 unknown，
     并豁免低于 trusted_min_weight 的弱信号（敏感词误报等）。否决项与强信号照常生效。
* reasons 每条都能对回某条输入 finding（module + rule_id + reason + evidence），
  不凭空生成。
* 容错：缺键 / weight 非数值 / 未知结构不抛异常，按 0 分计入并保留 reason。
"""
from __future__ import annotations

from pathlib import Path

import yaml

_CONFIG_PATH = Path(__file__).resolve().parent / "score_config.yaml"

_DEFAULTS: dict = {
    "version": 1,
    "thresholds": {"safe_max": 24, "suspicious_max": 59},
    "veto": [
        "BLACKLIST_HIT",
        "MULTI_CODE_OVERLAP",
    ],
    "page_weights": {
        "CROSS_DOMAIN_FORM": 25,
        "BRAND_IMPERSONATION": 25,
        "FORCED_DOWNLOAD_LINK": 25,
        "PASSWORD_WITHOUT_HTTPS": 20,
        "SENSITIVE_FORM_FIELD": 20,
        "URGENCY_KEYWORD": 10,
        "IFRAME_EMBED": 10,
        "META_REFRESH": 10,
        "JS_LOCATION_REDIRECT": 10,
        "BRAND_LANGUAGE_MISMATCH": 5,
        "SUSPICIOUS_IMAGE_PATTERN": 5,
    },
    "cap": 100,
    "trusted_domains": [],
    "trusted_schemes": [],
    "trusted_min_weight": 25,
    "rule_overrides": {
        "MULTI_CODE_DIFFERENT_DOMAIN": 30,
    },
}


def _load_config() -> dict:
    """读 score_config.yaml；失败或缺键时回退内置默认值（评分永远不裸奔）。"""
    cfg = {
        "thresholds": dict(_DEFAULTS["thresholds"]),
        "veto": list(_DEFAULTS["veto"]),
        "page_weights": dict(_DEFAULTS["page_weights"]),
        "cap": _DEFAULTS["cap"],
        "trusted_domains": list(_DEFAULTS["trusted_domains"]),
        "trusted_schemes": list(_DEFAULTS["trusted_schemes"]),
        "trusted_min_weight": _DEFAULTS["trusted_min_weight"],
        "rule_overrides": dict(_DEFAULTS["rule_overrides"]),
    }
    try:
        data = yaml.safe_load(_CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        return cfg
    if not isinstance(data, dict):
        return cfg
    th = data.get("thresholds")
    if isinstance(th, dict):
        for key in ("safe_max", "suspicious_max"):
            if isinstance(th.get(key), (int, float)):
                cfg["thresholds"][key] = int(th[key])
    if isinstance(data.get("veto"), list):
        cfg["veto"] = [str(x) for x in data["veto"] if str(x).strip()]
    pw = data.get("page_weights")
    if isinstance(pw, dict):
        for rid, w in pw.items():
            if isinstance(w, (int, float)):
                cfg["page_weights"][str(rid)] = int(w)
    if isinstance(data.get("cap"), (int, float)) and data["cap"] > 0:
        cfg["cap"] = int(data["cap"])
    for key in ("trusted_domains", "trusted_schemes"):
        val = data.get(key)
        if isinstance(val, list):
            cfg[key] = [str(x).strip().lower() for x in val if str(x).strip()]
    if isinstance(data.get("trusted_min_weight"), (int, float)):
        cfg["trusted_min_weight"] = int(data["trusted_min_weight"])
    ro = data.get("rule_overrides")
    if isinstance(ro, dict):
        for rid, w in ro.items():
            if isinstance(w, (int, float)):
                cfg["rule_overrides"][str(rid)] = int(w)
    return cfg


def _as_weight(value: object) -> int:
    """weight 容错：非数值一律按 0，绝不抛。"""
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _normalize(findings: list, page_weights: dict, rule_overrides: dict | None = None) -> tuple[list, list]:
    """拆出 UNVERIFIABLE，补 page 标记分值，按 (module, rule_id, evidence) 去重。

    rule_overrides：P7 对任意模块规则权重的最终收编（覆盖各模块自报权重）。
    这样调整权重不必改动别人的配置文件，避免分支冲突。

    返回 (weighted_findings, unverifiable_findings)，均保留原始字段。
    """
    overrides = rule_overrides or {}
    seen: set = set()
    weighted: list = []
    unverifiable: list = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("rule_id") or "")
        if not rule_id:
            continue
        module = str(item.get("module") or "")
        evidence = str(item.get("evidence") or "")
        if rule_id == "UNVERIFIABLE":
            unverifiable.append(
                {
                    "module": module,
                    "rule_id": rule_id,
                    "weight": 0,
                    "reason": str(item.get("reason") or ""),
                    "evidence": evidence,
                    "not_applicable": bool(item.get("not_applicable")),
                }
            )
            continue
        key = (module, rule_id, evidence)
        if key in seen:
            continue
        seen.add(key)
        entry = dict(item)
        entry["module"] = module
        entry["rule_id"] = rule_id
        w = _as_weight(item.get("weight"))
        # page 模块按契约上交 weight=0 标记 → 用配置表收编分值
        if w == 0 and module == "page" and rule_id in page_weights:
            w = _as_weight(page_weights[rule_id])
        # P7 最终收编：覆盖各模块自报权重
        if rule_id in overrides:
            w = _as_weight(overrides[rule_id])
        entry["weight"] = w
        weighted.append(entry)
    return weighted, unverifiable


def _parsed_list(context) -> list:
    """从 context 里取出每个码的 parse 结果（__main__ 传入 parsed 列表）。"""
    out: list = []
    if isinstance(context, dict):
        seq = context.get("parsed")
        if isinstance(seq, dict):
            seq = [seq]
        if isinstance(seq, list):
            for item in seq:
                if isinstance(item, dict):
                    out.append(item)
    return out


def _scheme_of(parsed: dict) -> str:
    return str(parsed.get("scheme") or "").strip().lower()


def _host_of(parsed: dict) -> str:
    host = str(parsed.get("registered_domain") or parsed.get("host") or "").strip().lower().rstrip(".")
    return host


def _is_trusted(parsed_list: list, cfg: dict) -> bool:
    """全部码都在可信名单里才算可信（一张图里有可疑码就不能整体豁免）。"""
    if not parsed_list:
        return False
    domains = set(cfg.get("trusted_domains") or [])
    schemes = set(cfg.get("trusted_schemes") or [])
    for parsed in parsed_list:
        scheme = _scheme_of(parsed)
        if scheme and scheme in schemes:
            continue
        host = _host_of(parsed)
        if host and any(host == d or host.endswith("." + d) for d in domains):
            continue
        return False
    return True


def _all_non_http(parsed_list: list) -> bool:
    """全部码都不是 http/https → 联网取证与落地页分析对本内容"不适用"。"""
    if not parsed_list:
        return False
    for parsed in parsed_list:
        if _scheme_of(parsed) in ("http", "https"):
            return False
    return True


def score(findings: list, context: dict | None = None) -> dict:
    """findings -> 分数 + 等级 + 理由。契约见 docs/interfaces.md 第 4 节。

    context（可选，A 层自用）：{"parsed": [parse 输出, ...]}，用于可信名单与
    "该维度不适用"的判定。缺省时行为与契约原义一致（查不了 → unknown）。
    """
    if not isinstance(findings, list):
        findings = []
    cfg = _load_config()
    th = cfg["thresholds"]
    veto_set = set(cfg["veto"])
    cap = cfg["cap"]

    parsed_list = _parsed_list(context)
    trusted = _is_trusted(parsed_list, cfg)
    non_http_only = _all_non_http(parsed_list)
    trusted_min = cfg["trusted_min_weight"]

    weighted, unverifiable = _normalize(findings, cfg["page_weights"], cfg["rule_overrides"])

    # 区分"查不了"与"该维度不适用"：
    #  - 模块自报 not_applicable=True（如严格模式禁止本机 DNS 解析、非 http 内容无落地页）
    #  - 内容全都不是 http/https 时，net/page 的未完成也算不适用
    for u in unverifiable:
        if u.get("not_applicable"):
            u["applicable"] = False
        else:
            u["applicable"] = not (non_http_only and u.get("module") in ("net", "page"))

    # 可信豁免：只豁免弱信号；强信号（>= trusted_min_weight）与否决项照常计分
    exempt_ids: set = set()
    if trusted:
        for idx, entry in enumerate(weighted):
            if entry["weight"] < trusted_min:
                exempt_ids.add(idx)

    reasons = []
    for idx, f in enumerate(weighted):
        reasons.append(
            {
                "module": f.get("module", ""),
                "rule_id": f["rule_id"],
                "weight": f["weight"],
                "reason": str(f.get("reason") or ""),
                "evidence": str(f.get("evidence") or ""),
                "exempt": idx in exempt_ids,
            }
        )
    # 分数高优先展示，同分按规则名稳定排序；已豁免的排最后
    reasons.sort(key=lambda r: (r["exempt"], -r["weight"], r["rule_id"]))

    # 否决判定：只看有效计分的规则。被收编为 0 分（仅提示）的规则不构成否决，
    # 可信豁免的弱信号同理。
    veto_hits = [
        r["rule_id"]
        for r in reasons
        if r["rule_id"] in veto_set and r["weight"] > 0 and not r["exempt"]
    ]
    if veto_hits:
        level = "high"
        total = cap
    else:
        total = sum(r["weight"] for r in reasons if not r["exempt"])
        if total > cap:
            total = cap
        if total <= th["safe_max"]:
            # 查不了 ≠ 安全：没有任何正向证据但有"适用却查不了"的项 → unknown。
            # 不适用（纯应用 URI）或命中可信名单时，不推 unknown。
            blocking = [u for u in unverifiable if u.get("applicable", True)]
            if blocking and not trusted:
                level = "unknown"
            else:
                level = "safe"
        elif total <= th["suspicious_max"]:
            level = "suspicious"
        else:
            level = "high"

    return {
        "score": total,
        "level": level,
        "veto": veto_hits[0] if veto_hits else None,
        "trusted": trusted,
        # verified：所有"适用"的检查都做完了吗？False 表示还有维度没查成
        # （离线时 net/page 查不了）。level=safe + verified=False 的含义是
        # "按已完成的检查没发现风险"，不等于"已全面核实安全"。
        "verified": not any(u.get("applicable", True) for u in unverifiable),
        "reasons": reasons,
        "unverifiable": unverifiable,
    }
