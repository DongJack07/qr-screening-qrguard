# -*- coding: utf-8 -*-
"""P9 呈现 —— 主人：A（队长）
终端报告 + JSON / 静态 HTML。链接一律打码呈现（hxxp://），不给可点击链接。

安全呈现原则
------------
* 打码：所有出现在报告里的 http(s):// 一律替换为 hxxp(s)://，三种格式一视同仁；
  打码只作用于展示副本，不改动调用方传入的 result。
* HTML 是静态单文件：不引外部资源、不执行脚本；所有动态内容经 html.escape；
  **绝不输出 <a> 标签**——报告里的链接不可点击，防止用户顺手点开恶意链接。
* 终端框线只用 ASCII 字符（+ - = |）：Windows cmd 默认 GBK 码页，
  制表符/Unicode 框线会乱码，ASCII 在 cmd / PowerShell / bash 下都安全。
* 容错：result 结构缺字段/类型不对时不抛异常，给兜底渲染。
"""
from __future__ import annotations

import copy
import html
import json
import re

_SCHEME_RE = re.compile(r"https?://", re.IGNORECASE)

_LEVEL_LABEL = {
    "safe": "安全",
    "suspicious": "可疑",
    "high": "高危",
    "unknown": "未知",
}

_LEVEL_ADVICE = {
    "safe": "未发现风险特征，可以访问。",
    "suspicious": "存在可疑特征，建议核实来源后再决定是否访问。",
    "high": "检出高危特征（可能为一票否决项），不要访问。",
    "unknown": "部分检查未完成（查不了 ≠ 安全），建议换联网/隔离环境复查后再决定。",
}

_FORMATS = ("text", "json", "html")


# ---------------------------------------------------------------- 打码

def _mask(text: object) -> str:
    """http(s):// → hxxp(s)://。"""
    s = str(text)

    def _rep(m: re.Match) -> str:
        return "hxxps://" if m.group(0).lower().startswith("https") else "hxxp://"

    return _SCHEME_RE.sub(_rep, s)


def _masked_result(result: dict) -> dict:
    """生成打码后的展示副本，不动原始数据。"""
    clone = copy.deepcopy(result) if isinstance(result, dict) else {}

    def _mask_entry(entry):
        if isinstance(entry, dict):
            for key in ("reason", "evidence"):
                if key in entry:
                    entry[key] = _mask(entry[key])

    for key in ("reasons", "unverifiable"):
        seq = clone.get(key)
        if isinstance(seq, list):
            for entry in seq:
                _mask_entry(entry)
    return clone


# ---------------------------------------------------------------- 结构兜底

def _to_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _normalize(result) -> dict:
    """把任意输入整理成可渲染结构，缺什么补什么。"""
    r = result if isinstance(result, dict) else {}
    level = str(r.get("level") or "unknown")
    if level not in _LEVEL_LABEL:
        level = "unknown"

    def _entry(x: dict) -> dict:
        return {
            "module": str(x.get("module") or "-"),
            "rule_id": str(x.get("rule_id") or "-"),
            "weight": _to_int(x.get("weight")),
            "reason": str(x.get("reason") or ""),
            "evidence": str(x.get("evidence") or ""),
            "exempt": bool(x.get("exempt")),
            "applicable": bool(x.get("applicable", True)),
        }

    reasons = [_entry(x) for x in (r.get("reasons") or []) if isinstance(x, dict)]
    unverifiable = [_entry(x) for x in (r.get("unverifiable") or []) if isinstance(x, dict)]
    blocked = [u for u in unverifiable if u.get("applicable", True)]
    # weight=0 的线索（画质不足仅提示、可信豁免）不计分，单独成区展示，
    # 避免用户把"提示"误读成"命中"。
    scored = [x for x in reasons if x["weight"] > 0]
    hints = [x for x in reasons if x["weight"] <= 0]
    return {
        "score": _to_int(r.get("score")),
        "level": level,
        "veto": str(r["veto"]) if r.get("veto") else None,
        "trusted": bool(r.get("trusted")),
        "verified": bool(r.get("verified", not blocked)),
        "reasons": reasons,
        "scored": scored,
        "hints": hints,
        "unverifiable": unverifiable,
    }


# ---------------------------------------------------------------- text

def _render_text(data: dict) -> str:
    bar = "=" * 60
    sub = "-" * 60
    blocked = [u for u in data["unverifiable"] if u.get("applicable", True)]
    pending = len(blocked)
    lines = [
        bar,
        " qrguard 二维码安检报告",
        sub,
        f" 评分: {data['score']}    等级: {_LEVEL_LABEL[data['level']]}({data['level']})"
        + (f"    一票否决: {data['veto']}" if data["veto"] else "")
        + ("    [未完整核实]" if pending and not data.get("verified") else ""),
    ]
    if data.get("trusted"):
        lines.append(" 可信来源: 是（官方域名/应用 URI，弱信号与未完成检查已豁免）")
    lines.append("")
    if data["scored"]:
        lines.append(f"[命中理由] 共 {len(data['scored'])} 条（按权重排序）")
        for r in data["scored"]:
            lines.append(f"  ! [{r['weight']:>3}] {r['rule_id']} ({r['module']})")
            if r["reason"]:
                lines.append(f"      {r['reason']}")
            if r["evidence"]:
                lines.append(f"      证据: {r['evidence']}")
    else:
        lines.append("[命中理由] 无")
    lines.append("")
    if data["hints"]:
        lines.append(f"[仅提示] 共 {len(data['hints'])} 条（不计分：画质不足或已豁免）")
        for r in data["hints"]:
            mark = "（已豁免）" if r.get("exempt") else ""
            lines.append(f"  ~ [{r['weight']:>3}] {r['rule_id']} ({r['module']}){mark}")
            if r["reason"]:
                lines.append(f"      {r['reason']}")
    blocked = [u for u in data["unverifiable"] if u.get("applicable", True)]
    skipped = [u for u in data["unverifiable"] if not u.get("applicable", True)]
    if blocked:
        lines.append(f"[未完成的检查] 共 {len(blocked)} 条（查不了 ≠ 安全）")
        for u in blocked:
            lines.append(f"  ? [{u['module']}] {u['reason'] or '未完成'}"
                         + (f" | {u['evidence']}" if u["evidence"] else ""))
    else:
        lines.append("[未完成的检查] 无")
    if skipped:
        lines.append(f"[不适用] 共 {len(skipped)} 条（该维度对本次内容不适用）")
        for u in skipped:
            lines.append(f"  - [{u['module']}] {u['reason'] or '不适用'}"
                         + (f" | {u['evidence']}" if u["evidence"] else ""))

    # 结论措辞：区分"已全面核实"与"按已完成的检查没发现风险"
    if data["level"] == "safe":
        if pending:
            conclusion = ("结论: 安全（未完整核实）—— 已完成的检查未发现风险特征，"
                          f"但还有 {pending} 项检查未完成（见上），建议联网复查后再决定。")
        else:
            conclusion = "结论: 安全 —— 全部适用的检查已完成，未发现风险特征，可以访问。"
    else:
        conclusion = f"结论: {_LEVEL_LABEL[data['level']]} —— {_LEVEL_ADVICE[data['level']]}"
    lines += ["", conclusion, bar]
    return "\n".join(lines)


# ---------------------------------------------------------------- json

def _render_json(data: dict) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------- html

def _e(text: object) -> str:
    return html.escape(str(text), quote=True)


def _render_html(data: dict) -> str:
    level = data["level"]
    rows = []
    for r in data["scored"]:
        rows.append(
            "<tr>"
            f"<td class='w'>{r['weight']}</td>"
            f"<td><code>{_e(r['rule_id'])}</code></td>"
            f"<td>{_e(r['module'])}</td>"
            f"<td>{_e(r['reason'])}</td>"
            f"<td class='ev'>{_e(r['evidence'])}</td>"
            "</tr>"
        )
    hint_rows = []
    for r in data["hints"]:
        hint_rows.append(
            "<tr>"
            f"<td class='w'>{r['weight']}</td>"
            f"<td><code>{_e(r['rule_id'])}</code></td>"
            f"<td>{_e(r['module'])}</td>"
            f"<td>{_e(r['reason'])}</td>"
            f"<td>{'已豁免' if r.get('exempt') else '仅提示，不计分'}</td>"
            "</tr>"
        )
    unv_rows = []
    for u in data["unverifiable"]:
        unv_rows.append(
            "<tr>"
            f"<td>{_e(u['module'])}</td>"
            f"<td>{_e(u['reason'] or '未完成')}</td>"
            f"<td class='ev'>{_e(u['evidence'])}</td>"
            "</tr>"
        )
    veto_html = (
        f"<p class='veto'>一票否决命中：<code>{_e(data['veto'])}</code></p>" if data["veto"] else ""
    )
    trusted_html = (
        "<p class='trusted'>可信来源：官方域名 / 应用 URI（弱信号与未完成检查已豁免）</p>"
        if data.get("trusted") else ""
    )
    pending = len([u for u in data["unverifiable"] if u.get("applicable", True)])
    unverified_html = (
        f"<p class='pending'>未完整核实：还有 {pending} 项检查未完成，"
        "本结论仅代表已完成的检查未发现风险。</p>" if pending and not data.get("verified") else ""
    )
    if level == "safe":
        advice = ("全部适用的检查已完成，未发现风险特征，可以访问。" if not pending else
                  f"已完成的检查未发现风险特征，但还有 {pending} 项检查未完成，建议联网复查后再决定。")
    else:
        advice = _LEVEL_ADVICE[level]
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>qrguard 安检报告</title>
<style>
body {{ font-family: "Microsoft YaHei", "PingFang SC", sans-serif; max-width: 860px;
  margin: 24px auto; padding: 0 16px; color: #222; background: #fafafa; }}
h1 {{ font-size: 20px; }}
.summary {{ display: flex; gap: 24px; align-items: center; padding: 16px;
  background: #fff; border: 1px solid #ddd; border-radius: 8px; }}
.score {{ font-size: 40px; font-weight: 700; }}
.badge {{ padding: 4px 12px; border-radius: 12px; color: #fff; font-size: 14px; }}
.lv-safe {{ background: #2e7d32; }}
.lv-suspicious {{ background: #ef6c00; }}
.lv-high {{ background: #c62828; }}
.lv-unknown {{ background: #616161; }}
table {{ border-collapse: collapse; width: 100%; background: #fff; margin: 8px 0; }}
th, td {{ border: 1px solid #ddd; padding: 6px 10px; text-align: left;
  font-size: 14px; vertical-align: top; }}
th {{ background: #f0f0f0; }}
td.w {{ text-align: right; font-weight: 700; white-space: nowrap; }}
td.ev, .ev {{ word-break: break-all; color: #555; }}
code {{ background: #f0f0f0; padding: 1px 5px; border-radius: 4px; }}
.veto {{ color: #c62828; font-weight: 700; }}
.trusted {{ color: #2e7d32; font-weight: 700; }}
.pending {{ color: #ef6c00; font-weight: 700; }}
.advice {{ padding: 12px 16px; background: #fff8e1; border-left: 4px solid #f9a825;
  border-radius: 4px; }}
.note {{ color: #888; font-size: 12px; }}
</style>
</head>
<body>
<h1>qrguard 二维码安检报告</h1>
<div class="summary">
  <div class="score">{data['score']}</div>
  <div><span class="badge lv-{level}">{_e(_LEVEL_LABEL[level])}（{_e(level)}）</span></div>
</div>
{veto_html}
{trusted_html}
{unverified_html}
<h2>命中理由（共 {len(data['scored'])} 条）</h2>
<table>
<tr><th>权重</th><th>规则</th><th>模块</th><th>理由</th><th>证据</th></tr>
{''.join(rows) if rows else "<tr><td colspan='5'>无</td></tr>"}
</table>
<h2>仅提示（不计分，共 {len(data['hints'])} 条）</h2>
<table>
<tr><th>权重</th><th>规则</th><th>模块</th><th>说明</th><th>性质</th></tr>
{''.join(hint_rows) if hint_rows else "<tr><td colspan='5'>无</td></tr>"}
</table>
<h2>未完成的检查（查不了 ≠ 安全，共 {len(data['unverifiable'])} 条）</h2>
<table>
<tr><th>模块</th><th>说明</th><th>证据</th></tr>
{''.join(unv_rows) if unv_rows else "<tr><td colspan='3'>无</td></tr>"}
</table>
<p class="advice">结论：{_e(advice)}</p>
<p class="note">链接已打码（hxxp://）呈现，本报告不含可点击链接。
生成：qrguard P9 report。</p>
</body>
</html>
"""


# ---------------------------------------------------------------- 入口

def render(result: dict, fmt: str = "text") -> str:
    """评分结果 -> 报告文本。

    fmt: text（终端 ASCII 报告）/ json / html（静态单文件）。
    所有格式统一打码链接；退出码约定见 __main__：
    0 safe / 2 suspicious / 3 high / 1 unknown。
    """
    fmt = str(fmt or "text").lower()
    if fmt not in _FORMATS:
        raise ValueError(f"未知报告格式: {fmt}（可选 {_FORMATS}）")
    data = _normalize(_masked_result(result))
    return {"text": _render_text, "json": _render_json, "html": _render_html}[fmt](data)
