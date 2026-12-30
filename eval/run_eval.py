# -*- coding: utf-8 -*-
"""P8 召回率运行器 —— 主人：A（队长）

读取 eval/samples.yaml，现场生成二维码测试图，跑
decode → parse → static → net(strict) → page → forensic → score，
逐样本核对期望 rule_id，产出 per-rule 召回率报告。

默认离线语义：net/page 需要安全通道，本地严格模式必然 UNVERIFIABLE，
所以 requires_net 样本默认跳过并在报告里单列（其召回由 D/E 的 mock 套件背书）。
加 --include-net 可强行纳入（预期这些样本离线跑不出期望规则）。

用法：
    python eval/run_eval.py                 # 离线样本召回
    python eval/run_eval.py --include-net   # 全部样本（联网类预期失败）
    python eval/run_eval.py --json          # 只打印 JSON 摘要不写文件
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

import qrcode
import yaml
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from qrguard import decode, parse, score  # noqa: E402
from qrguard.detect import static, net, page, forensic  # noqa: E402

SAMPLES_PATH = Path(__file__).resolve().parent / "samples.yaml"
OUTPUT_DIR = Path(__file__).resolve().parent / "output"
PAD_RE = re.compile(r"\{\{PAD:(\d+)\}\}")


# ---------------------------------------------------------------- 图像构造

def _expand(text: str) -> str:
    """payload 模板：{{PAD:N}} → N 个 A，用于超长样本。"""
    return PAD_RE.sub(lambda m: "A" * int(m.group(1)), text)


def _qr_img(payload: str, ec=qrcode.constants.ERROR_CORRECT_M, box: int = 8, border: int = 4):
    q = qrcode.QRCode(error_correction=ec, box_size=box, border=border)
    q.add_data(payload)
    q.make(fit=True)
    return q.make_image(fill_color="black", back_color="white").convert("RGB"), q


def build_image(spec: dict, workdir: Path, sample_id: str) -> Path:
    kind = spec.get("kind", "qr")
    path = workdir / f"{sample_id}.png"
    if kind == "qr":
        img, _ = _qr_img(_expand(spec["payload"]))
        img.save(path)
    elif kind == "qr_border0":
        img, _ = _qr_img(_expand(spec["payload"]), border=0)
        img.save(path)
    elif kind == "qr_logo":
        img, q = _qr_img(_expand(spec["payload"]), ec=qrcode.constants.ERROR_CORRECT_H, box=10)
        ratio = float(spec.get("logo_ratio", 0.34))
        size = int(q.modules_count * 10 * ratio)
        cx, cy = img.width // 2, img.height // 2
        ImageDraw.Draw(img).rectangle(
            [cx - size // 2, cy - size // 2, cx + size // 2, cy + size // 2], fill=(220, 40, 40)
        )
        img.save(path)
    elif kind == "multi_qr":
        payloads = [_expand(p) for p in spec["payloads"]]
        imgs = [_qr_img(p, ec=qrcode.constants.ERROR_CORRECT_H, box=8)[0] for p in payloads]
        gap = 60
        canvas = Image.new(
            "RGB", (sum(i.width for i in imgs) + gap * (len(imgs) + 1), max(i.height for i in imgs) + 2 * gap), "white"
        )
        x = gap
        for im in imgs:
            canvas.paste(im, (x, gap))
            x += im.width + gap
        canvas.save(path)
    elif kind == "multi_qr_overlap":
        payloads = [_expand(p) for p in spec["payloads"]]
        imgs = [_qr_img(p, ec=qrcode.constants.ERROR_CORRECT_H, box=10)[0] for p in payloads]
        canvas = Image.new("RGB", (800, 560), "white")
        canvas.paste(imgs[0], (30, 30))
        canvas.paste(imgs[1], (300, 170))
        canvas.save(path)
    elif kind == "screenshot":
        # 真实场景：别人随手截一张图发过来。网页排版 + 小码 + 缩放转发压缩。
        img, _ = _qr_img(_expand(spec["payload"]))
        page = Image.new("RGB", (900, 600), "white")
        ImageDraw.Draw(page).text((30, 30), "扫码领券 立即抢购", fill=(20, 20, 20))
        code_px = int(spec.get("code_px", 180))
        page.paste(img.resize((code_px, code_px), Image.LANCZOS), (360, 210))
        page.save(path)
    elif kind == "degraded":
        # 降质样本：先造一张有贴纸/结构的图，再缩放+重压缩模拟转发
        img, _ = _qr_img(_expand(spec["payload"]))
        canvas = Image.new("RGB", (800, 800), (25, 70, 130))
        canvas.paste(img, (215, 215))
        scale = float(spec.get("scale", 0.35))
        canvas = canvas.resize(
            (max(1, int(canvas.width * scale)), max(1, int(canvas.height * scale))),
            Image.LANCZOS,
        )
        quality = int(spec.get("jpeg_quality", 60))
        path = workdir / f"{sample_id}.jpg"
        canvas.save(path, "JPEG", quality=quality)
        return path
    else:
        raise ValueError(f"未知 image.kind: {kind}")
    return path


# ---------------------------------------------------------------- 单样本执行

def run_sample(sample: dict, workdir: Path, include_net: bool) -> dict:
    sid = sample["id"]
    spec = sample.get("image") or {}
    needs_net = bool(sample.get("requires_net"))
    if needs_net and not include_net:
        return {"id": sid, "status": "skipped", "reason": "requires_net"}

    img_path = build_image(spec, workdir, sid)
    decoded = decode.decode_image(str(img_path))
    codes = decoded.get("codes", [])
    if not codes:
        return {"id": sid, "status": "fail", "reason": "解码失败", "hit": [], "missing": sample.get("expect_rules", [])}

    # qr_logo 的 ec_inject：模拟声明纠错级别与实际冗余不一致
    inject_ec = spec.get("ec_inject")
    if inject_ec and codes:
        codes[0] = dict(codes[0], ec_level=str(inject_ec))

    context = {"image_path": str(img_path), "codes": codes}
    # 样本可声明图像来源（screenshot/photo/file），对应 P6 的像素级降权规则
    capture_source = sample.get("capture_source")
    if capture_source:
        context["capture_source"] = str(capture_source)
    findings: list = []
    parsed_list: list = []
    seen_texts: set = set()
    for code in codes:
        text = code["text"]
        if text in seen_texts:
            continue
        seen_texts.add(text)
        parsed = parse.parse_payload(text)
        parsed_list.append(parsed)
        findings.extend(static.detect(parsed, context))
        if include_net:
            findings.extend(net.detect(parsed, context))
            findings.extend(page.detect(parsed, context))
    first_parsed = parse.parse_payload(codes[0]["text"])
    findings.extend(forensic.detect(first_parsed, context))

    result = score.score(findings, {"parsed": parsed_list})
    hit_ids = {f["rule_id"] for f in findings if isinstance(f, dict)}
    expected = list(sample.get("expect_rules") or [])
    missing = [r for r in expected if r not in hit_ids]
    extras = sorted(hit_ids - set(expected) - {"UNVERIFIABLE"})

    status = "pass" if not missing else "fail"
    level_note = ""
    exp_level = sample.get("expect_level")
    # expect_level 按样本默认模式写（requires_net=false → 离线）。--include-net 下
    # 离线样本被注入 net/page 的 UNVERIFIABLE，level 语义变化，不做等级核对。
    if exp_level and not (include_net and not needs_net) and result["level"] != exp_level:
        status = "fail"
        level_note = f"level {result['level']} != 期望 {exp_level}"

    # expect_max_score：像素级取证不应给出硬结论的样本（截图/降质）用它卡上限。
    # 目的：这些场景下宁可"不下结论"，也不要把截图瑕疵当成风险证据。
    max_score = sample.get("expect_max_score")
    if isinstance(max_score, (int, float)) and result["score"] > max_score:
        status = "fail"
        note = f"score {result['score']} > 上限 {max_score}"
        level_note = f"{level_note}; {note}" if level_note else note

    return {
        "id": sid,
        "title": sample.get("title", ""),
        "status": status,
        "score": result["score"],
        "level": result["level"],
        "hit": sorted(hit_ids - {"UNVERIFIABLE"}),
        "missing": missing,
        "extras": extras,
        "level_note": level_note,
        "unverifiable_count": len(result["unverifiable"]),
    }


# ---------------------------------------------------------------- 报告

def build_report(results: list, meta: dict) -> dict:
    evaluated = [r for r in results if r["status"] in ("pass", "fail")]
    skipped = [r for r in results if r["status"] == "skipped"]

    rule_expect: dict = {}
    rule_hit: dict = {}
    for r in evaluated:
        sample = meta[r["id"]]
        for rid in sample.get("expect_rules") or []:
            rule_expect[rid] = rule_expect.get(rid, 0) + 1
        for rid in sample.get("expect_rules") or []:
            if rid in r["hit"]:
                rule_hit[rid] = rule_hit.get(rid, 0) + 1

    recall = [
        {"rule_id": rid, "expected_in": rule_expect[rid], "hit": rule_hit.get(rid, 0),
         "recall": round(rule_hit.get(rid, 0) / rule_expect[rid], 3)}
        for rid in sorted(rule_expect)
    ]
    n_pass = sum(1 for r in evaluated if r["status"] == "pass")
    return {
        "summary": {
            "total": len(results),
            "evaluated": len(evaluated),
            "passed": n_pass,
            "failed": len(evaluated) - n_pass,
            "skipped_net": len(skipped),
            "overall_sample_pass_rate": round(n_pass / len(evaluated), 3) if evaluated else 0,
        },
        "recall": recall,
        "samples": results,
    }


def render_markdown(report: dict, include_net: bool) -> str:
    s = report["summary"]
    lines = [
        "# P8 召回率报告",
        "",
        f"- 样本总数：{s['total']}（评测 {s['evaluated']}，通过 {s['passed']}，失败 {s['failed']}，"
        f"联网跳过 {s['skipped_net']}）",
        f"- 样本通过率：{s['overall_sample_pass_rate']:.1%}",
        f"- 联网样本：{'已纳入（离线跑，预期失败）' if include_net else '默认跳过（net/page 召回由 D/E mock 套件背书）'}",
        "",
        "## 按规则召回率",
        "",
        "| 规则 | 被期望样本数 | 命中 | 召回率 |",
        "|---|---|---|---|",
    ]
    for r in report["recall"]:
        lines.append(f"| {r['rule_id']} | {r['expected_in']} | {r['hit']} | {r['recall']:.0%} |")
    lines += ["", "## 样本明细", "", "| 样本 | 状态 | 分数/等级 | 命中 | 缺失 | 多余命中 |", "|---|---|---|---|---|---|"]
    for r in report["samples"]:
        if r["status"] == "skipped":
            lines.append(f"| {r['id']} | 跳过(需联网) | - | - | - | - |")
            continue
        note = f" {r['level_note']}" if r.get("level_note") else ""
        lines.append(
            f"| {r['id']} | {'✅' if r['status'] == 'pass' else '❌'} | {r['score']}/{r['level']}{note} "
            f"| {', '.join(r['hit']) or '-'} | {', '.join(r['missing']) or '-'} "
            f"| {', '.join(r['extras']) or '-'} |"
        )
    lines += [
        "",
        "## 覆盖边界说明",
        "",
        "- D5b 贴纸取证（外轮廓/亮度台阶/ELA）依赖实拍图像质量，离线合成样本不覆盖，",
        "  由 F 的 tests/test_forensic.py 离线用例背书。",
        "- net/page 特征的召回由 D（32 用例）/E（45 用例）mock 套件背书；",
        "  本表 requires_net 样本用于在有网环境复跑核对。",
        "- UNVERIFIABLE 不计入命中/缺失，单列计数。",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="P8 召回率运行器")
    ap.add_argument("--include-net", action="store_true", help="纳入 requires_net 样本（离线跑预期失败）")
    ap.add_argument("--json", action="store_true", help="JSON 摘要打到 stdout，不写报告文件")
    args = ap.parse_args()

    data = yaml.safe_load(SAMPLES_PATH.read_text(encoding="utf-8"))
    samples = data.get("samples", [])
    meta = {s["id"]: s for s in samples}

    workdir = Path(tempfile.mkdtemp(prefix="p8_eval_"))
    results = []
    for sample in samples:
        try:
            results.append(run_sample(sample, workdir, args.include_net))
        except Exception as exc:  # 样本构造错误不中断整轮
            results.append({"id": sample["id"], "title": sample.get("title", ""), "status": "fail",
                            "reason": f"runner 异常: {exc}", "score": 0, "level": "-",
                            "hit": [], "missing": sample.get("expect_rules", []),
                            "extras": [], "level_note": "runner 异常", "unverifiable_count": 0})
        mark = {"pass": "✅", "fail": "❌", "skipped": "⏭"}[results[-1]["status"]]
        print(f"{mark} {results[-1]['id']}" + (f"  缺 {results[-1].get('missing')}" if results[-1]["status"] == "fail" else ""))

    report = build_report(results, meta)
    s = report["summary"]
    print(f"\n通过 {s['passed']}/{s['evaluated']}（跳过联网 {s['skipped_net']}）")

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        md = OUTPUT_DIR / "recall_report.md"
        js = OUTPUT_DIR / "recall_report.json"
        md.write_text(render_markdown(report, args.include_net), encoding="utf-8")
        js.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"报告: {md}\n      {js}")
    return 0 if s["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
