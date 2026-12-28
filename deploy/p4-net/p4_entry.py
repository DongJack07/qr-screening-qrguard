# -*- coding: utf-8 -*-
"""P4 隔离环境独立入口（只在 docker / 云服务器隔离环境内运行，主人：D / P4）

用法（容器内，镜像 ENTRYPOINT 已指向本文件）：
    python /app/p4_entry.py "https://example.com/path"
    python /app/p4_entry.py "/samples/qrcode.png" --out /samples/result.json
    python /app/p4_entry.py "/samples/qrcode.png" --proxy http://host.docker.internal:7890

为什么不调用 python -m qrguard scan：
    __main__.py（主人 A）会依次调用 page.py（E）和 forensic.py（F），它们仍是 NotImplementedError 骨架；
    score.py / report.py（A）同样是骨架。本入口只串联已完成的 P1/P2/P3 + P4，
    输出标准 finding 五键列表，评分统一留给队长 P7。

安全保证：
    默认 net_require_container=True：若发现进程不在真实容器内，net 模块拒绝隔离直连并落 UNVERIFIABLE。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# 容器内入口位于 /app/p4_entry.py（包在 /app/qrguard）；
# 在仓库中直接脚本运行则位于 <repo>/deploy/p4-net/p4_entry.py（包在 <repo>/qrguard）。两种布局都支持。
_APP_DIR = Path(__file__).resolve().parent
for _candidate in (_APP_DIR, _APP_DIR.parent.parent):
    if (_candidate / "qrguard" / "__init__.py").is_file() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from qrguard import decode, parse  # noqa: E402
from qrguard.detect import net, static  # noqa: E402

_IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif"}


def _looks_like_image(target: str) -> bool:
    p = Path(target)
    return p.suffix.lower() in _IMAGE_SUFFIXES and p.is_file()


def run_target(target: str, proxy_url: str | None, budget_s: float, openphish: bool) -> list[dict]:
    if _looks_like_image(target):
        decoded = decode.decode_image(target)
        codes = decoded.get("codes") or []
        image_path = target
    else:
        # 非文件路径一律按二维码解码出的原始文本处理（支持 URL / WIFI / tel: 等）
        codes = [{"text": target, "position": None}]
        image_path = None

    results: list[dict] = []
    for code in codes:
        text = str(code.get("text") or "")
        parsed = parse.parse_payload(text)
        context = {
            "image_path": image_path,
            "codes": codes,
            "net_isolated_env": True,
            "net_require_container": True,
            "net_time_budget": budget_s,
            "net_openphish": openphish,
        }
        if proxy_url:
            context["proxy_url"] = proxy_url

        findings: list[dict] = []
        # P3 静态特征（纯文本离线）+ P4 网络取证；落地复跑 D1 在 net.detect 内部已完成
        findings.extend(static.detect(parsed, context))
        findings.extend(net.detect(parsed, context))
        results.append({
            "raw": text,
            "kind": parsed.get("kind"),
            "final_url": context.get("final_url"),
            "findings": findings,
        })
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="qrguard P4 isolated network forensics runner")
    ap.add_argument("target", help="URL string or QR image path inside container (e.g. /samples/qr.png)")
    ap.add_argument("--proxy", default=None, help="HTTP proxy URL (in container use host.docker.internal, not 127.0.0.1)")
    ap.add_argument("--budget", type=float, default=20.0, help="total network time budget in seconds (default 20)")
    ap.add_argument("--no-openphish", action="store_true", help="disable OpenPhish public feed check (enabled by default)")
    ap.add_argument("--out", default=None, help="write JSON result to this file path instead of stdout only")
    args = ap.parse_args()

    results = run_target(args.target, args.proxy, args.budget, not args.no_openphish)
    payload = {
        "target": args.target,
        "runner": "p4-isolated (P1 decode -> P2 parse -> P3 static + P4 net; score deferred to P7)",
        "results": results,
    }
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    print(text)
    if args.out:
        try:
            Path(args.out).write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"[warn] 写入 --out 失败: {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
