# -*- coding: utf-8 -*-
"""唯一入口 —— 主人：A（队长）
用法：python -m qrguard scan <图片路径>
各层还没实现时，会明确提示卡在哪一层、该找谁。
"""
import argparse
import socket
import sys
from pathlib import Path

from . import decode, parse, score, report
from .detect import static, net, page, forensic

# 本机常见代理端口（v2rayN / Clash / 各类客户端），--proxy auto 时按序探测
_COMMON_PROXY_PORTS = (10808, 7890, 7897, 1080, 8888, 20171, 1087, 1081, 4780)


def _detect_local_proxy() -> str | None:
    """探测本机监听中的常见代理端口，返回 http://127.0.0.1:<port>；没有则 None。"""
    for port in _COMMON_PROXY_PORTS:
        sock = socket.socket()
        sock.settimeout(0.3)
        try:
            sock.connect(("127.0.0.1", port))
            return f"http://127.0.0.1:{port}"
        except OSError:
            continue
        finally:
            sock.close()
    return None


def main() -> int:
    ap = argparse.ArgumentParser(prog="qrguard", description="二维码安检：点开之前，先过安检")
    ap.add_argument("command", choices=["scan"])
    ap.add_argument("image", help="二维码图片路径")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--html", action="store_true", help="输出静态 HTML（建议配合 --out 写文件）")
    ap.add_argument("--out", metavar="PATH", help="报告写入文件而不是打印到屏幕")
    ap.add_argument("--proxy", metavar="URL",
                    help="联网取证用的代理地址（如 http://127.0.0.1:7890），"
                         "写 auto 表示自动探测本机代理端口；不设则走严格模式（本机零出站）")
    ap.add_argument("--html-out", metavar="PATH",
                    help="同时把静态 HTML 报告写到该文件（终端仍打印文字报告）")
    ap.add_argument("--net-step-timeout", type=float, metavar="SEC",
                    help="单步（单跳/单请求）超时秒数，默认 3；境内直连境外大站时建议调大到 6-10")
    ap.add_argument("--no-openphish", action="store_true",
                    help="关闭 OpenPhish 在线黑名单比对（该源不可达时用，避免留下无解的未完成项）")
    args = ap.parse_args()

    proxy_url = args.proxy
    if proxy_url and proxy_url.lower() == "auto":
        proxy_url = _detect_local_proxy()
        if proxy_url:
            print(f"[proxy] 自动探测到本机代理：{proxy_url}")
        else:
            print("[proxy] 未探测到本机代理（10808/7890 等），按严格模式运行（本机零出站）")

    stages = [
        ("P1 解码(B)", lambda: decode.decode_image(args.image)),
    ]
    try:
        decoded = stages[0][1]()
        findings = []
        parsed_list = []
        # 相同 text 的码只检一次：避免 net 预算被重复放大、score 层重复计分
        seen_texts: set = set()
        for text_code in decoded["codes"]:
            text = text_code["text"]
            if text in seen_texts:
                continue
            seen_texts.add(text)
            parsed = parse.parse_payload(text)
            parsed_list.append(parsed)
            context = {"image_path": args.image, "codes": decoded["codes"]}
            if proxy_url:
                context["proxy_url"] = proxy_url
            if args.net_step_timeout:
                context["net_step_timeout"] = args.net_step_timeout
            if args.no_openphish:
                context["net_openphish"] = False
            for mod in (static, net, page, forensic):
                findings.extend(mod.detect(parsed, context))
        result = score.score(findings, {"parsed": parsed_list})
        fmt = "html" if args.html else ("json" if args.json else "text")
        output = report.render(result, fmt)
        if args.html_out:
            Path(args.html_out).write_text(report.render(result, "html"), encoding="utf-8")
            print(f"[report] HTML 报告已写入 {args.html_out}")
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
            print(f"报告已写入 {args.out}")
        else:
            print(output)
        return {"safe": 0, "suspicious": 2, "high": 3}.get(result["level"], 1)
    except NotImplementedError as e:
        print(f"[骨架阶段] {e} —— 该层实现后即可跑通全链路", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
