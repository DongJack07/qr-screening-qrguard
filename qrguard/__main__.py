# -*- coding: utf-8 -*-
"""唯一入口 —— 主人：A（队长）
用法：python -m qrguard scan <图片路径>
各层还没实现时，会明确提示卡在哪一层、该找谁。
"""
import argparse
import os
import socket
import ssl
import sys
from pathlib import Path

from . import decode, parse, score, report
from .detect import static, net, page, forensic

# 本机常见代理端口（v2rayN / Clash / 各类客户端），--proxy auto 时按序探测
_COMMON_PROXY_PORTS = (10808, 10809, 7890, 7897, 1080, 8888, 20171, 1087, 1081, 4780)

# 探测候选代理是否真能建隧道（只建隧道、不发任何请求，example.com 是保留域名）
_PROBE_HOST = "example.com"
_PROBE_PORT = 443


def _system_proxy_candidates() -> list[str]:
    """读取 Windows 系统代理设置（Internet 选项 → 局域网设置）。非 Windows / 读不到返回空。"""
    out: list[str] = []
    try:
        import winreg  # type: ignore  # 仅 Windows 可用
    except ImportError:
        return out
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        )
        with key:
            try:
                if int(winreg.QueryValueEx(key, "ProxyEnable")[0]) != 1:
                    return out
            except (OSError, ValueError):
                return out
            try:
                server = str(winreg.QueryValueEx(key, "ProxyServer")[0]).strip()
            except OSError:
                return out
        if not server:
            return out
        # ProxyServer 形如 "127.0.0.1:7890" 或 "http=127.0.0.1:7890;https=127.0.0.1:7890"
        for item in server.split(";"):
            item = item.strip()
            if not item:
                continue
            if "=" in item:
                _, item = item.split("=", 1)
            item = item.strip()
            if not item:
                continue
            out.append(item if item.startswith("http") else f"http://{item}")
    except OSError:
        return out
    return out


def _env_proxy_candidates() -> list[str]:
    """环境变量里的代理（很多 CLI 工具都认这套）。"""
    out: list[str] = []
    for name in ("QRGUARD_PROXY", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY"):
        val = os.environ.get(name, "").strip()
        if not val:
            continue
        out.append(val if val.startswith("http") else f"http://{val}")
    return out


def _probe_http_proxy(host: str, port: int, connect_timeout: float = 0.4,
                      io_timeout: float = 1.2, verify_tunnel: bool = True) -> tuple[bool, str]:
    """实测端口是不是**真能用**的 HTTP CONNECT 代理。

    连接阶段用很短的超时：没监听的端口会被 TUN 模式 / 防火墙静默丢弃，
    等满 1s+ 再逐个试会把探测拖到十几秒。

    2026-12-30 队长授权：`CONNECT 200` 不等于隧道通。v2rayN / xray 这类客户端
    对上游节点不可达的目标域名照样秒回 200，但隧道里一个字节都回不来——
    表现是所有联网项一起 TLS 握手超时，用户却看不出来是代理的问题。
    所以 CONNECT 成功后必须真做一次 TLS 握手；握手**超时**判不可用，
    证书类错误说明隧道是通的（net 层自己会记录证书风险），仍判可用。
    """
    sock = socket.socket()
    sock.settimeout(connect_timeout)
    try:
        sock.connect((host, port))
    except OSError as exc:
        sock.close()
        return False, net._explain_oserror(exc)
    try:
        sock.settimeout(io_timeout)
        req = (
            f"CONNECT {_PROBE_HOST}:{_PROBE_PORT} HTTP/1.1\r\n"
            f"Host: {_PROBE_HOST}:{_PROBE_PORT}\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 4096:
            chunk = sock.recv(1024)
            if not chunk:
                break
            head += chunk
        if not head:
            return False, "端口有监听但不回应 CONNECT（多半是 SOCKS 代理，不是 HTTP 代理）"
        status = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = status.split()
        if len(parts) < 2 or parts[1] != "200":
            return False, f"CONNECT 被拒绝: {status}"
        if not verify_tunnel:
            return True, status
        # 隧道建好了，真握手一次确认数据能回来
        try:
            sock.settimeout(io_timeout)
            ctx = ssl.create_default_context()
            tls = ctx.wrap_socket(sock, server_hostname=_PROBE_HOST)
            tls.close()
            return True, status
        except ssl.SSLCertVerificationError:
            # 有响应 = 隧道是通的；证书问题 net 层会自己记录，不该在这里把代理判死
            return True, status
        except (socket.timeout, TimeoutError) as exc:
            return False, (
                "CONNECT 应答正常但隧道内无数据 —— 代理上游节点不可达，"
                "换个节点或更新订阅（零直连回落，未直连目标）"
            )
        except (ssl.SSLError, OSError) as exc:
            # 有交互但握手没成：隧道是通的，保守判可用，不误杀
            return True, f"{status}（握手异常但隧道有响应: {exc.__class__.__name__}）"
    except OSError as exc:
        return False, net._explain_oserror(exc)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _discover_proxies(verbose: bool = True) -> list[str]:
    """收集并实测候选代理，返回可用列表（按 系统代理 → 环境变量 → 常见端口 排序，去重）。"""
    seen: set[str] = set()
    candidates: list[tuple[str, str, int]] = []

    def _add(url: str):
        url = url.strip().rstrip("/")
        if not url or url in seen:
            return
        seen.add(url)
        body = url.split("://", 1)[-1]
        host, _, port_s = body.partition(":")
        try:
            port = int(port_s) if port_s else 8080
        except ValueError:
            return
        candidates.append((url, host, port))

    for url in _system_proxy_candidates():
        _add(url)
    for url in _env_proxy_candidates():
        _add(url)
    for port in _COMMON_PROXY_PORTS:
        _add(f"http://127.0.0.1:{port}")

    good: list[str] = []
    skipped: dict[str, list[str]] = {}
    for url, host, port in candidates:
        ok, detail = _probe_http_proxy(host, port)
        if ok:
            good.append(url)
            if verbose:
                print(f"[proxy] 可用：{url}")
        else:
            skipped.setdefault(detail, []).append(f"{host}:{port}")
    if verbose and skipped:
        for detail, ports in skipped.items():
            print(f"[proxy] 跳过 {len(ports)} 个候选（{detail}）：{'、'.join(ports)}")
    return good


def main() -> int:
    ap = argparse.ArgumentParser(prog="qrguard", description="二维码安检：点开之前，先过安检")
    ap.add_argument("command", choices=["scan"])
    ap.add_argument("image", help="二维码图片路径")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--html", action="store_true", help="输出静态 HTML（建议配合 --out 写文件）")
    ap.add_argument("--out", metavar="PATH", help="报告写入文件而不是打印到屏幕")
    ap.add_argument("--proxy", metavar="URL",
                    help="联网取证用的代理地址（如 http://127.0.0.1:7890）；"
                         "写 auto 表示自动探测本机可用代理（系统代理 / 环境变量 / 常见端口，实测 CONNECT）；"
                         "不设则走严格模式（本机零出站）")
    ap.add_argument("--html-out", metavar="PATH",
                    help="同时把静态 HTML 报告写到该文件（终端仍打印文字报告）")
    ap.add_argument("--net-step-timeout", type=float, metavar="SEC",
                    help="单步（单跳/单请求）超时秒数，默认 3；境内直连境外大站时建议调大到 6-10")
    ap.add_argument("--no-openphish", action="store_true",
                    help="关闭 OpenPhish 在线黑名单比对（该源不可达时用，避免留下无解的未完成项）")
    ap.add_argument("--capture-source", choices=["auto", "file", "screenshot", "photo"],
                    default="auto",
                    help="图像来源：auto（自动判断，默认）/ file（原始文件）/ screenshot（屏幕截图）"
                         "/ photo（手机翻拍）。截图与翻拍的像素级取证只作提示，不下结论")
    args = ap.parse_args()

    proxy_urls: list[str] = []
    if args.proxy and args.proxy.lower() == "auto":
        proxy_urls = _discover_proxies(verbose=True)
        if not proxy_urls:
            print("[proxy] 未找到可用 HTTP 代理，按严格模式运行（本机零出站）——"
                  "报告里的联网项会全部标为「未完成核验」，不是安全结论")
            print("[proxy] 排查：① 确认 v2rayN / Clash 已启动；② 系统代理端口见 "
                  "设置 → 网络和 Internet → 代理；③ 若上面提示「隧道内无数据」，"
                  "说明客户端活着但上游节点不可达，换节点或更新订阅")
    elif args.proxy:
        proxy_urls = [args.proxy]
        # 显式指定的代理先实测一次：端口填错 / 客户端没启动时立刻说清，
        # 而不是等报告里冒出四条「代理不可达」才发现。
        try:
            body = args.proxy.split("://", 1)[-1].rstrip("/")
            host, _, port_s = body.partition(":")
            port = int(port_s) if port_s else 8080
            ok, detail = _probe_http_proxy(host, port)
            if not ok:
                print(f"[proxy] 警告：{args.proxy} 不可用 —— {detail}")
                print("[proxy] 仍按你指定的代理运行（不会偷偷换代理，也不会回落直连）；"
                      "确认端口后可重试，或改用 --proxy auto 自动探测")
        except (ValueError, OSError):
            print(f"[proxy] 警告：无法解析代理地址 {args.proxy}，按原样交给 net 层处理")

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
            if proxy_urls:
                context["proxy_urls"] = proxy_urls
            if args.net_step_timeout:
                context["net_step_timeout"] = args.net_step_timeout
            if args.no_openphish:
                context["net_openphish"] = False
            if args.capture_source != "auto":
                context["capture_source"] = args.capture_source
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
