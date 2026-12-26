# -*- coding: utf-8 -*-
"""环境自检：生成 3 张测试二维码，再用解码器还原，验证整条链路可用。"""
import sys
from pathlib import Path

import qrcode
import zxingcpp
from PIL import Image

BASE = Path(__file__).parent
SAMPLES = BASE / "samples"
SAMPLES.mkdir(exist_ok=True)

# 三张测试图：正常网址 / IP 直连 / @ 陷阱（P3 阶段会用到）
cases = {
    "normal.png": "https://www.example.com/index.html",
    "ip_direct.png": "http://45.32.1.7/login",
    "at_trap.png": "http://www.bank.com@evil.cn/verify",
}

ok = True
for filename, text in cases.items():
    path = SAMPLES / filename
    qrcode.make(text).save(path)
    img = Image.open(path)
    results = zxingcpp.read_barcodes(img)
    decoded = results[0].text if results else None
    status = "通过" if decoded == text else "失败"
    if decoded != text:
        ok = False
    print(f"[{status}] {filename}: {decoded}")

print()
if ok:
    print("环境自检全部通过：生成 -> 解码链路可用。")
    print(f"Python: {sys.version.split()[0]}")
    print(f"样本目录: {SAMPLES}")
else:
    print("存在失败项，请检查上方输出。")
    sys.exit(1)
