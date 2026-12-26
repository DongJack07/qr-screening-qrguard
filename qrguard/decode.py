# -*- coding: utf-8 -*-
"""P1 解码层 —— 主人：B
契约见 docs/interfaces.md 第 1 节。
可参考 hello_check.py 里已验证过的解码写法。
"""
from pathlib import Path


def decode_image(image_path: str | Path) -> dict:
    """图片 -> 二维码内容与位置。TODO(B): 实现 P1。

    要求：
    1. 解码失败返回 {"image": ..., "codes": []}，不向上抛异常；
    2. 一图多码全部返回，不许只取第一个；
    3. 解不出时先试放大 2 倍再重试；
    4. position 给四角像素坐标（zxingcpp 结果里有）。
    """
    raise NotImplementedError("P1 未实现：主人 B")
