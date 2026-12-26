# -*- coding: utf-8 -*-
"""P1 解码层 —— 主人：B
契约见 docs/interfaces.md 第 1 节。
流水线：图片输入 → 预处理 → 解码引擎 → payload + 码位置。
解码用 zxingcpp.read_barcodes(PIL.Image.open(path))，样本图在 samples/。
"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import zxingcpp
from PIL import Image, ImageOps

# 只认二维码族，避免一维条码误报到安检链路
_QR_FORMATS = zxingcpp.BarcodeFormat.QRCode | zxingcpp.BarcodeFormat.MicroQRCode
_UPSCALE = 2
# 放大后像素上限，避免超大图放大导致内存暴涨
_MAX_UPSCALE_PIXELS = 30_000_000
# 同一码在不同预处理候选图上重复命中时的中心容差（原图像素）
_DEDUP_TOLERANCE = 4


def _image_label(image_path: str | Path) -> str:
    """契约里的 image 字段：保留调用方给的路径形态，统一分隔符。"""
    return str(image_path).replace("\\", "/")


def _preprocess(image: Image.Image) -> Iterator[tuple[Image.Image, float]]:
    """预处理：产出 (候选图, 缩放倍率)，倍率用于把四角还原到原图坐标。

    1. 原图（统一 RGB，兼容 RGBA / 调色板等模式）
    2. 灰度 + 自动对比度（应对翻拍、低对比）
    3. 原图放大 2 倍（契约要求解不出时放大重试；同时可捞出一图多码里的小码）
    4. 灰度增强图放大 2 倍
    """
    base = image.convert("RGB")
    yield base, 1.0

    enhanced = ImageOps.autocontrast(ImageOps.grayscale(base), cutoff=1).convert("RGB")
    yield enhanced, 1.0

    if base.width * base.height * _UPSCALE * _UPSCALE <= _MAX_UPSCALE_PIXELS:
        size = (base.width * _UPSCALE, base.height * _UPSCALE)
        yield base.resize(size, Image.Resampling.LANCZOS), float(_UPSCALE)
        yield enhanced.resize(size, Image.Resampling.LANCZOS), float(_UPSCALE)


def _decode_candidate(candidate: Image.Image) -> list:
    """解码引擎：单个候选图上的 zxingcpp 调用，失败不向上抛异常。"""
    try:
        return zxingcpp.read_barcodes(candidate, formats=_QR_FORMATS)
    except Exception:
        return []


def _corners(barcode, scale: float, size: tuple[int, int]) -> list[list[int]]:
    """四角像素坐标，顺序同契约示例：左上 → 右上 → 右下 → 左下。"""
    width, height = size
    pos = barcode.position
    points = []
    for corner in (pos.top_left, pos.top_right, pos.bottom_right, pos.bottom_left):
        x = max(0, min(width, int(round(corner.x / scale))))
        y = max(0, min(height, int(round(corner.y / scale))))
        points.append([x, y])
    return points


def _center(position: list[list[int]]) -> tuple[float, float]:
    return (
        sum(p[0] for p in position) / len(position),
        sum(p[1] for p in position) / len(position),
    )


def _is_duplicate(text: str, position: list[list[int]], codes: list[dict]) -> bool:
    """同一码在不同预处理候选图上可能重复命中，按文本 + 中心位置去重。"""
    cx, cy = _center(position)
    for code in codes:
        if code["text"] != text:
            continue
        ex, ey = _center(code["position"])
        if abs(cx - ex) <= _DEDUP_TOLERANCE and abs(cy - ey) <= _DEDUP_TOLERANCE:
            return True
    return False


def decode_image(image_path: str | Path) -> dict:
    """图片 → 二维码内容与位置。契约见 docs/interfaces.md 第 1 节。

    1. 解码失败返回 {"image": ..., "codes": []}，不向上抛异常；
    2. 一图多码全部返回，不许只取第一个；
    3. 解不出时先试放大 2 倍再重试（并附带灰度增强候选）；
    4. position 给四角像素坐标（zxingcpp 结果里有）。
    """
    result = {"image": _image_label(image_path), "codes": []}
    try:
        with Image.open(image_path) as raw:
            raw.load()
            image = raw.copy()
    except Exception:
        return result

    size = image.size
    codes: list[dict] = []
    for candidate, scale in _preprocess(image):
        for barcode in _decode_candidate(candidate):
            text = getattr(barcode, "text", None)
            if text is None:
                continue
            position = _corners(barcode, scale, size)
            if _is_duplicate(text, position, codes):
                continue
            codes.append({"text": text, "position": position})

    result["codes"] = codes
    return result
