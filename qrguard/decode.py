# -*- coding: utf-8 -*-
"""P1 解码层 —— 主人：B
契约见 docs/interfaces.md 第 1 节。
流水线：图片输入 → 预处理 → 解码引擎 → payload + 码位置。
解码用 zxingcpp.read_barcodes(PIL.Image.open(path))，样本图在 samples/。
"""
from __future__ import annotations

import math
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import zxingcpp
from PIL import Image, ImageOps

# 只认二维码族，避免一维条码误报到安检链路
_QR_FORMATS = zxingcpp.BarcodeFormat.QRCode | zxingcpp.BarcodeFormat.MicroQRCode
_UPSCALE = 2
# 放大后像素上限，避免超大图放大导致内存暴涨
_MAX_UPSCALE_PIXELS = 30_000_000
# 纠偏的计算量上限；超大图跳过旋转搜索
_MAX_DESKEW_PIXELS = 8_000_000
# 纠偏候选角度（度，逆时针为正），按偏离 0° 由近到远尝试
_DESKEW_ANGLES = (2, -2, 4, -4, 6, -6, 8, -8, 10, -10, 12, -12, 15, -15)
# 同一码在不同预处理候选图上重复命中时的中心容差（原图像素）
_DEDUP_TOLERANCE = 4


@dataclass(frozen=True)
class _Candidate:
    """一个预处理候选图及其坐标换算信息。

    scale: 相对原图的放大倍率；
    rotation: 放大后额外施加的逆时针旋转角度（0 表示未纠偏）。
    """

    image: Image.Image
    scale: float = 1.0
    rotation: float = 0.0


def _image_label(image_path: str | Path) -> str:
    """契约里的 image 字段：保留调用方给的路径形态，统一分隔符。"""
    return str(image_path).replace("\\", "/")


def _otsu_threshold(gray: Image.Image) -> int:
    """Otsu 自适应阈值：按灰度直方图求类间方差最大的切分点。"""
    hist = gray.histogram()
    total = sum(hist)
    total_sum = sum(i * count for i, count in enumerate(hist))
    weight_low = 0
    sum_low = 0
    best_t, best_var = 128, -1.0
    for t, count in enumerate(hist):
        weight_low += count
        if weight_low == 0:
            continue
        weight_high = total - weight_low
        if weight_high == 0:
            break
        sum_low += t * count
        mean_low = sum_low / weight_low
        mean_high = (total_sum - sum_low) / weight_high
        var = weight_low * weight_high * (mean_low - mean_high) ** 2
        if var > best_var:
            best_t, best_var = t, var
    return best_t if best_var > 0 else 128


def _binarize(gray: Image.Image) -> Image.Image:
    """灰度 → 二值化（0 / 255），保持 L 模式以便后续放大与旋转。"""
    threshold = _otsu_threshold(gray)
    return gray.point(lambda p: 255 if p > threshold else 0, mode="L")


def _binary_branch(base: Image.Image) -> _Candidate | None:
    """新增预处理分支：灰度 → 二值化 → 放大 2 倍。

    二值图用 NEAREST 放大，保留码元硬边界，避免插值把黑白糊成灰。
    """
    if base.width * base.height * _UPSCALE * _UPSCALE > _MAX_UPSCALE_PIXELS:
        return None
    gray = ImageOps.grayscale(base)
    binary = _binarize(gray)
    large = binary.resize(
        (base.width * _UPSCALE, base.height * _UPSCALE),
        Image.Resampling.NEAREST,
    )
    return _Candidate(large, float(_UPSCALE))


def _preprocess(image: Image.Image) -> Iterator[_Candidate]:
    """预处理：产出候选图，解码后按 scale / rotation 还原到原图坐标。

    1. 原图（统一 RGB，兼容 RGBA / 调色板等模式）
    2. 灰度 + 自动对比度（应对翻拍、低对比）
    3. 原图放大 2 倍（契约要求解不出时放大重试；同时可捞出一图多码里的小码）
    4. 灰度增强图放大 2 倍
    5. 灰度 → 二值化 → 放大 2 倍（硬边界候选）
    """
    base = image.convert("RGB")
    yield _Candidate(base, 1.0)

    enhanced = ImageOps.autocontrast(ImageOps.grayscale(base), cutoff=1).convert("RGB")
    yield _Candidate(enhanced, 1.0)

    if base.width * base.height * _UPSCALE * _UPSCALE <= _MAX_UPSCALE_PIXELS:
        size = (base.width * _UPSCALE, base.height * _UPSCALE)
        yield _Candidate(base.resize(size, Image.Resampling.LANCZOS), float(_UPSCALE))
        yield _Candidate(enhanced.resize(size, Image.Resampling.LANCZOS), float(_UPSCALE))

    binary_candidate = _binary_branch(base)
    if binary_candidate is not None:
        yield binary_candidate


def _deskew_candidates(candidate: _Candidate) -> Iterator[_Candidate]:
    """必要时纠偏：对二值放大图做小角度旋转搜索，按偏离 0° 由近到远。"""
    if candidate.image.width * candidate.image.height > _MAX_DESKEW_PIXELS:
        return
    for angle in _DESKEW_ANGLES:
        rotated = candidate.image.rotate(angle, resample=Image.Resampling.NEAREST, expand=True)
        yield _Candidate(rotated, candidate.scale, float(angle))


def _decode_candidate(candidate: _Candidate) -> list:
    """解码引擎：单个候选图上的 zxingcpp 调用，失败不向上抛异常。"""
    try:
        return zxingcpp.read_barcodes(candidate.image, formats=_QR_FORMATS)
    except Exception:
        return []


def _corners(barcode, candidate: _Candidate, size: tuple[int, int]) -> list[list[int]]:
    """四角像素坐标，顺序同契约示例：左上 → 右上 → 右下 → 左下。

    纠偏候选图中的坐标先逆旋转回放大图坐标系，再除以放大倍率回原图。
    """
    width, height = size
    pos = barcode.position
    angle = candidate.rotation
    rad = math.radians(angle)
    cos_a, sin_a = math.cos(rad), math.sin(rad)
    cr_x, cr_y = candidate.image.width / 2, candidate.image.height / 2
    c0_x, c0_y = width * candidate.scale / 2, height * candidate.scale / 2
    points = []
    for corner in (pos.top_left, pos.top_right, pos.bottom_right, pos.bottom_left):
        x, y = corner.x, corner.y
        if angle:
            dx, dy = x - cr_x, y - cr_y
            x = cos_a * dx - sin_a * dy + c0_x
            y = sin_a * dx + cos_a * dy + c0_y
        points.append([
            max(0, min(width, int(round(x / candidate.scale)))),
            max(0, min(height, int(round(y / candidate.scale)))),
        ])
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


def _collect(candidates: Iterator[_Candidate], size: tuple[int, int], codes: list[dict]) -> int:
    """对候选图逐个解码并收集结果，返回新命中的码数量。"""
    added = 0
    for candidate in candidates:
        for barcode in _decode_candidate(candidate):
            text = getattr(barcode, "text", None)
            if text is None:
                continue
            position = _corners(barcode, candidate, size)
            if _is_duplicate(text, position, codes):
                continue
            codes.append({"text": text, "position": position})
            added += 1
    return added


def decode_image(image_path: str | Path) -> dict:
    """图片 → 二维码内容与位置。契约见 docs/interfaces.md 第 1 节。

    1. 解码失败返回 {"image": ..., "codes": []}，不向上抛异常；
    2. 一图多码全部返回，不许只取第一个；
    3. 解不出时先试放大 2 倍再重试（含二值化分支与必要时纠偏）；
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
    base = image.convert("RGB")
    codes: list[dict] = []

    _collect(_preprocess(image), size, codes)

    # 必要时纠偏：常规分支（含二值化 2 倍）全解不出时，才做旋转搜索
    if not codes:
        binary_candidate = _binary_branch(base)
        if binary_candidate is not None:
            for candidate in _deskew_candidates(binary_candidate):
                if _collect(iter((candidate,)), size, codes):
                    break

    result["codes"] = codes
    return result
