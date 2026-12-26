# -*- coding: utf-8 -*-
"""P1 解码层 —— 主人：B
契约见 docs/interfaces.md 第 1 节。
流水线：图片输入 → 预处理 → 解码引擎 → payload + 码位置。
主引擎 zxing-cpp（pip 直装）；pyzbar（Windows 常缺 DLL）与
cv2.QRCodeDetector 为可选兜底，不写进 requirements.txt，缺失即自动顺延。
"""
from __future__ import annotations

import math
from collections.abc import Iterator, Sequence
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
# 同一码在不同引擎/候选图上重复命中时的包围盒 IoU 阈值
_DEDUP_IOU = 0.5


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


def _upscale_factor(base: Image.Image) -> float:
    """放大倍率：常规图给 2 倍；超大截图按内存预算缩小倍率，不直接放弃重试。"""
    pixels = max(1, base.width * base.height)
    factor = min(float(_UPSCALE), math.sqrt(_MAX_UPSCALE_PIXELS / pixels))
    return factor if factor > 1.05 else 1.0


def _binary_branch(base: Image.Image) -> _Candidate | None:
    """预处理分支：灰度 → 二值化 → 放大 2 倍。

    二值图用 NEAREST 放大，保留码元硬边界，避免插值把黑白糊成灰。
    """
    factor = _upscale_factor(base)
    if factor <= 1.0:
        return None
    gray = ImageOps.grayscale(base)
    binary = _binarize(gray)
    large = binary.resize(
        (max(1, int(round(base.width * factor))), max(1, int(round(base.height * factor)))),
        Image.Resampling.NEAREST,
    )
    return _Candidate(large, factor)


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

    factor = _upscale_factor(base)
    if factor > 1.0:
        size = (max(1, int(round(base.width * factor))), max(1, int(round(base.height * factor))))
        yield _Candidate(base.resize(size, Image.Resampling.LANCZOS), factor)
        yield _Candidate(enhanced.resize(size, Image.Resampling.LANCZOS), factor)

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


# ---------- 解码引擎链：zxing-cpp → pyzbar → cv2.QRCodeDetector ----------


def _order_corners(points: Sequence[tuple[float, float]]) -> list[tuple[float, float]]:
    """把任意起点/绕向的四角整理成契约顺序：左上 → 右上 → 右下 → 左下。

    先绕质心按极角排序得到顺时针环序，再以 x+y 最小点为左上起点。
    """
    pts = [(float(x), float(y)) for x, y in points][:4]
    cx = sum(p[0] for p in pts) / len(pts)
    cy = sum(p[1] for p in pts) / len(pts)
    pts.sort(key=lambda p: math.atan2(p[1] - cy, p[0] - cx))
    start = min(range(len(pts)), key=lambda i: pts[i][0] + pts[i][1])
    return pts[start:] + pts[:start]


def _zxingcpp_engine(image: Image.Image) -> list[tuple[str, list[tuple[float, float]]]]:
    """首选：zxing-cpp（requirements.txt 中唯一解码依赖）。"""
    barcodes = zxingcpp.read_barcodes(image, formats=_QR_FORMATS)
    codes = []
    for barcode in barcodes:
        pos = barcode.position
        corners = [(pos.top_left.x, pos.top_left.y), (pos.top_right.x, pos.top_right.y),
                   (pos.bottom_right.x, pos.bottom_right.y), (pos.bottom_left.x, pos.bottom_left.y)]
        codes.append((getattr(barcode, "text", ""), corners))
    return codes


def _pyzbar_engine(image: Image.Image) -> list[tuple[str, list[tuple[float, float]]]]:
    """备用：pyzbar（Windows 常缺 zbar DLL，未安装或加载失败时自动顺延）。"""
    from pyzbar import pyzbar

    codes = []
    for item in pyzbar.decode(image):
        data = item.data
        text = data.decode("utf-8", errors="replace") if isinstance(data, (bytes, bytearray)) else str(data)
        polygon = getattr(item, "polygon", None)
        if polygon and len(polygon) >= 4:
            corners = _order_corners([(p.x, p.y) for p in polygon])
            codes.append((text, corners))
    return codes


def _cv2_engine(image: Image.Image) -> list[tuple[str, list[tuple[float, float]]]]:
    """兜底：cv2.QRCodeDetector（需 opencv-python + numpy，可选）。"""
    import cv2
    import numpy as np

    frame = cv2.cvtColor(np.array(image.convert("RGB")), cv2.COLOR_RGB2BGR)
    detector = cv2.QRCodeDetector()
    codes = []
    if hasattr(detector, "detectAndDecodeMulti"):
        try:
            ok, texts, points, _ = detector.detectAndDecodeMulti(frame)
        except Exception:
            # 老版本 OpenCV 可能暴露方法但不可用，退回单码接口
            ok, texts, points = False, [], None
        if ok and points is not None:
            for text, quad in zip(texts, points):
                if text and len(quad) >= 4:
                    codes.append((text, _order_corners([(p[0], p[1]) for p in quad])))
    if not codes:
        text, points, _ = detector.detectAndDecode(frame)
        if text and points is not None and len(points) >= 4:
            codes.append((text, _order_corners([(p[0], p[1]) for p in points])))
    return codes


_ENGINE_ORDER = ("zxingcpp", "pyzbar", "cv2")
_ENGINES = {
    "zxingcpp": _zxingcpp_engine,
    "pyzbar": _pyzbar_engine,
    "cv2": _cv2_engine,
}
# 缺失 / DLL 加载失败的引擎本轮不再重复尝试
_engine_broken: set[str] = set()


def _decode_candidate(candidate: _Candidate) -> list[tuple[str, list[tuple[float, float]]]]:
    """解码引擎：按优先级尝试，前者未命中或不可用才顺延，异常不向上抛。"""
    for name in _ENGINE_ORDER:
        if name in _engine_broken:
            continue
        try:
            codes = _ENGINES[name](candidate.image)
        except (ImportError, OSError):
            # 未安装 / Windows 缺 zbar DLL → 本轮不再重试，永久降级
            _engine_broken.add(name)
            continue
        except Exception:
            # 单张图引擎内部异常只跳过该候选，不影响后续图片
            continue
        if codes:
            return codes
    return []


def _corners(
    points: Sequence[tuple[float, float]], candidate: _Candidate, size: tuple[int, int]
) -> list[list[int]]:
    """四角像素坐标，顺序同契约示例：左上 → 右上 → 右下 → 左下。

    纠偏候选图中的坐标先逆旋转回放大图坐标系，再除以放大倍率回原图。
    """
    width, height = size
    angle = candidate.rotation
    rad = math.radians(angle)
    cos_a, sin_a = math.cos(rad), math.sin(rad)
    cr_x, cr_y = candidate.image.width / 2, candidate.image.height / 2
    c0_x, c0_y = width * candidate.scale / 2, height * candidate.scale / 2
    result = []
    for x, y in points:
        if angle:
            dx, dy = x - cr_x, y - cr_y
            x = cos_a * dx - sin_a * dy + c0_x
            y = sin_a * dx + cos_a * dy + c0_y
        result.append([
            max(0, min(width, int(round(x / candidate.scale)))),
            max(0, min(height, int(round(y / candidate.scale)))),
        ])
    return result


def _bbox(position: list[list[int]]) -> tuple[int, int, int, int]:
    xs = [p[0] for p in position]
    ys = [p[1] for p in position]
    return min(xs), min(ys), max(xs), max(ys)


def _is_duplicate(text: str, position: list[list[int]], codes: list[dict]) -> bool:
    """同一码在不同预处理/引擎上可能重复命中，按文本 + 位置重合度去重。

    不同引擎给的四角可能有几像素偏差，用包围盒 IoU 避免同一码被记两次；
    一图多个相同内容但位置分开的码不会被误合并。
    """
    ax1, ay1, ax2, ay2 = _bbox(position)
    area_a = max(1, (ax2 - ax1) * (ay2 - ay1))
    for code in codes:
        if code["text"] != text:
            continue
        bx1, by1, bx2, by2 = _bbox(code["position"])
        inter = max(0, min(ax2, bx2) - max(ax1, bx1)) * max(0, min(ay2, by2) - max(ay1, by1))
        area_b = max(1, (bx2 - bx1) * (by2 - by1))
        if inter / max(1, area_a + area_b - inter) > _DEDUP_IOU:
            return True
        # 不同候选图的框大小略有偏差时，中心互相落入对方框内也算同一码
        cx, cy = (ax1 + ax2) / 2, (ay1 + ay2) / 2
        ex, ey = (bx1 + bx2) / 2, (by1 + by2) / 2
        if (bx1 <= cx <= bx2 and by1 <= cy <= by2) or (ax1 <= ex <= ax2 and ay1 <= ey <= ay2):
            return True
    return False


def _collect(candidates: Iterator[_Candidate], size: tuple[int, int], codes: list[dict]) -> int:
    """对候选图逐个解码并收集结果，返回新命中的码数量。"""
    added = 0
    for candidate in candidates:
        for text, points in _decode_candidate(candidate):
            if text is None:
                continue
            position = _corners(points, candidate, size)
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
