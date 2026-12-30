# -*- coding: utf-8 -*-
"""P6 二维码本体取证（D5）—— 主人：F

契约见 docs/interfaces.md 第 3 节：``detect(parsed, context) -> list[dict]``，
每条 finding 固定五键 module / rule_id / weight / reason / evidence，可选附带
evidence_image（同时会把路径写进 evidence 文本）。

覆盖范围
--------
D5a 一图多码 / 重叠：解码位置框相交，或同图多个 URL 码指向不同注册域。
D5b 贴纸覆盖：码框四边形规整度、码外第二条平行轮廓、边距与背景的亮度/色温台阶、
    JPEG 二次压缩（ELA）误差是否沿码外矩形集中。
D5c logo 遮挡与纠错级别：量中心非码元色块面积，反推至少需要的纠错级别，
    遮挡占比超过声明级别近似容量却仍可解码时输出不一致线索。
D5d 结构合法性：三个定位图案 1:1:3:1:1、静区是否被裁掉、版本号与数据量是否矛盾。
D5e 支付码篡改（研究型）：仅当调用方通过 context 提供参考模板与 ROI 时做
    金额区/商户名区像素差异比对；没有模板时明确 UNVERIFIABLE，不当作安全。

边界与安全
----------
* 纯本地离线分析：不联网、不上传图片、不执行任何页面/JS。
* 只依赖 Pillow、PyYAML、zxing-cpp、qrcode（均为 requirements.txt 已有依赖）。
* 位置以 context["codes"] 的 position 为准，不重复解码来定位；仅在需要 D5c/D5d
  的纠错级别/版本元数据时对原图做一次只读元数据探针（context codes 已带
  version/ec_level 时直接使用，不再解码）。
* D5a 是图片级结论，按契约逐码调用时只在主码（codes[0]）那次调用输出，避免重复计分。
* 翻拍照片（EXIF 相机标记或 context["capture_source"]="photo"）上，D5b/D5c/D5d/D5e
  的像素线索一律 weight=0、理由前缀“仅提示、不下结论”；D5a 的解码内容结论不受影响。
* 误报边界：印刷在彩色底上的普通二维码也可能出现“外轮廓/亮度台阶”；
  压缩过的正常 JPEG 可能出现 ELA 线索；低纠错级别配合较大 logo 不必然是恶意。
  这些都只是取证线索，最终等级由 P7 结合其他模块判断。准确率边界见 docs/forensic.md。
* 规则/权重/开关在 qrguard/forensic_config.yaml；命中项证据图默认写 output/forensic/
  （已在 .gitignore 的 output/ 下），可用 context["forensic_evidence_dir"] 覆盖目录。
"""
from __future__ import annotations

import io
import math
import re
import statistics
from collections import deque
from copy import deepcopy
from pathlib import Path

import yaml
import zxingcpp
from PIL import Image, ImageChops, ImageDraw, ImageOps

from ..parse import parse_payload

_CONFIG_PATH = Path(__file__).resolve().parent.parent / "forensic_config.yaml"

# 与 forensic_config.yaml 一致的兜底默认值；YAML 只覆盖其中出现的键。
_DEFAULTS: dict = {
    "version": 1,
    "features": {
        "D5a_multi_code": True,
        "D5a_overlap": True,
        "D5b_quad_geometry": True,
        "D5b_outer_contour": True,
        "D5b_tone_step": True,
        "D5b_ela": True,
        "D5c_logo_ec": True,
        "D5d_structure": True,
        "D5e_payment_template": True,
    },
    "weights": {
        "MULTI_CODE_DIFFERENT_DOMAIN": 60,
        "MULTI_CODE_OVERLAP": 60,
        "QR_QUAD_IRREGULAR": 10,
        "STICKER_OUTER_CONTOUR": 25,
        "STICKER_TONE_STEP": 20,
        "STICKER_ELA_RECTANGLE": 20,
        "LOGO_OCCLUSION_DETECTED": 0,
        "LOGO_EC_INCONSISTENT": 45,
        "STRUCTURE_FINDER_INVALID": 20,
        "QUIET_ZONE_MISSING": 10,
        "QR_VERSION_CAPACITY_MISMATCH": 30,
        "PAYMENT_AMOUNT_REGION_CHANGED": 20,
        "PAYMENT_MERCHANT_REGION_CHANGED": 25,
    },
    "thresholds": {
        "overlap_min_ratio": 0.02,
        "quad_max_angle_deviation_deg": 12.0,
        "quad_max_side_ratio": 1.25,
        "work_max_dimension": 1400,
        "ela_max_dimension": 1200,
        "contour_min_median_gradient": 18.0,
        "contour_min_coverage": 0.70,
        "contour_min_sides": 3,
        "contour_start_modules": 0.75,
        "contour_end_modules": 24.0,
        "contour_max_fraction": 0.42,
        "tone_min_delta_luma": 22.0,
        "tone_min_delta_rgb": 24.0,
        "tone_min_delta_warmth": 18.0,
        "tone_min_sides": 2,
        "ela_start_modules": 1.25,
        "ela_min_peak_error": 4.0,
        "ela_min_peak_ratio": 1.8,
        "ela_min_sides": 3,
        "logo_rect_size": 256,
        "logo_central_fraction": 0.62,
        "logo_erode_px": 1,
        "logo_color_tolerance": 80.0,
        "logo_min_component_ratio": 0.002,
        "logo_min_compactness": 0.30,
        "ec_capacity": {"L": 0.07, "M": 0.15, "Q": 0.25, "H": 0.30},
        "ec_tolerance": 0.02,
        "finder_min_match": 0.85,
        "finder_min_lines": 5,
        "quiet_sample_modules": 3.5,
        "quiet_min_light_fraction": 0.75,
        "payment_roi_min_mean_diff": 14.0,
        "payment_roi_min_changed_fraction": 0.05,
        "payment_roi_pixel_delta": 30,
    },
    "evidence": {"enabled": True, "output_dir": "output/forensic"},
}

_PHOTO_HINT_RULES = frozenset({
    "QR_QUAD_IRREGULAR",
    "STICKER_OUTER_CONTOUR",
    "STICKER_TONE_STEP",
    "STICKER_ELA_RECTANGLE",
    "LOGO_OCCLUSION_DETECTED",
    "LOGO_EC_INCONSISTENT",
    "STRUCTURE_FINDER_INVALID",
    "QUIET_ZONE_MISSING",
    "PAYMENT_AMOUNT_REGION_CHANGED",
    "PAYMENT_MERCHANT_REGION_CHANGED",
})

_EC_ORDER = ("L", "M", "Q", "H")
_EVIDENCE_MAX_CHARS = 500


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------


def _merge(base: dict, override: dict) -> None:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value


def _load_config() -> dict:
    with _CONFIG_PATH.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError("forensic_config.yaml 顶层必须是映射")
    merged = deepcopy(_DEFAULTS)
    _merge(merged, data)
    for section in ("features", "weights", "thresholds", "evidence"):
        if not isinstance(merged.get(section), dict):
            raise ValueError(f"forensic_config.yaml 的 {section} 必须是映射")
    return merged


def _config_for(context: dict) -> dict:
    cfg = _load_config()
    features = context.get("forensic_features")
    if isinstance(features, dict):
        _merge(cfg["features"], features)
    thresholds = context.get("forensic_thresholds")
    if isinstance(thresholds, dict):
        _merge(cfg["thresholds"], thresholds)
    return cfg


# ---------------------------------------------------------------------------
# finding / 证据输出
# ---------------------------------------------------------------------------


def _clip(text: object, limit: int = _EVIDENCE_MAX_CHARS) -> str:
    value = re.sub(r"\s+", " ", str(text)).strip()
    if len(value) > limit:
        return value[: limit - 1] + "…"
    return value


def _unverifiable(reason: str, evidence: str = "") -> dict:
    return {
        "module": "forensic",
        "rule_id": "UNVERIFIABLE",
        "weight": 0,
        "reason": reason,
        "evidence": evidence or reason,
    }


class _EvidenceSink:
    """命中项证据图：原图画框或保存自绘误差图，文件名稳定可复现。"""

    def __init__(self, context: dict, cfg: dict, source_path):
        self.source_path = Path(source_path) if source_path else None
        self.enabled = bool(cfg["evidence"].get("enabled", True)) and context.get(
            "forensic_evidence", True
        ) is not False
        self.output_dir = context.get("forensic_evidence_dir") or cfg["evidence"].get(
            "output_dir", "output/forensic"
        )
        raw_codes = context.get("codes")
        self.codes = raw_codes if isinstance(raw_codes, list) else []
        self.used: dict[str, int] = {}

    def _next_path(self, rule_id: str) -> Path:
        stem = self.source_path.stem if self.source_path is not None else "image"
        stem = re.sub(r"[^\w.-]+", "_", stem, flags=re.UNICODE) or "image"
        count = self.used.get(rule_id, 0) + 1
        self.used[rule_id] = count
        suffix = "" if count == 1 else f"_{count}"
        return Path(self.output_dir) / f"{stem}_{rule_id.lower()}{suffix}.png"

    def _base_draw(self, draw: ImageDraw.ImageDraw, img: Image.Image) -> None:
        width = max(2, round(max(img.size) / 500))
        for index, code in enumerate(self.codes):
            if not isinstance(code, dict):
                continue
            pts = _points(code.get("position"))
            if not pts:
                continue
            draw.line(pts + [pts[0]], fill=(0, 170, 255), width=width)
            draw.text((pts[0][0] + 3, pts[0][1] + 3), str(index + 1), fill=(0, 120, 220))

    def annotate(self, rule_id: str, extra_draw=None) -> str | None:
        if not self.enabled or self.source_path is None:
            return None
        try:
            with Image.open(self.source_path) as raw:
                img = raw.convert("RGB")
                img.load()
            draw = ImageDraw.Draw(img)
            self._base_draw(draw, img)
            if extra_draw is not None:
                extra_draw(draw, img)
            path = self._next_path(rule_id)
            path.parent.mkdir(parents=True, exist_ok=True)
            img.save(path, "PNG")
            return path.as_posix()
        except Exception:
            return None

    def save_image(self, rule_id: str, image: Image.Image) -> str | None:
        if not self.enabled or image is None:
            return None
        try:
            path = self._next_path(rule_id)
            path.parent.mkdir(parents=True, exist_ok=True)
            image.convert("RGB").save(path, "PNG")
            return path.as_posix()
        except Exception:
            return None


def _finish(
    rule_id: str,
    cfg: dict,
    photo: bool,
    reason: str,
    detail: str,
    sink: _EvidenceSink | None,
    extra_draw=None,
    image_override: Image.Image | None = None,
) -> dict:
    weight = int(cfg["weights"].get(rule_id, 0))
    if photo and rule_id in _PHOTO_HINT_RULES:
        weight = 0
        reason = "（翻拍照片仅提示，不下结论）" + reason
    image_path = None
    if sink is not None:
        if image_override is not None:
            image_path = sink.save_image(rule_id, image_override)
        else:
            image_path = sink.annotate(rule_id, extra_draw)
    evidence = _clip(detail)
    if image_path:
        evidence = f"{evidence}；证据图: {image_path}"
    elif sink is not None and sink.enabled:
        evidence = f"{evidence}；证据图未生成"
    finding = {
        "module": "forensic",
        "rule_id": rule_id,
        "weight": weight,
        "reason": reason,
        "evidence": evidence,
    }
    if image_path:
        finding["evidence_image"] = image_path
    return finding


# ---------------------------------------------------------------------------
# 几何与基础工具
# ---------------------------------------------------------------------------


def _points(position) -> list[tuple[float, float]] | None:
    if not isinstance(position, (list, tuple)) or len(position) != 4:
        return None
    pts: list[tuple[float, float]] = []
    for point in position:
        if not isinstance(point, (list, tuple)) or len(point) < 2:
            return None
        try:
            x, y = float(point[0]), float(point[1])
        except (TypeError, ValueError):
            return None
        if not (math.isfinite(x) and math.isfinite(y)):
            return None
        pts.append((x, y))
    return pts


def _signed_area(poly: list[tuple[float, float]]) -> float:
    total = 0.0
    for i, (x1, y1) in enumerate(poly):
        x2, y2 = poly[(i + 1) % len(poly)]
        total += x1 * y2 - x2 * y1
    return total / 2.0


def _poly_area(poly: list[tuple[float, float]]) -> float:
    return abs(_signed_area(poly)) if len(poly) >= 3 else 0.0


def _bbox(poly) -> tuple[float, float, float, float]:
    xs = [p[0] for p in poly]
    ys = [p[1] for p in poly]
    return min(xs), min(ys), max(xs), max(ys)


def _side_lengths(poly: list[tuple[float, float]]) -> list[float]:
    result = []
    for i, (x1, y1) in enumerate(poly):
        x2, y2 = poly[(i + 1) % len(poly)]
        result.append(math.hypot(x2 - x1, y2 - y1))
    return result


def _outward_normal(a: tuple[float, float], b: tuple[float, float], orient: float):
    dx, dy = b[0] - a[0], b[1] - a[1]
    length = math.hypot(dx, dy)
    if length <= 1e-9:
        return (0.0, 0.0)
    # 图像坐标 y 向下；signed_area>0 时顶点为顺时针，右法线即外法线
    return (orient * dy / length, orient * -dx / length)


def _offset_quad(quad: list[tuple[float, float]], distance: float):
    orient = 1.0 if _signed_area(quad) >= 0 else -1.0
    normals = [
        _outward_normal(quad[i], quad[(i + 1) % 4], orient) for i in range(4)
    ]
    result = []
    for i, (x, y) in enumerate(quad):
        prev = normals[(i - 1) % 4]
        curr = normals[i]
        result.append(
            (x + (prev[0] + curr[0]) * distance, y + (prev[1] + curr[1]) * distance)
        )
    return result


def _map_uv(quad, u: float, v: float):
    tl, tr, br, bl = quad
    top = (tl[0] + (tr[0] - tl[0]) * u, tl[1] + (tr[1] - tl[1]) * u)
    bottom = (bl[0] + (br[0] - bl[0]) * u, bl[1] + (br[1] - bl[1]) * u)
    return (top[0] + (bottom[0] - top[0]) * v, top[1] + (bottom[1] - top[1]) * v)


def _quad_iou(a, b) -> tuple[float, list[tuple[float, float]]]:
    inter = _poly_clip(a, b)
    inter_area = _poly_area(inter)
    union = _poly_area(a) + _poly_area(b) - inter_area
    return (inter_area / union if union > 1e-9 else 0.0), inter


def _poly_clip(subject, clip):
    """Sutherland-Hodgman 凸多边形求交（QR 位置框为凸四边形）。"""
    if len(subject) < 3 or len(clip) < 3:
        return []
    orient = 1.0 if _signed_area(clip) >= 0 else -1.0
    output = list(subject)

    def inside(p, a, b):
        cross = (b[0] - a[0]) * (p[1] - a[1]) - (b[1] - a[1]) * (p[0] - a[0])
        return cross * orient >= -1e-9

    def intersect(p, q, a, b):
        rx, ry = q[0] - p[0], q[1] - p[1]
        sx, sy = b[0] - a[0], b[1] - a[1]
        denom = rx * sy - ry * sx
        if abs(denom) <= 1e-12:
            return q
        t = ((a[0] - p[0]) * sy - (a[1] - p[1]) * sx) / denom
        return (p[0] + t * rx, p[1] + t * ry)

    for i in range(len(clip)):
        a, b = clip[i], clip[(i + 1) % len(clip)]
        current = output
        output = []
        if not current:
            break
        s = current[-1]
        for e in current:
            if inside(e, a, b):
                if not inside(s, a, b):
                    output.append(intersect(s, e, a, b))
                output.append(e)
            elif inside(s, a, b):
                output.append(intersect(s, e, a, b))
            s = e
    return output


def _quad_metrics(quad) -> dict:
    sides = _side_lengths(quad)
    mean_side = sum(sides) / 4.0
    min_side, max_side = min(sides), max(sides)
    side_ratio = max_side / max(min_side, 1e-9)
    deviations = []
    for i in range(4):
        prev = quad[(i - 1) % 4]
        cur = quad[i]
        nxt = quad[(i + 1) % 4]
        v1 = (prev[0] - cur[0], prev[1] - cur[1])
        v2 = (nxt[0] - cur[0], nxt[1] - cur[1])
        n1 = math.hypot(*v1)
        n2 = math.hypot(*v2)
        if n1 <= 1e-9 or n2 <= 1e-9:
            deviations.append(90.0)
            continue
        cos_v = max(-1.0, min(1.0, (v1[0] * v2[0] + v1[1] * v2[1]) / (n1 * n2)))
        angle = math.degrees(math.acos(cos_v))
        deviations.append(abs(angle - 90.0))
    return {
        "sides": sides,
        "mean_side": mean_side,
        "side_ratio": side_ratio,
        "max_angle_deviation": max(deviations),
        "angle_deviations": deviations,
        "area": _poly_area(quad),
    }


# ---------------------------------------------------------------------------
# 图像读取与像素采样
# ---------------------------------------------------------------------------


class _Source:
    """一次取证只读一次原图；保留原图用于整流/ELA，另做受限工作图供采样。"""

    def __init__(self, image_path, max_dimension: float):
        with Image.open(image_path) as raw:
            raw.load()
            self.format = (raw.format or "").upper()
            self.size = raw.size
            self.camera_exif = False
            try:
                exif = raw.getexif()
                for tag in (271, 272, 42036, 34853, 37386):
                    if exif.get(tag):
                        self.camera_exif = True
                        break
            except Exception:
                self.camera_exif = False
            self.full = raw.convert("RGB")
        width, height = self.full.size
        if max(width, height) > max_dimension > 0:
            scale = float(max_dimension) / float(max(width, height))
            size = (max(1, int(round(width * scale))), max(1, int(round(height * scale))))
            work = self.full.resize(size, Image.Resampling.BILINEAR)
        else:
            work = self.full.copy()
        self.work = work
        self.w, self.h = work.size
        self.scale = self.w / float(width) if width else 1.0
        self.rgb_bytes = work.tobytes()
        self.gray_bytes = ImageOps.grayscale(work).tobytes()
        self._metadata_ready = False
        self._metadata: list[dict] = []

    def sample_gray(self, x: float, y: float):
        return _bilinear(self.gray_bytes, self.w, self.h, 1, x, y)

    def sample_rgb(self, x: float, y: float):
        return _bilinear(self.rgb_bytes, self.w, self.h, 3, x, y)


def _bilinear(data: bytes, width: int, height: int, channels: int, x: float, y: float):
    if x < 0 or y < 0 or x > width - 1 or y > height - 1:
        return None
    x0 = int(math.floor(x))
    y0 = int(math.floor(y))
    x1 = min(x0 + 1, width - 1)
    y1 = min(y0 + 1, height - 1)
    fx, fy = x - x0, y - y0
    w00 = (1 - fx) * (1 - fy)
    w10 = fx * (1 - fy)
    w01 = (1 - fx) * fy
    w11 = fx * fy

    def value(ix, iy, c):
        return data[(iy * width + ix) * channels + c]

    if channels == 1:
        return (
            value(x0, y0, 0) * w00
            + value(x1, y0, 0) * w10
            + value(x0, y1, 0) * w01
            + value(x1, y1, 0) * w11
        )
    return tuple(
        value(x0, y0, c) * w00
        + value(x1, y0, c) * w10
        + value(x0, y1, c) * w01
        + value(x1, y1, c) * w11
        for c in range(channels)
    )


def _is_photo(context: dict, source: _Source | None) -> bool:
    explicit = str(context.get("capture_source") or "").strip().lower()
    if explicit in ("photo", "camera", "mobile_photo", "翻拍"):
        return True
    if explicit in ("screenshot", "screen", "file", "synthetic"):
        return False
    return bool(source is not None and source.camera_exif)


def _rectify(source: _Source, quad, out_size: int) -> Image.Image:
    tl, tr, br, bl = quad
    data = (tl[0], tl[1], bl[0], bl[1], br[0], br[1], tr[0], tr[1])
    return source.full.transform(
        (out_size, out_size), Image.Transform.QUAD, data, resample=Image.Resampling.BILINEAR
    )


# ---------------------------------------------------------------------------
# 元数据探针（版本 / 纠错级别；不替代 decode 的 position）
# ---------------------------------------------------------------------------


def _corners_of(barcode):
    pos = barcode.position
    return [
        [pos.top_left.x, pos.top_left.y],
        [pos.top_right.x, pos.top_right.y],
        [pos.bottom_right.x, pos.bottom_right.y],
        [pos.bottom_left.x, pos.bottom_left.y],
    ]


def _source_metadata(source: _Source) -> list[dict]:
    if source._metadata_ready:
        return source._metadata
    source._metadata_ready = True
    metas: list[dict] = []
    try:
        barcodes = zxingcpp.read_barcodes(source.full)
    except Exception:
        barcodes = []
    for barcode in barcodes:
        try:
            extra = getattr(barcode, "extra", {}) or {}
            fmt = str(getattr(barcode, "format", "") or "")
            version_raw = extra.get("Version") or getattr(barcode, "version", None)
            version = None
            if version_raw not in (None, ""):
                try:
                    version = int(str(version_raw))
                except (TypeError, ValueError):
                    version = None
            ec = getattr(barcode, "ec_level", None) or extra.get("ECLevel") or ""
            metas.append(
                {
                    "text": getattr(barcode, "text", None) or "",
                    "position": _corners_of(barcode),
                    "version": version,
                    "ec": str(ec).strip().upper()[:1],
                    "format": fmt,
                    "micro": "micro" in fmt.lower(),
                    "uec": extra.get("UEC"),
                }
            )
        except Exception:
            continue
    source._metadata = metas
    return metas


def _metadata_for(source: _Source, code: dict, quad) -> dict | None:
    """优先取 context code 已带的 version/ec_level，否则做只读元数据探针。"""
    injected_version = code.get("version", code.get("qr_version"))
    injected_ec = code.get("ec_level", code.get("ec"))
    result = None
    best_key = None
    for meta in _source_metadata(source):
        iou, _ = _quad_iou(meta["position"], quad)
        same_text = meta.get("text") == code.get("text")
        if not same_text and iou < 0.25:
            continue
        key = (1 if same_text else 0, iou)
        if best_key is None or key > best_key:
            best_key = key
            result = dict(meta)
    if result is None:
        result = {
            "text": code.get("text") or "",
            "position": [list(p) for p in quad],
            "version": None,
            "ec": "",
            "format": "QR Code",
            "micro": False,
            "uec": None,
        }
    if injected_version not in (None, ""):
        try:
            result["version"] = int(str(injected_version))
        except (TypeError, ValueError):
            result["version"] = None
    if injected_ec not in (None, ""):
        result["ec"] = str(injected_ec).strip().upper()[:1]
    return result


# ---------------------------------------------------------------------------
# D5a：一图多码 / 重叠
# ---------------------------------------------------------------------------


def _is_primary_call(parsed: dict, codes: list[dict]) -> bool:
    if not codes:
        return False
    return parsed.get("raw") == codes[0].get("text")


def _domain_of(text: str):
    try:
        parsed = parse_payload(text)
    except Exception:
        return None, None
    if parsed.get("kind") != "url":
        return None, None
    host = parsed.get("host") or ""
    domain = parsed.get("registered_domain") or host
    domain = str(domain).strip().rstrip(".").lower()
    return (domain or None), host


def _multi_code_findings(parsed, codes, cfg, sink) -> list[dict]:
    findings: list[dict] = []
    features = cfg["features"]
    th = cfg["thresholds"]
    texts = [str(code.get("text") or "") if isinstance(code, dict) else "" for code in codes]

    if features.get("D5a_multi_code"):
        domains = []
        for index, text in enumerate(texts):
            domain, host = _domain_of(text)
            if domain:
                domains.append((index, domain, host))
        distinct = sorted({item[1] for item in domains})
        if len(distinct) >= 2:
            labels = "，".join(f"第{i + 1}码 {domain}" for i, domain, _ in domains)

            def draw_domains(draw, img):
                width = max(3, round(max(img.size) / 350))
                for i, domain, _ in domains:
                    pts = _points(codes[i].get("position"))
                    if pts:
                        draw.line(pts + [pts[0]], fill=(255, 40, 40), width=width)

            findings.append(
                _finish(
                    "MULTI_CODE_DIFFERENT_DOMAIN",
                    cfg,
                    False,
                    "同一图片中多个二维码指向不同注册域，疑似码替换/诱导",
                    f"共 {len(codes)} 个码，指向 {len(distinct)} 个不同注册域：{labels}",
                    sink,
                    draw_domains,
                )
            )

    if features.get("D5a_overlap"):
        quads = []
        for index, code in enumerate(codes):
            pts = _points(code.get("position")) if isinstance(code, dict) else None
            if pts and _poly_area(pts) > 1.0:
                quads.append((index, pts))
        worst = None
        min_ratio = float(th["overlap_min_ratio"])
        for a in range(len(quads)):
            for b in range(a + 1, len(quads)):
                i, pts_i = quads[a]
                j, pts_j = quads[b]
                inter = _poly_clip(pts_i, pts_j)
                inter_area = _poly_area(inter)
                if inter_area <= 0:
                    continue
                smaller = min(_poly_area(pts_i), _poly_area(pts_j))
                ratio = inter_area / max(smaller, 1e-9)
                if ratio <= min_ratio:
                    continue
                if texts[i] == texts[j] and ratio > 0.90:
                    # 同文本、几乎完全重合：更像解码器重复命中，不作为叠贴
                    continue
                if worst is None or ratio > worst[0]:
                    worst = (ratio, i, j, inter)
        if worst is not None:
            ratio, i, j, inter = worst

            def draw_overlap(draw, img):
                width = max(3, round(max(img.size) / 350))
                for idx in (i, j):
                    pts = _points(codes[idx].get("position"))
                    if pts:
                        draw.line(pts + [pts[0]], fill=(255, 40, 40), width=width)
                if len(inter) >= 3:
                    draw.polygon(inter, outline=(255, 200, 0))
                    draw.line(inter + [inter[0]], fill=(255, 140, 0), width=width)

            findings.append(
                _finish(
                    "MULTI_CODE_OVERLAP",
                    cfg,
                    False,
                    "同一图片中多个二维码位置框相交，疑似叠贴/覆盖码",
                    f"第{i + 1}码与第{j + 1}码位置框相交，交集占较小码框 {ratio:.0%}",
                    sink,
                    draw_overlap,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# D5b：贴纸覆盖
# ---------------------------------------------------------------------------


def _find_outer_contour(source: _Source, quad_work, module: float, th: dict):
    if module <= 0:
        return None
    sides = [
        (quad_work[i], quad_work[(i + 1) % 4]) for i in range(4)
    ]
    orient = 1.0 if _signed_area(quad_work) >= 0 else -1.0
    min_side = min(_side_lengths(quad_work))
    d_start = max(2.0, float(th["contour_start_modules"]) * module)
    d_end = min(
        float(th["contour_max_fraction"]) * min_side,
        float(th["contour_end_modules"]) * module,
    )
    if d_end <= d_start + 1:
        return None
    grad_threshold = float(th["contour_min_median_gradient"])
    min_coverage = float(th["contour_min_coverage"])
    tvals = [0.12 + 0.76 * k / 40.0 for k in range(41)]
    strong_grad = max(8.0, grad_threshold * 0.55)
    peaks = []
    for side_index, (a, b) in enumerate(sides):
        normal = _outward_normal(a, b, orient)
        best = None
        for d_int in range(int(math.ceil(d_start)), int(math.floor(d_end)) + 1):
            values = []
            d = float(d_int)
            for t in tvals:
                bx = a[0] + (b[0] - a[0]) * t
                by = a[1] + (b[1] - a[1]) * t
                inside = source.sample_gray(
                    bx + normal[0] * (d - 1.0), by + normal[1] * (d - 1.0)
                )
                outside = source.sample_gray(
                    bx + normal[0] * (d + 1.0), by + normal[1] * (d + 1.0)
                )
                if inside is None or outside is None:
                    continue
                values.append(abs(outside - inside))
            if len(values) < len(tvals) * 0.5:
                continue
            median_grad = statistics.median(values)
            coverage = sum(1 for v in values if v >= strong_grad) / len(values)
            if coverage < min_coverage:
                continue
            if best is None or median_grad > best[0]:
                best = (median_grad, coverage, d_int)
        if best is not None and best[0] >= grad_threshold:
            peaks.append(
                {
                    "side": side_index,
                    "distance": float(best[2]),
                    "median": float(best[0]),
                    "coverage": float(best[1]),
                }
            )
    min_sides = int(th["contour_min_sides"])
    if len(peaks) < min_sides:
        return None
    best_cluster = []
    for candidate in peaks:
        center = candidate["distance"]
        tolerance = max(2.0, 0.25 * center)
        cluster = [p for p in peaks if abs(p["distance"] - center) <= tolerance]
        if len(cluster) > len(best_cluster) or (
            len(cluster) == len(best_cluster)
            and sum(p["median"] for p in cluster)
            > sum(p["median"] for p in best_cluster)
        ):
            best_cluster = cluster
    if len(best_cluster) < min_sides:
        return None
    d_median = statistics.median(p["distance"] for p in best_cluster)
    return {
        "distance_px": d_median,
        "distance_modules": d_median / module,
        "sides": best_cluster,
        "outer_quad": _offset_quad(quad_work, d_median),
    }


def _analyze_tone_step(source: _Source, quad_work, distance: float, module: float, th: dict):
    if distance <= 0:
        return None
    orient = 1.0 if _signed_area(quad_work) >= 0 else -1.0
    inner_lo = max(0.5 * module, 0.25 * distance)
    inner_hi = 0.8 * distance
    if inner_hi <= inner_lo:
        inner_lo = 0.45 * distance
        inner_hi = 0.85 * distance
    inner_offsets = [inner_lo + (inner_hi - inner_lo) * f for f in (0.0, 0.5, 1.0)]
    outer_lo = distance + max(2.0, 0.15 * distance)
    outer_hi = distance + max(5.0, 0.45 * distance)
    outer_offsets = [outer_lo + (outer_hi - outer_lo) * f for f in (0.0, 0.5, 1.0)]
    tvals = [0.12 + 0.76 * k / 19.0 for k in range(20)]
    sides_info = []
    for i in range(4):
        a, b = quad_work[i], quad_work[(i + 1) % 4]
        normal = _outward_normal(a, b, orient)
        inside_samples, outside_samples = [], []
        for t in tvals:
            bx = a[0] + (b[0] - a[0]) * t
            by = a[1] + (b[1] - a[1]) * t
            for d in inner_offsets:
                rgb = source.sample_rgb(bx + normal[0] * d, by + normal[1] * d)
                if rgb is not None:
                    inside_samples.append(rgb)
            for d in outer_offsets:
                rgb = source.sample_rgb(bx + normal[0] * d, by + normal[1] * d)
                if rgb is not None:
                    outside_samples.append(rgb)
        if len(inside_samples) < 8 or len(outside_samples) < 8:
            continue
        in_r = sum(p[0] for p in inside_samples) / len(inside_samples)
        in_g = sum(p[1] for p in inside_samples) / len(inside_samples)
        in_b = sum(p[2] for p in inside_samples) / len(inside_samples)
        out_r = sum(p[0] for p in outside_samples) / len(outside_samples)
        out_g = sum(p[1] for p in outside_samples) / len(outside_samples)
        out_b = sum(p[2] for p in outside_samples) / len(outside_samples)
        luma_in = 0.299 * in_r + 0.587 * in_g + 0.114 * in_b
        luma_out = 0.299 * out_r + 0.587 * out_g + 0.114 * out_b
        delta_luma = abs(luma_in - luma_out)
        delta_rgb = max(abs(in_r - out_r), abs(in_g - out_g), abs(in_b - out_b))
        delta_warmth = abs((in_r - in_b) - (out_r - out_b))
        hit = (
            delta_luma >= float(th["tone_min_delta_luma"])
            or delta_rgb >= float(th["tone_min_delta_rgb"])
            or delta_warmth >= float(th["tone_min_delta_warmth"])
        )
        sides_info.append(
            {
                "side": i,
                "delta_luma": delta_luma,
                "delta_rgb": delta_rgb,
                "delta_warmth": delta_warmth,
                "hit": hit,
                "inside_rgb": (in_r, in_g, in_b),
                "outside_rgb": (out_r, out_g, out_b),
            }
        )
    hits = [s for s in sides_info if s["hit"]]
    if len(hits) < int(th["tone_min_sides"]):
        return None
    return {
        "sides": sides_info,
        "hit_sides": len(hits),
        "median_delta_luma": statistics.median(s["delta_luma"] for s in sides_info),
        "median_delta_rgb": statistics.median(s["delta_rgb"] for s in sides_info),
        "median_delta_warmth": statistics.median(s["delta_warmth"] for s in sides_info),
    }


def _analyze_ela(source: _Source, quad, module: float, th: dict):
    if source.format != "JPEG" or module <= 0:
        return None
    width, height = source.size
    max_dim = float(th["ela_max_dimension"])
    scale = min(1.0, max_dim / max(width, height)) if max(width, height) > 0 else 1.0
    if scale < 1.0:
        base = source.full.resize(
            (max(1, int(round(width * scale))), max(1, int(round(height * scale)))),
            Image.Resampling.BILINEAR,
        )
    else:
        base = source.full.copy()
    try:
        buf = io.BytesIO()
        base.save(buf, "JPEG", quality=90)
        buf.seek(0)
        with Image.open(buf) as recompressed_raw:
            recompressed = recompressed_raw.convert("RGB")
        diff = ImageChops.difference(base, recompressed)
        r, g, b = diff.split()
        error = ImageChops.lighter(ImageChops.lighter(r, g), b)
    except Exception:
        return None
    ew, eh = error.size
    err_bytes = error.tobytes()
    quad_e = [(x * scale, y * scale) for x, y in quad]
    module_e = module * scale
    orient = 1.0 if _signed_area(quad_e) >= 0 else -1.0
    min_side = min(_side_lengths(quad_e))
    d_start = max(2.0, float(th["ela_start_modules"]) * module_e)
    d_end = min(0.42 * min_side, 24.0 * module_e)
    if d_end <= d_start + 1:
        return None
    tvals = [0.12 + 0.76 * k / 32.0 for k in range(33)]
    min_peak = float(th["ela_min_peak_error"])
    min_ratio = float(th["ela_min_peak_ratio"])
    peaks = []
    for side_index in range(4):
        a, b = quad_e[side_index], quad_e[(side_index + 1) % 4]
        normal = _outward_normal(a, b, orient)
        medians = []
        for d_int in range(int(math.ceil(d_start)), int(math.floor(d_end)) + 1):
            d = float(d_int)
            vals = []
            for t in tvals:
                bx = a[0] + (b[0] - a[0]) * t + normal[0] * d
                by = a[1] + (b[1] - a[1]) * t + normal[1] * d
                value = _bilinear(err_bytes, ew, eh, 1, bx, by)
                if value is not None:
                    vals.append(value)
            if len(vals) >= len(tvals) * 0.5:
                medians.append((d_int, statistics.median(vals)))
        if not medians:
            continue
        baseline = statistics.median(v for _, v in medians)
        peak_d, peak_value = max(medians, key=lambda item: item[1])
        if peak_value >= min_peak and peak_value >= min_ratio * max(baseline, 0.5):
            peaks.append(
                {
                    "side": side_index,
                    "distance": float(peak_d),
                    "peak": float(peak_value),
                    "baseline": float(baseline),
                    "ratio": float(peak_value / max(baseline, 0.5)),
                }
            )
    if len(peaks) < int(th["ela_min_sides"]):
        return None
    best_cluster = []
    for candidate in peaks:
        center = candidate["distance"]
        tolerance = max(2.0, 0.30 * center)
        cluster = [p for p in peaks if abs(p["distance"] - center) <= tolerance]
        if len(cluster) > len(best_cluster) or (
            len(cluster) == len(best_cluster)
            and sum(p["peak"] for p in cluster) > sum(p["peak"] for p in best_cluster)
        ):
            best_cluster = cluster
    if len(best_cluster) < int(th["ela_min_sides"]):
        return None
    d_median = statistics.median(p["distance"] for p in best_cluster)
    amplified = error.point(lambda value: min(255, int(value * 10))).convert("RGB")
    draw = ImageDraw.Draw(amplified)
    width_px = max(2, round(max(amplified.size) / 500))
    draw.line(quad_e + [quad_e[0]], fill=(0, 170, 255), width=width_px)
    outer = _offset_quad(quad_e, d_median)
    draw.line(outer + [outer[0]], fill=(255, 60, 60), width=width_px)
    return {
        "distance_px": d_median,
        "distance_modules": d_median / module_e if module_e else 0.0,
        "sides": best_cluster,
        "median_peak": statistics.median(p["peak"] for p in best_cluster),
        "median_ratio": statistics.median(p["ratio"] for p in best_cluster),
        "evidence_image": amplified,
    }


# ---------------------------------------------------------------------------
# D5c：logo 遮挡与纠错级别
# ---------------------------------------------------------------------------


def _summed_area(mask: bytearray, n: int) -> list[int]:
    stride = n + 1
    integral = [0] * (stride * stride)
    for y in range(n):
        row_sum = 0
        base_in = y * n
        base_out = (y + 1) * stride
        base_prev = y * stride
        for x in range(n):
            row_sum += mask[base_in + x]
            integral[base_out + x + 1] = integral[base_prev + x + 1] + row_sum
    return integral


def _box_count(integral: list[int], n: int, radius: int, x: int, y: int):
    stride = n + 1
    x0 = max(0, x - radius)
    x1 = min(n, x + radius + 1)
    y0 = max(0, y - radius)
    y1 = min(n, y + radius + 1)
    total = (
        integral[y1 * stride + x1]
        - integral[y0 * stride + x1]
        - integral[y1 * stride + x0]
        + integral[y0 * stride + x0]
    )
    return total, (x1 - x0) * (y1 - y0)


def _morph_open(mask: bytearray, n: int, radius: int) -> bytearray:
    if radius <= 0:
        return mask
    integral = _summed_area(mask, n)
    eroded = bytearray(n * n)
    for y in range(n):
        for x in range(n):
            if not mask[y * n + x]:
                continue
            total, area = _box_count(integral, n, radius, x, y)
            if total == area:
                eroded[y * n + x] = 1
    integral2 = _summed_area(eroded, n)
    opened = bytearray(n * n)
    for y in range(n):
        for x in range(n):
            total, _ = _box_count(integral2, n, radius, x, y)
            if total > 0:
                opened[y * n + x] = 1
    return opened


def _percentile_from_hist(hist: list[int], percentile: float, total: int) -> int:
    target = max(1, int(round(total * percentile / 100.0)))
    running = 0
    for value, count in enumerate(hist):
        running += count
        if running >= target:
            return value
    return len(hist) - 1


def _rect_levels(rect: Image.Image) -> tuple[int, int]:
    gray = rect.convert("L")
    hist = gray.histogram()
    total = gray.width * gray.height
    return (
        _percentile_from_hist(hist, 10, total),
        _percentile_from_hist(hist, 90, total),
    )


def _analyze_logo(rect: Image.Image, th: dict) -> dict:
    rgb = rect.convert("RGB")
    n = rgb.width
    data = rgb.tobytes()
    gray = rgb.convert("L").tobytes()
    hist = [0] * 256
    for value in gray:
        hist[value] += 1
    total = n * n
    dark_level = _percentile_from_hist(hist, 10, total)
    light_level = _percentile_from_hist(hist, 90, total)
    if light_level - dark_level < 35:
        return {"ok": False, "reason": f"码元黑白对比不足（灰度 {dark_level}–{light_level}），无法区分遮挡色块"}

    def cluster_mean(descending: bool) -> tuple[float, float, float]:
        sr = sg = sb = count = 0
        for idx, value in enumerate(gray):
            if (value >= light_level if descending else value <= dark_level):
                base = idx * 3
                sr += data[base]
                sg += data[base + 1]
                sb += data[base + 2]
                count += 1
        if not count:
            return (255.0, 255.0, 255.0) if descending else (0.0, 0.0, 0.0)
        return sr / count, sg / count, sb / count

    dark_mean = cluster_mean(False)
    light_mean = cluster_mean(True)
    tolerance = float(th["logo_color_tolerance"])
    tol2 = tolerance * tolerance
    central_fraction = float(th["logo_central_fraction"])
    side = max(8, int(round(n * central_fraction)))
    offset = (n - side) // 2
    mask = bytearray(n * n)
    for y in range(offset, offset + side):
        for x in range(offset, offset + side):
            idx = y * n + x
            base = idx * 3
            r, g, b = data[base], data[base + 1], data[base + 2]
            d_dark = (r - dark_mean[0]) ** 2 + (g - dark_mean[1]) ** 2 + (b - dark_mean[2]) ** 2
            d_light = (r - light_mean[0]) ** 2 + (g - light_mean[1]) ** 2 + (b - light_mean[2]) ** 2
            if d_dark > tol2 and d_light > tol2:
                mask[idx] = 1
    opened = _morph_open(mask, n, int(th["logo_erode_px"]))
    visited = bytearray(n * n)
    components = []
    min_component_ratio = float(th["logo_min_component_ratio"])
    min_compactness = float(th["logo_min_compactness"])
    for y in range(offset, offset + side):
        for x in range(offset, offset + side):
            start = y * n + x
            if not opened[start] or visited[start]:
                continue
            queue = deque([(x, y)])
            visited[start] = 1
            area = 0
            minx = maxx = x
            miny = maxy = y
            while queue:
                cx, cy = queue.popleft()
                area += 1
                minx, maxx = min(minx, cx), max(maxx, cx)
                miny, maxy = min(miny, cy), max(maxy, cy)
                for nx, ny in ((cx + 1, cy), (cx - 1, cy), (cx, cy + 1), (cx, cy - 1)):
                    if nx < offset or nx >= offset + side or ny < offset or ny >= offset + side:
                        continue
                    ni = ny * n + nx
                    if opened[ni] and not visited[ni]:
                        visited[ni] = 1
                        queue.append((nx, ny))
            ratio = area / float(total)
            bbox_area = (maxx - minx + 1) * (maxy - miny + 1)
            compactness = area / float(max(1, bbox_area))
            if ratio >= min_component_ratio and compactness >= min_compactness:
                components.append(
                    {
                        "area": area,
                        "ratio": ratio,
                        "bbox": (minx / n, miny / n, (maxx + 1) / n, (maxy + 1) / n),
                        "compactness": compactness,
                    }
                )
    if not components:
        return {"ok": True, "occlusion_ratio": 0.0, "components": []}
    union_bbox = (
        min(c["bbox"][0] for c in components),
        min(c["bbox"][1] for c in components),
        max(c["bbox"][2] for c in components),
        max(c["bbox"][3] for c in components),
    )
    return {
        "ok": True,
        "occlusion_ratio": sum(c["area"] for c in components) / float(total),
        "components": components,
        "bbox": union_bbox,
    }


def _needed_ec_level(ratio: float, capacities: dict) -> str:
    for level in _EC_ORDER:
        capacity = capacities.get(level)
        if capacity is not None and ratio <= float(capacity) + 1e-12:
            return level
    return ">H"


# ---------------------------------------------------------------------------
# D5d：结构合法性
# ---------------------------------------------------------------------------


def _module_matrix(rect: Image.Image, modules: int, dark_level: int, light_level: int):
    n = rect.width
    gray = rect.convert("L").tobytes()
    threshold = (dark_level + light_level) / 2.0
    matrix = []
    for row in range(modules):
        line = []
        cy = (row + 0.5) * n / modules - 0.5
        for col in range(modules):
            cx = (col + 0.5) * n / modules - 0.5
            value = _bilinear(gray, n, n, 1, cx, cy)
            line.append(bool(value is not None and value < threshold))
        matrix.append(line)
    return matrix


def _rotate_cw(matrix):
    return [list(row) for row in zip(*matrix[::-1])]


def _finder_expected(r: int, c: int) -> bool:
    if r in (0, 6) or c in (0, 6):
        return True
    if r in (1, 5) or c in (1, 5):
        return False
    return 2 <= r <= 4 and 2 <= c <= 4


def _run_lengths(bits: list[bool]) -> list[int]:
    runs: list[int] = []
    for bit in bits:
        if runs and bit == last:
            runs[-1] += 1
        else:
            runs.append(1)
        last = bit
    return runs


def _assess_finder_patterns(matrix, modules: int, th: dict) -> dict:
    variants = []
    for mirror in (False, True):
        base = [list(reversed(row)) for row in matrix] if mirror else matrix
        for rotation in range(4):
            cand = base
            for _ in range(rotation):
                cand = _rotate_cw(cand)
            variants.append((f"{'mirror-' if mirror else ''}r{rotation * 90}", cand))
    best = None
    for name, mat in variants:
        matches = 0
        total = 0
        for top, left in ((0, 0), (0, modules - 7), (modules - 7, 0)):
            for r in range(7):
                for c in range(7):
                    total += 1
                    if bool(mat[top + r][left + c]) == _finder_expected(r, c):
                        matches += 1
        lines_ok = 0
        ratios: list[list[int]] = []
        for top, left in ((0, 0), (0, modules - 7), (modules - 7, 0)):
            row_bits = [bool(mat[top + 3][left + c]) for c in range(7)]
            col_bits = [bool(mat[top + r][left + 3]) for r in range(7)]
            for bits in (row_bits, col_bits):
                runs = _run_lengths(bits)
                ratios.append(runs)
                if runs == [1, 1, 3, 1, 1]:
                    lines_ok += 1
        score = (matches, lines_ok)
        if best is None or score > (best["matches"], best["lines_ok"]):
            best = {
                "symmetry": name,
                "matches": matches,
                "total": total,
                "match_ratio": matches / float(max(1, total)),
                "lines_ok": lines_ok,
                "lines_total": 6,
                "ratios": ratios,
            }
    return best


def _assess_quiet_zone(source: _Source, quad_work, modules: int, dark_level: int, light_level: int, th: dict):
    sides = _side_lengths(quad_work)
    module = sum(sides) / 4.0 / float(modules)
    orient = 1.0 if _signed_area(quad_work) >= 0 else -1.0
    threshold = (dark_level + light_level) / 2.0
    max_modules = float(th["quiet_sample_modules"])
    offsets = [0.25 + (max_modules - 0.25) * k / 9.0 for k in range(10)]
    tvals = [0.08 + 0.84 * k / 20.0 for k in range(21)]
    fractions = []
    for i in range(4):
        a, b = quad_work[i], quad_work[(i + 1) % 4]
        normal = _outward_normal(a, b, orient)
        light = 0
        total = 0
        for t in tvals:
            bx = a[0] + (b[0] - a[0]) * t
            by = a[1] + (b[1] - a[1]) * t
            for module_offset in offsets:
                d = module_offset * module
                total += 1
                luma = source.sample_gray(bx + normal[0] * d, by + normal[1] * d)
                if luma is not None and luma >= threshold:
                    light += 1
        fractions.append(light / float(max(1, total)))
    return {
        "module_px": module,
        "fractions": fractions,
        "min_fraction": min(fractions),
        "all_sides": fractions,
    }


def _qr_data_codewords(version: int, ec: str) -> int:
    from qrcode import base as qr_base
    from qrcode.constants import (
        ERROR_CORRECT_H,
        ERROR_CORRECT_L,
        ERROR_CORRECT_M,
        ERROR_CORRECT_Q,
    )

    mapping = {
        "L": ERROR_CORRECT_L,
        "M": ERROR_CORRECT_M,
        "Q": ERROR_CORRECT_Q,
        "H": ERROR_CORRECT_H,
    }
    blocks = qr_base.rs_blocks(int(version), mapping[ec])
    return sum(block.data_count for block in blocks)


def _version_capacity_check(version: int, ec: str, text: str) -> dict | None:
    if version < 1 or version > 40 or ec not in _EC_ORDER:
        return None
    data_codewords = _qr_data_codewords(version, ec)
    count_bits = 8 if version <= 9 else 16
    available_bits = data_codewords * 8 - 4 - count_bits
    # 所有 QR 编码模式中数字模式最省：3 个字符至少 10 bit（3.34 bit/字符）。
    # 用这个绝对上限判断“版本容量绝不可能装下”，避免对中文/字节模式误报。
    max_chars = (max(0, available_bits) * 3) // 10
    byte_capacity = max(0, available_bits) // 8
    # 更紧但仍保守的下界：QR 各模式里数字 10bit/3字符、字母数字 11bit/2字符，
    # 其余字符（小写 URL 字符、中文等）至少按 8bit/字符计。分段切换的头部开销忽略，
    # 所以这个下界只会低估所需容量，不会把装得下的文本误判为不可能。
    alnum = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
    required_bits = 0.0
    for ch in text:
        if "0" <= ch <= "9":
            required_bits += 10.0 / 3.0
        elif ch in alnum:
            required_bits += 11.0 / 2.0
        else:
            required_bits += 8.0
    min_bits = int(math.ceil(required_bits))
    return {
        "version": version,
        "ec": ec,
        "data_codewords": data_codewords,
        "available_bits": available_bits,
        "max_chars": max_chars,
        "byte_capacity": byte_capacity,
        "text_chars": len(text),
        "min_bits": min_bits,
        "impossible": len(text) > max_chars or min_bits > max(0, available_bits),
    }


# ---------------------------------------------------------------------------
# D5e：支付码模板比对（研究型）
# ---------------------------------------------------------------------------


def _payment_template_analysis(source: _Source, context: dict, parsed: dict, th: dict):
    app = parsed.get("payment_app")
    if not app:
        return None, None
    template_ref = context.get("payment_template")
    rois = context.get("payment_rois")
    if template_ref is None:
        return None, "支付码模板比对未执行：context 未提供 payment_template 参考模板（研究型 D5e）"
    try:
        if isinstance(template_ref, Image.Image):
            template = template_ref.convert("RGB").copy()
        else:
            with Image.open(template_ref) as raw:
                template = raw.convert("RGB")
                template.load()
    except Exception as exc:
        return None, f"支付码模板无法读取，D5e 未执行：{type(exc).__name__}"
    if not isinstance(rois, dict):
        return None, "支付码模板比对未执行：context 未提供 payment_rois（金额区/商户名区）"
    current = source.full
    if template.width <= 0 or template.height <= 0:
        return None, "支付码参考模板尺寸无效"
    aspect_t = template.width / float(template.height)
    aspect_c = current.width / float(current.height)
    if abs(aspect_t - aspect_c) > 0.02 * max(aspect_t, aspect_c, 1e-9):
        return None, "当前图片与参考模板宽高比不一致，模板 ROI 无法对齐"
    if current.size != template.size:
        current = current.resize(template.size, Image.Resampling.BILINEAR)
    cur_gray = current.convert("L")
    tpl_gray = template.convert("L")
    width, height = template.size
    delta_floor = int(th["payment_roi_pixel_delta"])
    results = []
    for region, rule_id in (
        ("amount", "PAYMENT_AMOUNT_REGION_CHANGED"),
        ("merchant", "PAYMENT_MERCHANT_REGION_CHANGED"),
    ):
        roi = rois.get(region)
        if not isinstance(roi, (list, tuple)) or len(roi) != 4:
            continue
        try:
            x1, y1, x2, y2 = (float(v) for v in roi)
        except (TypeError, ValueError):
            continue
        if not (0.0 <= x1 < x2 <= 1.0 and 0.0 <= y1 < y2 <= 1.0):
            continue
        box = (
            int(math.floor(x1 * width)),
            int(math.floor(y1 * height)),
            max(int(math.floor(x1 * width)) + 1, int(math.ceil(x2 * width))),
            max(int(math.floor(y1 * height)) + 1, int(math.ceil(y2 * height))),
        )
        cur_crop = cur_gray.crop(box)
        tpl_crop = tpl_gray.crop(box)
        diff = ImageChops.difference(cur_crop, tpl_crop)
        hist = diff.histogram()
        count = sum(hist)
        if count <= 0:
            continue
        mean_diff = sum(i * c for i, c in enumerate(hist)) / float(count)
        changed = sum(hist[delta_floor:]) / float(count)
        results.append(
            {
                "region": region,
                "rule_id": rule_id,
                "box": box,
                "box_norm": (x1, y1, x2, y2),
                "mean_diff": mean_diff,
                "changed_fraction": changed,
                "hit": mean_diff >= float(th["payment_roi_min_mean_diff"])
                or changed >= float(th["payment_roi_min_changed_fraction"]),
            }
        )
    if not results:
        return None, "支付码模板比对未执行：payment_rois 中没有合法的 amount/merchant 归一化坐标"
    if not any(r["hit"] for r in results) and len(results) < 2:
        return None, "支付码模板比对未完成：payment_rois 缺少金额区或商户名区之一"
    return results, None


# ---------------------------------------------------------------------------
# 对外入口
# ---------------------------------------------------------------------------


def detect(parsed: dict, context: dict | None = None) -> list:
    """二维码本体取证 D5：图像结论 + 证据图路径。"""
    if not isinstance(parsed, dict):
        return []
    context = context if isinstance(context, dict) else {}
    try:
        cfg = _config_for(context)
    except Exception as exc:
        return [_unverifiable(f"取证配置加载失败，未完成图像取证：{exc}")]
    features = cfg["features"]
    th = cfg["thresholds"]
    image_path = context.get("image_path")
    raw_codes = context.get("codes")
    codes = [c for c in raw_codes if isinstance(c, dict)] if isinstance(raw_codes, list) else []
    sink = _EvidenceSink(context, cfg, image_path)
    findings: list[dict] = []

    # ---- D5a：图片级，只在主码调用时输出一次 ----
    if codes and _is_primary_call(parsed, codes) and (
        features.get("D5a_multi_code") or features.get("D5a_overlap")
    ):
        findings.extend(_multi_code_findings(parsed, codes, cfg, sink))

    if not codes:
        findings.append(_unverifiable("缺少解码位置，未完成 D5 图像取证", "context.codes 为空或无效"))
        return findings

    target_text = parsed.get("raw")
    target_codes = [c for c in codes if c.get("text") == target_text]
    if not target_codes:
        target_codes = [codes[0]]
    current = target_codes[0]
    quad = _points(current.get("position"))
    if not quad or _poly_area(quad) <= 1.0:
        findings.append(_unverifiable("当前二维码 position 无效，未完成本体取证", "position 需为四个像素角点"))
        return findings

    visual_keys = (
        "D5b_quad_geometry",
        "D5b_outer_contour",
        "D5b_tone_step",
        "D5b_ela",
        "D5c_logo_ec",
        "D5d_structure",
    )
    payment_enabled = bool(features.get("D5e_payment_template") and parsed.get("payment_app"))
    if not any(features.get(key) for key in visual_keys) and not payment_enabled:
        return findings

    try:
        source = _Source(image_path, float(th["work_max_dimension"]))
    except Exception as exc:
        findings.append(
            _unverifiable("图片无法读取，未完成 D5 图像取证", f"{type(exc).__name__}: {exc}")
        )
        return findings

    photo = _is_photo(context, source)
    work_quad = [(x * source.scale, y * source.scale) for x, y in quad]
    metrics = _quad_metrics(quad)

    need_meta = any(
        features.get(key)
        for key in (
            "D5b_outer_contour",
            "D5b_tone_step",
            "D5b_ela",
            "D5c_logo_ec",
            "D5d_structure",
        )
    )
    meta = _metadata_for(source, current, quad) if need_meta else None
    modules = None
    if meta and isinstance(meta.get("version"), int) and 1 <= meta["version"] <= 40:
        modules = 17 + 4 * meta["version"]
    module_orig = metrics["mean_side"] / float(modules) if modules else metrics["mean_side"] / 29.0
    module_work = module_orig * source.scale
    rect_size = max(64, int(th["logo_rect_size"]))
    rect_cache: dict = {}

    def get_rect() -> Image.Image:
        if "rect" not in rect_cache:
            rect_cache["rect"] = _rectify(source, quad, rect_size)
        return rect_cache["rect"]

    # ---- D5b-1：四边形规整度 ----
    if features.get("D5b_quad_geometry"):
        max_angle = float(th["quad_max_angle_deviation_deg"])
        max_ratio = float(th["quad_max_side_ratio"])
        if metrics["max_angle_deviation"] > max_angle or metrics["side_ratio"] > max_ratio:
            def draw_quad(draw, img):
                width_px = max(3, round(max(img.size) / 350))
                draw.line(quad + [quad[0]], fill=(255, 40, 40), width=width_px)

            findings.append(
                _finish(
                    "QR_QUAD_IRREGULAR",
                    cfg,
                    photo,
                    "二维码位置框四边形不规整（角度/边长偏离矩形），疑似翘边或错位覆盖",
                    f"最大角度偏离 {metrics['max_angle_deviation']:.1f}°，最长/最短边 {metrics['side_ratio']:.2f}",
                    sink,
                    draw_quad,
                )
            )

    # ---- D5b-2/3：码外第二轮廓 + 亮度/色温台阶 ----
    contour = None
    if features.get("D5b_outer_contour") or features.get("D5b_tone_step"):
        contour = _find_outer_contour(source, work_quad, module_work, th)
    if contour is not None and features.get("D5b_outer_contour"):
        outer_orig = [(x / source.scale, y / source.scale) for x, y in contour["outer_quad"]]

        def draw_contour(draw, img):
            width_px = max(3, round(max(img.size) / 350))
            draw.line(outer_orig + [outer_orig[0]], fill=(255, 60, 60), width=width_px)

        sides_text = "、".join(
            f"边{s['side'] + 1}@{s['distance'] / max(module_work, 1e-9):.1f}模块" for s in contour["sides"]
        )
        findings.append(
            _finish(
                "STICKER_OUTER_CONTOUR",
                cfg,
                photo,
                "码符号外出现与码边平行的第二条矩形轮廓，疑似贴纸/覆盖层边界",
                f"外轮廓距码边约 {contour['distance_px'] / source.scale:.1f}px"
                f"（{contour['distance_modules']:.1f} 模块），命中 {len(contour['sides'])} 边：{sides_text}",
                sink,
                draw_contour,
            )
        )
    if contour is not None and features.get("D5b_tone_step"):
        tone = _analyze_tone_step(source, work_quad, contour["distance_px"], module_work, th)
        if tone is not None:
            outer_orig = [(x / source.scale, y / source.scale) for x, y in contour["outer_quad"]]

            def draw_tone(draw, img):
                width_px = max(3, round(max(img.size) / 350))
                draw.line(outer_orig + [outer_orig[0]], fill=(255, 150, 0), width=width_px)

            findings.append(
                _finish(
                    "STICKER_TONE_STEP",
                    cfg,
                    photo,
                    "贴纸边距区域与外部背景存在亮度/色温台阶，疑似后贴覆盖层",
                    f"命中 {tone['hit_sides']}/4 边；中位亮度差 ΔL={tone['median_delta_luma']:.1f}，"
                    f"通道差 ΔRGB={tone['median_delta_rgb']:.1f}，色温差 Δ(R-B)={tone['median_delta_warmth']:.1f}",
                    sink,
                    draw_tone,
                )
            )

    # ---- D5b-4：ELA（仅 JPEG） ----
    if features.get("D5b_ela") and source.format == "JPEG":
        ela = _analyze_ela(source, quad, module_orig, th)
        if ela is not None:
            findings.append(
                _finish(
                    "STICKER_ELA_RECTANGLE",
                    cfg,
                    photo,
                    "JPEG 重存误差在码外沿矩形边界集中，疑似二次压缩/拼接痕迹",
                    f"ELA 矩形边界距码边约 {ela['distance_px']:.0f}px（{ela['distance_modules']:.1f} 模块），"
                    f"命中 {len(ela['sides'])} 边，误差峰值中位 {ela['median_peak']:.1f}，为基线 {ela['median_ratio']:.1f} 倍",
                    sink,
                    image_override=ela["evidence_image"],
                )
            )

    # ---- D5c：logo 遮挡 / 纠错级别 ----
    if features.get("D5c_logo_ec"):
        ec_declared = str((meta or {}).get("ec") or "")
        if not meta or modules is None or meta.get("micro") or ec_declared not in _EC_ORDER:
            findings.append(
                _unverifiable(
                    "D5c 未完成：未取得标准 QR 的版本/纠错级别元数据",
                    f"probe={meta or {}}",
                )
            )
        else:
            logo = _analyze_logo(get_rect(), th)
            if not logo.get("ok"):
                findings.append(_unverifiable("D5c 遮挡面积无法可靠测量：" + logo.get("reason", "未知原因")))
            elif logo.get("occlusion_ratio", 0.0) > 0.0:
                ratio = float(logo["occlusion_ratio"])
                capacities = th["ec_capacity"]
                needed = _needed_ec_level(ratio, capacities)
                declared_cap = float(capacities.get(ec_declared, 0.0))
                inconsistent = ratio > declared_cap + float(th["ec_tolerance"])
                bbox = logo["bbox"]

                def draw_logo(draw, img):
                    width_px = max(3, round(max(img.size) / 350))
                    u1, v1, u2, v2 = bbox
                    poly = [
                        _map_uv(quad, u1, v1),
                        _map_uv(quad, u2, v1),
                        _map_uv(quad, u2, v2),
                        _map_uv(quad, u1, v2),
                    ]
                    draw.line(poly + [poly[0]], fill=(255, 0, 180), width=width_px)

                findings.append(
                    _finish(
                        "LOGO_OCCLUSION_DETECTED",
                        cfg,
                        photo,
                        "二维码中心检测到非码元色块（疑似 logo/贴图遮挡）",
                        f"中心遮挡面积约 {ratio:.1%}，按面积近似至少需 {needed} 级纠错；"
                        f"声明纠错级别 {ec_declared}（近似容量 {declared_cap:.0%}），"
                        f"色块 {len(logo['components'])} 个，中心区域占比 {ratio:.1%}",
                        sink,
                        draw_logo,
                    )
                )
                if inconsistent:
                    findings.append(
                        _finish(
                            "LOGO_EC_INCONSISTENT",
                            cfg,
                            photo,
                            "中心遮挡面积超过声明纠错级别的近似容量却仍可解码，疑似二次合成/异常拼接",
                            f"遮挡约 {ratio:.1%} > 声明 {ec_declared} 级近似容量 {declared_cap:.0%}"
                            f"（含 {float(th['ec_tolerance']):.0%} 测量余量），仍可解码文本 {len(str(current.get('text') or ''))} 字符",
                            sink,
                            draw_logo,
                        )
                    )

    # ---- D5d：结构合法性 ----
    if features.get("D5d_structure"):
        if not meta or modules is None or meta.get("micro"):
            findings.append(
                _unverifiable(
                    "D5d 未完成：未取得标准 QR 版本元数据",
                    f"probe={meta or {}}",
                )
            )
        else:
            rect = get_rect()
            dark_level, light_level = _rect_levels(rect)
            matrix = _module_matrix(rect, modules, dark_level, light_level)
            finder = _assess_finder_patterns(matrix, modules, th)
            if finder is not None and (
                finder["match_ratio"] < float(th["finder_min_match"])
                or finder["lines_ok"] < int(th["finder_min_lines"])
            ):
                def draw_finders(draw, img):
                    width_px = max(3, round(max(img.size) / 350))
                    boxes = (
                        (0.0, 0.0, 7.0 / modules, 7.0 / modules),
                        (1.0 - 7.0 / modules, 0.0, 1.0, 7.0 / modules),
                        (0.0, 1.0 - 7.0 / modules, 7.0 / modules, 1.0),
                    )
                    for u1, v1, u2, v2 in boxes:
                        poly = [
                            _map_uv(quad, u1, v1),
                            _map_uv(quad, u2, v1),
                            _map_uv(quad, u2, v2),
                            _map_uv(quad, u1, v2),
                        ]
                        draw.line(poly + [poly[0]], fill=(255, 60, 60), width=width_px)

                findings.append(
                    _finish(
                        "STRUCTURE_FINDER_INVALID",
                        cfg,
                        photo,
                        "三个定位图案不符合标准 QR 的 7×7 结构/1:1:3:1:1 比例，疑似破损或异常生成",
                        f"定位图案模块匹配率 {finder['match_ratio']:.1%}（{finder['matches']}/{finder['total']}），"
                        f"中心扫描线 1:1:3:1:1 命中 {finder['lines_ok']}/{finder['lines_total']}，"
                        f"最佳对齐 {finder['symmetry']}，实测比例 {finder['ratios'][:3]}",
                        sink,
                        draw_finders,
                    )
                )
            quiet = _assess_quiet_zone(source, work_quad, modules, dark_level, light_level, th)
            if quiet["min_fraction"] < float(th["quiet_min_light_fraction"]):
                max_modules = float(th["quiet_sample_modules"])

                def draw_quiet(draw, img):
                    width_px = max(3, round(max(img.size) / 350))
                    outer = _offset_quad(quad, max_modules * (metrics["mean_side"] / float(modules)))
                    draw.line(outer + [outer[0]], fill=(255, 210, 0), width=width_px)

                findings.append(
                    _finish(
                        "QUIET_ZONE_MISSING",
                        cfg,
                        photo,
                        "二维码静区（白边）不足或已被裁掉，可能影响识读或为局部截取图",
                        "四边静区采样浅色占比 "
                        + "/".join(f"{value:.0%}" for value in quiet["fractions"])
                        + f"；最低 {quiet['min_fraction']:.0%}（阈值 {float(th['quiet_min_light_fraction']):.0%}）",
                        sink,
                        draw_quiet,
                    )
                )
            version = int(meta["version"])
            ec = str(meta.get("ec") or "")
            text = str(current.get("text") or parsed.get("raw") or "")
            capacity = _version_capacity_check(version, ec, text)
            if version < 1 or version > 40 or (modules is not None and modules != 17 + 4 * version):
                findings.append(
                    _finish(
                        "QR_VERSION_CAPACITY_MISMATCH",
                        cfg,
                        False,
                        "二维码版本号与符号结构自相矛盾",
                        f"元数据 version={version}，采样模块数={modules}（标准应为 17+4×version）",
                        sink,
                    )
                )
            elif capacity is not None and capacity["impossible"]:
                findings.append(
                    _finish(
                        "QR_VERSION_CAPACITY_MISMATCH",
                        cfg,
                        False,
                        "二维码版本号与承载数据量自相矛盾：声明版本容量不可能装下当前文本",
                        f"version={version}, EC={ec}, 数据码字 {capacity['data_codewords']} 个，"
                        f"可用 {capacity['available_bits']} bit，最多约 {capacity['max_chars']} 字符，"
                        f"实际文本 {capacity['text_chars']} 字符、保守下界需 {capacity['min_bits']} bit；"
                        f"字节模式容量约 {capacity['byte_capacity']} 字节",
                        sink,
                    )
                )

    # ---- D5e：支付码模板比对（研究型） ----
    if payment_enabled:
        results, error = _payment_template_analysis(source, context, parsed, th)
        if error:
            findings.append(_unverifiable(error, f"payment_app={parsed.get('payment_app')}"))
        elif results:
            def draw_payment(draw, img):
                width_px = max(3, round(max(img.size) / 350))
                for item in results:
                    x1, y1, x2, y2 = item["box_norm"]
                    draw.rectangle(
                        (x1 * img.width, y1 * img.height, x2 * img.width, y2 * img.height),
                        outline=(255, 60, 60),
                        width=width_px,
                    )

            for item in results:
                if not item["hit"]:
                    continue
                region_cn = "金额区" if item["region"] == "amount" else "商户名区"
                findings.append(
                    _finish(
                        item["rule_id"],
                        cfg,
                        photo,
                        f"支付码{region_cn}与参考模板像素差异显著（研究型线索，不等同于篡改结论）",
                        f"payment_app={parsed.get('payment_app')}；{region_cn} ROI={item['box_norm']}，"
                        f"灰度平均绝对差 {item['mean_diff']:.1f}/255，"
                        f"变化像素占比 {item['changed_fraction']:.1%}",
                        sink,
                        draw_payment,
                    )
                )

    return findings
