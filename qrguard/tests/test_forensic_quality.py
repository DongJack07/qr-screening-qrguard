# -*- coding: utf-8 -*-
"""P6 像素级结论降权测试 —— 主人：A（队长）。全程离线。

覆盖"来源不可信时像素级结论只作提示"这条规则：
  1. 声明 photo / screenshot → 像素级规则降为 weight=0，内容级结论不受影响
  2. 声明 file / 默认 → 像素级规则照常给权重（不能一刀切）
  3. 降权只作用于像素级规则集，D5a 多码、版本容量矛盾照常计分

运行：python -m qrguard.tests.test_forensic_quality
"""
import tempfile
import unittest
from pathlib import Path

import qrcode
from PIL import Image

from .. import decode, parse
from ..detect import forensic

URL = "https://www.example.com/index.html"


def _qr(box=8, border=4, ec=qrcode.constants.ERROR_CORRECT_M, text=URL):
    q = qrcode.QRCode(error_correction=ec, box_size=box, border=border)
    q.add_data(text)
    q.make(fit=True)
    return q.make_image(fill_color="black", back_color="white").convert("RGB")


def _sticker_canvas():
    """彩色背景贴码 = 真实的贴纸覆盖场景，能产出像素级线索。"""
    canvas = Image.new("RGB", (800, 800), (25, 70, 130))
    canvas.paste(_qr(), (215, 215))
    return canvas


class TestPixelRuleDowngrade(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p6_source_test_"))

    def _detect(self, image, name="case.png", **ctx):
        path = self.tmp / name
        image.save(path, "PNG")
        decoded = decode.decode_image(str(path))
        self.assertTrue(decoded["codes"], "样本应能解出码")
        parsed = parse.parse_payload(decoded["codes"][0]["text"])
        context = {"image_path": str(path), "codes": decoded["codes"]}
        context.update(ctx)
        return forensic.detect(parsed, context)

    def _pixel_findings(self, findings):
        return [f for f in findings if f["rule_id"] in forensic._PIXEL_RULES]

    # ---------- 声明截图/翻拍 → 降权 ----------
    def test_screenshot_source_downgrades_pixel_rules(self):
        """声明是屏幕截图：像素级结论只作提示，不计分。"""
        findings = self._detect(_sticker_canvas(), "shot.png", capture_source="screenshot")
        pixel = self._pixel_findings(findings)
        self.assertTrue(pixel, "样本应产出像素级线索")
        for f in pixel:
            self.assertEqual(f["weight"], 0, f"{f['rule_id']} 应降为 0")
            self.assertIn("屏幕截图", f["reason"])

    def test_photo_source_downgrades_pixel_rules(self):
        """声明是翻拍照片：像素级结论只作提示（文案沿用原约定）。"""
        findings = self._detect(_sticker_canvas(), "photo.png", capture_source="photo")
        for f in self._pixel_findings(findings):
            self.assertEqual(f["weight"], 0, f"{f['rule_id']} 应降为 0")
            self.assertTrue(f["reason"].startswith("（翻拍照片仅提示，不下结论）"))

    def test_photo_source_reason_wording_unchanged(self):
        """F 的测试依赖这个前缀，改文案会破坏他的用例。"""
        findings = self._detect(_sticker_canvas(), "photo2.png", capture_source="photo")
        for f in self._pixel_findings(findings):
            self.assertTrue(f["reason"].startswith("（翻拍照片仅提示，不下结论）"))

    # ---------- 默认 / 原始文件 → 不降权 ----------
    def test_default_source_keeps_pixel_weights(self):
        """默认不降权：真贴纸必须照常给分，不能一刀切。"""
        findings = self._detect(_sticker_canvas(), "default.png")
        pixel = self._pixel_findings(findings)
        self.assertTrue(pixel, "清晰图上的真贴纸应被检出")
        for f in pixel:
            self.assertGreater(f["weight"], 0, f"{f['rule_id']} 不应被降权")

    def test_explicit_file_source_keeps_pixel_weights(self):
        """声明是原始文件：不降权。"""
        findings = self._detect(_sticker_canvas(), "file.png", capture_source="file")
        for f in self._pixel_findings(findings):
            self.assertGreater(f["weight"], 0, f"{f['rule_id']} 不应被降权")

    # ---------- 内容级结论不受影响 ----------
    def test_multi_code_content_finding_survives_downgrade(self):
        """一图两码是解码内容层面的结论，声明截图后仍应给分。"""
        canvas = Image.new("RGB", (900, 500), "white")
        canvas.paste(_qr().resize((200, 200), Image.LANCZOS), (100, 150))
        canvas.paste(
            _qr(text="https://pay.other.cn/x", box=6).resize((150, 150), Image.LANCZOS),
            (600, 175),
        )
        findings = self._detect(canvas, "two_codes.png", capture_source="screenshot")
        multi = [f for f in findings if f["rule_id"] == "MULTI_CODE_DIFFERENT_DOMAIN"]
        self.assertTrue(multi, "一图两码异域应被检出")
        self.assertGreater(multi[0]["weight"], 0, "内容级结论不受来源降权影响")

    def test_unverifiable_not_downgraded(self):
        """UNVERIFIABLE 不属于像素级规则集，不受影响。"""
        findings = self._detect(_sticker_canvas(), "unv.png", capture_source="screenshot")
        for f in findings:
            if f["rule_id"] == "UNVERIFIABLE":
                self.assertEqual(f["weight"], 0)


if __name__ == "__main__":
    unittest.main()
