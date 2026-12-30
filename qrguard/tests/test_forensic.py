# -*- coding: utf-8 -*-
"""P6 二维码本体取证（D5）离线回归测试 —— 主人：F

用法（仓库根目录）：
    python -m qrguard.tests.test_forensic

全部用例只操作临时目录里的合成图片/仓库现有样本，不联网、不访问真实可疑 URL。
覆盖：D5a 多码/相交/不同域；D5b 几何、外轮廓、亮度色温台阶、ELA；
D5c logo 遮挡与纠错级别；D5d 定位图案/静区/版本容量；D5e 模板比对；
配置开关、证据图路径、翻拍照片降权、查不了落 UNVERIFIABLE。
"""
from __future__ import annotations

import socket
import sys
import unittest
import uuid
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import qrcode  # noqa: E402
from PIL import Image, ImageDraw  # noqa: E402
from qrcode.constants import ERROR_CORRECT_H, ERROR_CORRECT_M  # noqa: E402

from qrguard import decode, parse  # noqa: E402
from qrguard.detect import forensic  # noqa: E402


class ForensicTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # 放在仓库内已被 .gitignore 忽略的 output/ 下：受限沙箱里系统 Temp 可能不可写
        cls._base_tmp = _ROOT / "output"
        cls._base_tmp.mkdir(parents=True, exist_ok=True)
        cls.tmp = cls._base_tmp / f"qrguard_forensic_{uuid.uuid4().hex[:12]}"
        cls.tmp.mkdir(parents=True, exist_ok=True)
        cls.evidence_dir = cls.tmp / "evidence"

    @classmethod
    def tearDownClass(cls):
        import shutil

        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        patcher = mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("图像取证禁止真实网络连接"),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    # ---------- 测试图片工厂 ----------
    def qr_image(self, text: str, ec=ERROR_CORRECT_M, box: int = 10, border: int = 4):
        qr = qrcode.QRCode(error_correction=ec, box_size=box, border=border)
        qr.add_data(text)
        qr.make(fit=True)
        image = qr.make_image(fill_color="black", back_color="white").convert("RGB")
        return image, qr.modules_count

    def write_qr(self, name: str, text: str, ec=ERROR_CORRECT_M):
        image, modules = self.qr_image(text, ec=ec)
        path = self.tmp / name
        image.save(path, "PNG")
        return path, image, modules

    # ---------- 运行与断言 ----------
    def run_detect(self, path, *, parsed=None, codes=None, **extra):
        decoded = decode.decode_image(str(path))
        if codes is None:
            codes = decoded["codes"]
        if parsed is None:
            text = codes[0]["text"] if codes else decoded["codes"][0]["text"]
            parsed = parse.parse_payload(text)
        context = {
            "image_path": str(path),
            "codes": codes,
            "forensic_evidence_dir": str(self.evidence_dir),
        }
        context.update(extra)
        return forensic.detect(parsed, context)

    def assert_contract(self, findings):
        for finding in findings:
            self.assertEqual(finding["module"], "forensic")
            self.assertIsInstance(finding["rule_id"], str)
            self.assertTrue(finding["rule_id"])
            self.assertIsInstance(finding["weight"], int)
            self.assertGreaterEqual(finding["weight"], 0)
            self.assertTrue(finding["reason"])
            self.assertTrue(finding["evidence"])
            keys = {"module", "rule_id", "weight", "reason", "evidence"}
            if "evidence_image" in finding:
                keys.add("evidence_image")
                self.assertEqual(set(finding), keys)
                image_path = finding["evidence_image"]
                self.assertIn(image_path, finding["evidence"])
                self.assertTrue(Path(image_path).is_file(), image_path)
                with Image.open(image_path) as evidence:
                    self.assertEqual(evidence.format, "PNG")
            else:
                self.assertEqual(set(finding), keys)
            if finding["rule_id"] == "UNVERIFIABLE":
                self.assertEqual(finding["weight"], 0)

    @staticmethod
    def by_rule(findings, rule_id):
        return [f for f in findings if f["rule_id"] == rule_id]


class TestD5aMultiCode(ForensicTestBase):
    def test_single_normal_sample_has_no_findings(self):
        path = _ROOT / "samples" / "normal.png"
        findings = self.run_detect(path)
        self.assertEqual(findings, [])

    def test_multi_code_different_domains_is_high_and_only_reported_once(self):
        canvas = Image.new("RGB", (900, 480), "white")
        first, _ = self.qr_image("https://www.example.com/index.html")
        second, _ = self.qr_image("http://45.32.1.7/login")
        canvas.paste(first, (30, 55))
        canvas.paste(second, (500, 75))
        path = self.tmp / "two_domains.png"
        canvas.save(path, "PNG")
        decoded = decode.decode_image(str(path))
        self.assertEqual(len(decoded["codes"]), 2)
        results = []
        for code in decoded["codes"]:
            results.append(
                self.run_detect(path, parsed=parse.parse_payload(code["text"]), codes=decoded["codes"])
            )
            self.assert_contract(results[-1])
        first_ids = [f["rule_id"] for f in results[0]]
        self.assertIn("MULTI_CODE_DIFFERENT_DOMAIN", first_ids)
        finding = self.by_rule(results[0], "MULTI_CODE_DIFFERENT_DOMAIN")[0]
        self.assertEqual(finding["weight"], 60)
        self.assertIn("example.com", finding["evidence"])
        self.assertIn("45.32.1.7", finding["evidence"])
        self.assertNotIn("MULTI_CODE_DIFFERENT_DOMAIN", [f["rule_id"] for f in results[1]])

    def test_same_registered_domain_two_codes_not_penalized(self):
        canvas = Image.new("RGB", (900, 480), "white")
        first, _ = self.qr_image("https://www.example.com/a")
        second, _ = self.qr_image("https://www.example.com/b")
        canvas.paste(first, (30, 55))
        canvas.paste(second, (500, 75))
        path = self.tmp / "two_same_domain.png"
        canvas.save(path, "PNG")
        decoded = decode.decode_image(str(path))
        self.assertEqual(len(decoded["codes"]), 2)
        findings = self.run_detect(path, codes=decoded["codes"])
        self.assertEqual(findings, [])

    def test_overlapping_codes_flagged_high_with_evidence(self):
        canvas = Image.new("RGB", (800, 560), "white")
        first, _ = self.qr_image("https://www.example.com/one", ec=ERROR_CORRECT_H)
        second, _ = self.qr_image("https://www.example.com/two", ec=ERROR_CORRECT_H)
        canvas.paste(first, (30, 30))
        canvas.paste(second, (310, 170))
        path = self.tmp / "overlap.png"
        canvas.save(path, "PNG")
        decoded = decode.decode_image(str(path))
        self.assertEqual(len(decoded["codes"]), 2, "该合成样本应保持两个码都可解码")
        findings = self.run_detect(path, codes=decoded["codes"])
        self.assert_contract(findings)
        overlap = self.by_rule(findings, "MULTI_CODE_OVERLAP")
        self.assertEqual(len(overlap), 1)
        self.assertEqual(overlap[0]["weight"], 60)
        self.assertIn("相交", overlap[0]["evidence"])
        self.assertIn("evidence_image", overlap[0])


class TestD5bSticker(ForensicTestBase):
    def _colored_sticker_png(self, name="colored_sticker.png"):
        qr, _ = self.qr_image("https://www.example.com/index.html")
        canvas = Image.new("RGB", (800, 800), (25, 70, 130))
        canvas.paste(qr, (215, 215))
        path = self.tmp / name
        canvas.save(path, "PNG")
        return path

    def test_quad_irregular_hits_and_photo_is_hint_only(self):
        path = _ROOT / "samples" / "normal.png"
        decoded = decode.decode_image(str(path))
        code = dict(decoded["codes"][0])
        code["position"] = [[40, 40], [380, 80], [330, 330], [40, 330]]
        features = {key: False for key in forensic._DEFAULTS["features"]}
        features["D5b_quad_geometry"] = True
        parsed = parse.parse_payload(code["text"])
        findings = self.run_detect(path, parsed=parsed, codes=[code], forensic_features=features)
        self.assert_contract(findings)
        hit = self.by_rule(findings, "QR_QUAD_IRREGULAR")
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0]["weight"], 10)
        self.assertIn("最大角度偏离", hit[0]["evidence"])
        self.assertIn("evidence_image", hit[0])

        photo = self.run_detect(
            path,
            parsed=parsed,
            codes=[code],
            forensic_features=features,
            capture_source="photo",
        )
        self.assert_contract(photo)
        hint = self.by_rule(photo, "QR_QUAD_IRREGULAR")[0]
        self.assertEqual(hint["weight"], 0)
        self.assertTrue(hint["reason"].startswith("（翻拍照片仅提示，不下结论）"))

    def test_colored_background_sticker_contour_and_tone_step(self):
        path = self._colored_sticker_png()
        findings = self.run_detect(path)
        self.assert_contract(findings)
        ids = [f["rule_id"] for f in findings]
        self.assertIn("STICKER_OUTER_CONTOUR", ids)
        self.assertIn("STICKER_TONE_STEP", ids)
        self.assertNotIn("STICKER_ELA_RECTANGLE", ids)  # PNG 无 JPEG 压缩历史
        contour = self.by_rule(findings, "STICKER_OUTER_CONTOUR")[0]
        self.assertEqual(contour["weight"], 25)
        self.assertIn("4.0 模块", contour["evidence"])
        self.assertIn("evidence_image", contour)
        tone = self.by_rule(findings, "STICKER_TONE_STEP")[0]
        self.assertEqual(tone["weight"], 20)
        self.assertIn("亮度差", tone["evidence"])
        self.assertIn("evidence_image", tone)

    def test_jpeg_sticker_adds_ela_and_clean_jpeg_does_not(self):
        sticker_png = self._colored_sticker_png("sticker_for_jpeg.png")
        sticker_jpg = self.tmp / "sticker.jpg"
        Image.open(sticker_png).convert("RGB").save(sticker_jpg, "JPEG", quality=75)
        findings = self.run_detect(sticker_jpg)
        self.assert_contract(findings)
        ids = [f["rule_id"] for f in findings]
        self.assertIn("STICKER_OUTER_CONTOUR", ids)
        self.assertIn("STICKER_TONE_STEP", ids)
        self.assertIn("STICKER_ELA_RECTANGLE", ids)
        ela = self.by_rule(findings, "STICKER_ELA_RECTANGLE")[0]
        self.assertEqual(ela["weight"], 20)
        self.assertIn("ELA", ela["evidence"])
        self.assertIn("evidence_image", ela)

        clean_png = self.tmp / "clean_for_jpeg.png"
        clean_image, _ = self.qr_image("https://www.example.com/index.html")
        clean_image.save(clean_png, "PNG")
        clean_jpg = self.tmp / "clean_q75.jpg"
        Image.open(clean_png).convert("RGB").save(clean_jpg, "JPEG", quality=75)
        self.assertEqual(self.run_detect(clean_jpg), [])

    def test_photo_exif_and_explicit_source_zero_pixel_rule_weights(self):
        path = self._colored_sticker_png("sticker_exif.png")
        jpg = self.tmp / "sticker_exif.jpg"
        image = Image.open(path).convert("RGB")
        exif = image.getexif()
        exif[271] = "TestPhoneMake"
        exif[272] = "TestPhoneModel"
        image.save(jpg, "JPEG", quality=75, exif=exif)

        exif_findings = self.run_detect(jpg)
        self.assert_contract(exif_findings)
        self.assertGreaterEqual(len(exif_findings), 3)
        for finding in exif_findings:
            self.assertEqual(finding["weight"], 0, finding["rule_id"])
            self.assertTrue(finding["reason"].startswith("（翻拍照片仅提示，不下结论）"))

        explicit = self.run_detect(path, capture_source="photo")
        self.assert_contract(explicit)
        self.assertTrue(explicit)
        for finding in explicit:
            self.assertEqual(finding["weight"], 0, finding["rule_id"])

    def test_feature_toggles_and_evidence_switch(self):
        path = self._colored_sticker_png("sticker_off.png")
        overrides = {"D5b_outer_contour": False, "D5b_tone_step": False, "D5b_ela": False}
        self.assertEqual(self.run_detect(path, forensic_features=overrides), [])
        findings = self.run_detect(path, forensic_evidence=False)
        self.assertTrue(findings)
        self.assert_contract(findings)
        for finding in findings:
            self.assertNotIn("evidence_image", finding)
            self.assertNotIn("证据图:", finding["evidence"])
        only_contour = {"D5b_tone_step": False, "D5b_ela": False}
        ids = [f["rule_id"] for f in self.run_detect(path, forensic_features=only_contour)]
        self.assertEqual(ids, ["STICKER_OUTER_CONTOUR"])


class TestD5cLogoCases(ForensicTestBase):
    def _logo_image(self, name: str, width_ratio: float, ec=ERROR_CORRECT_H):
        qr = qrcode.QRCode(error_correction=ec, box_size=10, border=4)
        qr.add_data("https://www.example.com/index.html")
        qr.make(fit=True)
        image = qr.make_image(fill_color="black", back_color="white").convert("RGB")
        draw = ImageDraw.Draw(image)
        symbol = qr.modules_count * 10
        size = int(symbol * width_ratio)
        cx, cy = image.width // 2, image.height // 2
        x1, y1 = cx - size // 2, cy - size // 2
        draw.rectangle([x1, y1, x1 + size, y1 + size], fill=(220, 40, 40))
        path = self.tmp / name
        image.save(path, "PNG")
        return path

    def test_logo_marker_and_required_level(self):
        path = self._logo_image("logo_h_28.png", 0.28)
        decoded = decode.decode_image(str(path))
        self.assertEqual(len(decoded["codes"]), 1)
        findings = self.run_detect(path)
        self.assert_contract(findings)
        marker = self.by_rule(findings, "LOGO_OCCLUSION_DETECTED")
        self.assertEqual(len(marker), 1)
        self.assertEqual(marker[0]["weight"], 0)
        self.assertRegex(marker[0]["evidence"], r"遮挡面积约 \d+\.\d%")
        self.assertIn("至少需 M 级纠错", marker[0]["evidence"])
        self.assertIn("声明纠错级别 H", marker[0]["evidence"])
        self.assertIn("evidence_image", marker[0])
        self.assertNotIn("LOGO_EC_INCONSISTENT", [f["rule_id"] for f in findings])

    def test_logo_occlusion_exceeding_declared_ec_is_inconsistent(self):
        path = self._logo_image("logo_h_34.png", 0.34)
        decoded = decode.decode_image(str(path))
        self.assertEqual(len(decoded["codes"]), 1)
        code = dict(decoded["codes"][0])
        code["ec_level"] = "L"  # 画面仍按 H 冗余生成并可解码，模拟声明级别与实际不一致
        findings = self.run_detect(path, codes=[code])
        self.assert_contract(findings)
        ids = [f["rule_id"] for f in findings]
        self.assertIn("LOGO_OCCLUSION_DETECTED", ids)
        self.assertIn("LOGO_EC_INCONSISTENT", ids)
        hit = self.by_rule(findings, "LOGO_EC_INCONSISTENT")[0]
        self.assertEqual(hit["weight"], 45)
        self.assertIn("疑似二次合成", hit["reason"])
        self.assertIn("声明 L 级", hit["evidence"])
        self.assertIn("evidence_image", hit)

        photo = self.run_detect(path, codes=[code], capture_source="photo")
        self.assert_contract(photo)
        for finding in photo:
            self.assertEqual(finding["weight"], 0)
            self.assertTrue(finding["reason"].startswith("（翻拍照片仅提示，不下结论）"))

    def test_needed_ec_level_thresholds(self):
        caps = forensic._DEFAULTS["thresholds"]["ec_capacity"]
        self.assertEqual(forensic._needed_ec_level(0.05, caps), "L")
        self.assertEqual(forensic._needed_ec_level(0.07, caps), "L")
        self.assertEqual(forensic._needed_ec_level(0.10, caps), "M")
        self.assertEqual(forensic._needed_ec_level(0.20, caps), "Q")
        self.assertEqual(forensic._needed_ec_level(0.28, caps), "H")
        self.assertEqual(forensic._needed_ec_level(0.35, caps), ">H")


class TestD5dStructure(ForensicTestBase):
    def test_quiet_zone_cropped_is_flagged_and_photo_hint(self):
        qr, _ = self.qr_image("https://www.example.com/index.html")
        path = self.tmp / "no_quiet_zone.png"
        qr.crop((40, 40, 330, 330)).save(path, "PNG")
        findings = self.run_detect(path)
        self.assert_contract(findings)
        hit = self.by_rule(findings, "QUIET_ZONE_MISSING")
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0]["weight"], 10)
        self.assertIn("静区采样浅色占比", hit[0]["evidence"])
        self.assertIn("evidence_image", hit[0])

        photo = self.run_detect(path, capture_source="photo")
        self.assert_contract(photo)
        hint = self.by_rule(photo, "QUIET_ZONE_MISSING")[0]
        self.assertEqual(hint["weight"], 0)
        self.assertTrue(hint["reason"].startswith("（翻拍照片仅提示，不下结论）"))

    def test_rotated_qr_passes_structure_checks(self):
        source = Image.open(_ROOT / "samples" / "normal.png").convert("RGB")
        for angle in (15, 90, 180, 270):
            path = self.tmp / f"rotated_{angle}.png"
            source.rotate(angle, expand=True, fillcolor="white").save(path, "PNG")
            decoded = decode.decode_image(str(path))
            self.assertEqual(len(decoded["codes"]), 1, angle)
            findings = self.run_detect(path, codes=decoded["codes"])
            self.assertEqual(findings, [], f"旋转 {angle}° 不应误报结构问题")

    def test_version_mismatch_invalid_finder_and_capacity_contradiction(self):
        path = _ROOT / "samples" / "normal.png"
        decoded = decode.decode_image(str(path))
        base = decoded["codes"][0]

        wrong_shape = dict(base, version=2, ec_level="M")
        findings = self.run_detect(path, codes=[wrong_shape])
        self.assert_contract(findings)
        self.assertIn("STRUCTURE_FINDER_INVALID", [f["rule_id"] for f in findings])
        finder = self.by_rule(findings, "STRUCTURE_FINDER_INVALID")[0]
        self.assertEqual(finder["weight"], 20)
        self.assertIn("定位图案模块匹配率", finder["evidence"])
        self.assertIn("evidence_image", finder)

        too_small = dict(base, version=1, ec_level="L")
        capacity_findings = self.run_detect(path, codes=[too_small])
        self.assert_contract(capacity_findings)
        capacity = self.by_rule(capacity_findings, "QR_VERSION_CAPACITY_MISMATCH")
        self.assertEqual(len(capacity), 1)
        self.assertEqual(capacity[0]["weight"], 30)
        self.assertIn("version=1, EC=L", capacity[0]["evidence"])
        self.assertIn("140 bit", capacity[0]["evidence"])

    def test_version_capacity_check_is_conservative(self):
        url = "https://www.example.com/index.html"
        self.assertTrue(forensic._version_capacity_check(1, "L", url)["impossible"])
        self.assertFalse(forensic._version_capacity_check(3, "M", url)["impossible"])
        # 纯数字可走 numeric 模式，不能按字节容量误杀
        self.assertFalse(forensic._version_capacity_check(1, "L", "1" * 42)["impossible"])

    def test_missing_or_invalid_position_is_unverifiable(self):
        path = _ROOT / "samples" / "normal.png"
        parsed = parse.parse_payload("https://www.example.com/index.html")
        no_codes = self.run_detect(path, parsed=parsed, codes=[])
        self.assert_contract(no_codes)
        self.assertEqual([f["rule_id"] for f in no_codes], ["UNVERIFIABLE"])
        bad_codes = self.run_detect(
            path, parsed=parsed, codes=[{"text": parsed["raw"], "position": [[1, 2]]}]
        )
        self.assert_contract(bad_codes)
        self.assertEqual([f["rule_id"] for f in bad_codes], ["UNVERIFIABLE"])

    def test_missing_image_is_unverifiable_not_safe(self):
        parsed = parse.parse_payload("https://www.example.com/index.html")
        path = self.tmp / "does_not_exist.png"
        codes = [{"text": parsed["raw"], "position": [[0, 0], [100, 0], [100, 100], [0, 100]]}]
        findings = self.run_detect(path, parsed=parsed, codes=codes)
        self.assert_contract(findings)
        self.assertEqual([f["rule_id"] for f in findings], ["UNVERIFIABLE"])
        self.assertIn("图片无法读取", findings[0]["reason"])


class TestD5ePaymentTemplate(ForensicTestBase):
    def _payment_images(self):
        template = Image.new("RGB", (240, 320), "white")
        draw = ImageDraw.Draw(template)
        draw.rectangle([24, 32, 200, 64], fill=(20, 20, 20))
        draw.rectangle([24, 240, 200, 280], fill=(20, 20, 20))
        tpl_path = self.tmp / "pay_template.png"
        template.save(tpl_path, "PNG")
        current = Image.new("RGB", (240, 320), "white")
        draw = ImageDraw.Draw(current)
        draw.rectangle([24, 32, 120, 64], fill=(20, 20, 20))
        draw.rectangle([24, 240, 200, 280], fill=(20, 20, 20))
        cur_path = self.tmp / "pay_current.png"
        current.save(cur_path, "PNG")
        return tpl_path, cur_path

    def _payment_context(self, cur_path):
        parsed = parse.parse_payload("https://qr.alipay.com/abc")
        self.assertEqual(parsed["payment_app"], "alipay")
        codes = [
            {
                "text": parsed["raw"],
                "position": [[0, 0], [10, 0], [10, 10], [0, 10]],
            }
        ]
        features = {key: False for key in forensic._DEFAULTS["features"]}
        features["D5e_payment_template"] = True
        return parsed, codes, features, cur_path

    def test_payment_without_template_is_unverifiable(self):
        _, cur_path = self._payment_images()
        parsed, codes, features, path = self._payment_context(cur_path)
        findings = self.run_detect(path, parsed=parsed, codes=codes, forensic_features=features)
        self.assert_contract(findings)
        self.assertEqual([f["rule_id"] for f in findings], ["UNVERIFIABLE"])
        self.assertIn("未提供 payment_template", findings[0]["reason"])

    def test_payment_amount_region_pixel_difference_and_photo_hint(self):
        tpl_path, cur_path = self._payment_images()
        parsed, codes, features, path = self._payment_context(cur_path)
        rois = {"amount": [0.05, 0.08, 0.9, 0.22], "merchant": [0.05, 0.72, 0.9, 0.9]}
        findings = self.run_detect(
            path,
            parsed=parsed,
            codes=codes,
            forensic_features=features,
            payment_template=tpl_path,
            payment_rois=rois,
        )
        self.assert_contract(findings)
        ids = [f["rule_id"] for f in findings]
        self.assertIn("PAYMENT_AMOUNT_REGION_CHANGED", ids)
        self.assertNotIn("PAYMENT_MERCHANT_REGION_CHANGED", ids)
        hit = self.by_rule(findings, "PAYMENT_AMOUNT_REGION_CHANGED")[0]
        self.assertEqual(hit["weight"], 20)
        self.assertIn("研究型线索", hit["reason"])
        self.assertIn("evidence_image", hit)

        photo = self.run_detect(
            path,
            parsed=parsed,
            codes=codes,
            forensic_features=features,
            payment_template=tpl_path,
            payment_rois=rois,
            capture_source="photo",
        )
        self.assert_contract(photo)
        hint = self.by_rule(photo, "PAYMENT_AMOUNT_REGION_CHANGED")[0]
        self.assertEqual(hint["weight"], 0)
        self.assertTrue(hint["reason"].startswith("（翻拍照片仅提示，不下结论）"))

    def test_identical_template_roi_gives_no_finding(self):
        _, cur_path = self._payment_images()
        parsed, codes, features, path = self._payment_context(cur_path)
        rois = {"amount": [0.05, 0.08, 0.9, 0.22], "merchant": [0.05, 0.72, 0.9, 0.9]}
        findings = self.run_detect(
            path,
            parsed=parsed,
            codes=codes,
            forensic_features=features,
            payment_template=cur_path,
            payment_rois=rois,
        )
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
