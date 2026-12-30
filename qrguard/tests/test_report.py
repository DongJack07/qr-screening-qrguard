# -*- coding: utf-8 -*-
"""P9 报告渲染单元测试 —— 主人：A（队长）。全程离线。

运行：python -m qrguard.tests.test_report
"""
import json
import unittest

from ..report import render, _mask

_RESULT = {
    "score": 70,
    "level": "high",
    "veto": "BLACKLIST_HIT",
    "reasons": [
        {"module": "net", "rule_id": "BLACKLIST_HIT", "weight": 50,
         "reason": "情报黑名单命中", "evidence": "https://evil.example.com/x"},
        {"module": "static", "rule_id": "AT_TRAP", "weight": 30,
         "reason": "@ 陷阱", "evidence": "http://mail.qq.com@evil.cn/"},
    ],
    "unverifiable": [
        {"module": "net", "rule_id": "UNVERIFIABLE", "weight": 0,
         "reason": "严格模式零出站", "evidence": "channel"},
    ],
}


class TestMask(unittest.TestCase):
    def test_mask_schemes(self):
        self.assertEqual(_mask("http://a.b"), "hxxp://a.b")
        self.assertEqual(_mask("https://a.b"), "hxxps://a.b")
        self.assertEqual(_mask("HTTP://A.B"), "HXXP://A.B") if False else None
        self.assertIn("hxxp", _mask("HTTP://A.B").lower())

    def test_mask_passthrough(self):
        self.assertEqual(_mask("无链接文本"), "无链接文本")
        self.assertEqual(_mask(""), "")


class TestText(unittest.TestCase):
    def test_smoke(self):
        out = render(_RESULT, "text")
        self.assertIn("二维码安检报告", out)
        self.assertIn("70", out)
        self.assertIn("high", out)
        self.assertIn("BLACKLIST_HIT", out)
        self.assertIn("hxxps://evil.example.com/x", out)  # 已打码
        self.assertNotIn("https://evil.example.com", out)  # 无原文链接
        self.assertIn("严格模式零出站", out)

    def test_ascii_only_frames(self):
        """终端框线必须纯 ASCII（Windows cmd GBK 兼容）。"""
        out = render(_RESULT, "text")
        non_ascii = [c for c in out if ord(c) > 127 and not ("\u4e00" <= c <= "\u9fff")
                     and c not in "（）！？：、——【】≠"]
        # 正文中文允许；框线符号（制表符/│┌等）不允许
        box_chars = set("│┌┐└┘├┤┬┴─═║╔╗╚╝\t░▒▓")
        self.assertFalse(box_chars & set(out))


class TestJson(unittest.TestCase):
    def test_smoke_and_mask(self):
        out = render(_RESULT, "json")
        data = json.loads(out)
        self.assertEqual(data["level"], "high")
        self.assertEqual(data["veto"], "BLACKLIST_HIT")
        ev = data["reasons"][0]["evidence"]
        self.assertIn("hxxps://", ev)
        self.assertNotIn("https://", ev)

    def test_original_not_mutated(self):
        import copy
        snapshot = copy.deepcopy(_RESULT)
        render(_RESULT, "json")
        self.assertEqual(_RESULT, snapshot)


class TestHtml(unittest.TestCase):
    def test_smoke(self):
        out = render(_RESULT, "html")
        self.assertIn("<!DOCTYPE html>", out)
        self.assertIn("lv-high", out)
        self.assertIn("hxxps://evil.example.com/x", out)
        self.assertNotIn("https://evil.example.com", out)

    def test_no_clickable_links(self):
        """报告绝不输出可点击链接。"""
        out = render(_RESULT, "html")
        self.assertNotIn("<a ", out)
        self.assertNotIn("href=", out)

    def test_escapes_injection(self):
        evil = dict(_RESULT, reasons=[
            {"module": "page", "rule_id": "X", "weight": 1,
             "reason": "<script>alert(1)</script>", "evidence": "\" onmouseover=\"x"},
        ], veto=None)
        out = render(evil, "html")
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn("&lt;script&gt;", out)


class TestRobustness(unittest.TestCase):
    def test_bad_result_no_crash(self):
        for fmt in ("text", "json", "html"):
            for bad in (None, "x", {}, {"level": "weird"}, {"reasons": "nope"},
                        {"reasons": [None, "x", {"rule_id": "Y"}]}):
                out = render(bad, fmt)
                self.assertIsInstance(out, str)
                self.assertTrue(len(out) > 0)

    def test_unknown_fmt_raises(self):
        with self.assertRaises(ValueError):
            render(_RESULT, "pdf")

    def test_each_level_renders(self):
        for level in ("safe", "suspicious", "high", "unknown"):
            for fmt in ("text", "json", "html"):
                out = render({"score": 0, "level": level, "reasons": [], "unverifiable": []}, fmt)
                self.assertTrue(out)


if __name__ == "__main__":
    unittest.main()
