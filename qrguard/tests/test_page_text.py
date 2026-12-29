# -*- coding: utf-8 -*-
"""P5 HTML 文本特征离线测试：静态匹配与证据留存，不打分、不联网、不执行 JS。"""
from __future__ import annotations

import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from qrguard.detect import page  # noqa: E402


class TestTextFeatures(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("文本特征提取禁止真实网络连接"),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def _extract(self, html: str, url: str = "https://www.example.com/login",
                 lexicon=None) -> list[dict]:
        return page.extract_text_features(html, url, lexicon, "html")

    def _ids(self, findings: list[dict]) -> set[str]:
        return {item["rule_id"] for item in findings}

    def test_non_html_input_is_out_of_scope(self):
        self.assertEqual(page.extract_text_features("<html>", "https://e.com/", None, "apk"), [])
        self.assertEqual(page.extract_text_features(b"<html>", "https://e.com/", None, "html"), [])

    def test_urgency_keyword_keeps_snippet_and_no_score(self):
        html = "<p>您的账户已被冻结，请在 24小时内 完成验证。</p>"
        findings = self._extract(html)
        matched = [f for f in findings if f["rule_id"] == "URGENCY_KEYWORD"]
        self.assertEqual(len(matched), 1)
        finding = matched[0]
        self.assertEqual(finding["weight"], 0)
        self.assertIn("冻结", finding["evidence"])
        self.assertIn("24小时内", finding["evidence"])

    def test_sensitive_field_names_across_styles(self):
        html = (
            '<input name="card_number">'
            '<input id="cvv">'
            '<input name="cardNumber">'
            '<input name="user_password">'
            '<input name="passwordHash">'
        )
        findings = self._extract(html)
        matched = [f for f in findings if f["rule_id"] == "SENSITIVE_FORM_FIELD"]
        self.assertEqual(len(matched), 1)
        evidence = matched[0]["evidence"]
        for term in ("card", "cvv", "password"):
            self.assertIn(term, evidence)

    def test_ordinary_field_does_not_trigger_sensitive(self):
        findings = self._extract('<input name="username"><input name="email">')
        self.assertNotIn("SENSITIVE_FORM_FIELD", self._ids(findings))

    def test_brand_on_non_official_domain_is_impersonation(self):
        html = "<title>工商银行 网上银行登录</title>"
        findings = self._extract(html, "https://icbc.evil.top/login")
        matched = [f for f in findings if f["rule_id"] == "BRAND_IMPERSONATION"]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["weight"], 0)
        self.assertIn("工商银行", matched[0]["evidence"])
        self.assertIn("icbc.evil.top", matched[0]["evidence"])

    def test_brand_on_official_domain_is_not_impersonation(self):
        html = "<h1>工商银行 网上银行</h1>"
        findings = self._extract(html, "https://www.icbc.com.cn/login")
        self.assertNotIn("BRAND_IMPERSONATION", self._ids(findings))

    def test_empty_lexicon_disables_brand_check(self):
        html = "<title>工商银行 登录</title>"
        findings = self._extract(html, "https://icbc.evil.top/", lexicon={})
        self.assertNotIn("BRAND_IMPERSONATION", self._ids(findings))
        self.assertNotIn("BRAND_LANGUAGE_MISMATCH", self._ids(findings))

    def test_custom_lexicon_uses_injected_domains(self):
        html = "<title>示例银行 登录</title>"
        lexicon = {"示例银行": {"domains": ("bank.example.cn",), "languages": ("zh",)}}
        findings = self._extract(html, "https://bank.evil.net/", lexicon=lexicon)
        matched = [f for f in findings if f["rule_id"] == "BRAND_IMPERSONATION"]
        self.assertEqual(len(matched), 1)
        self.assertIn("bank.example.cn", matched[0]["evidence"])

    def test_language_mismatch_is_marker(self):
        html = '<html lang="en"><title>微信支付 安全验证</title></html>'
        findings = self._extract(html, "https://weixin.evil.top/verify")
        matched = [f for f in findings if f["rule_id"] == "BRAND_LANGUAGE_MISMATCH"]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["weight"], 0)
        self.assertIn("en", matched[0]["evidence"])
        self.assertIn("zh", matched[0]["evidence"])

    def test_text_inside_script_is_not_visible_content(self):
        html = "<script>var s='冻结账户'</script><p>正常文案</p>"
        findings = self._extract(html)
        self.assertNotIn("URGENCY_KEYWORD", self._ids(findings))

    def test_all_text_findings_are_unscored_and_have_evidence(self):
        html = (
            '<title>工商银行 登录</title>'
            "<p>账户异常，请立即验证</p>"
            '<input name="cvv">'
        )
        findings = self._extract(html, "http://icbc.evil.top/login")
        self.assertGreaterEqual(len(findings), 2)
        for finding in findings:
            self.assertEqual(set(finding), {"module", "rule_id", "weight", "reason", "evidence"})
            self.assertEqual(finding["module"], "page")
            self.assertEqual(finding["weight"], 0)
            self.assertTrue(finding["reason"])
            self.assertTrue(finding["evidence"])

    def test_detect_runs_structure_then_text(self):
        fetched = page._empty_fetch_result("https://www.example.com/")
        fetched.update(
            category="html",
            content_kind="html",
            raw_html=(
                '<title>工商银行 登录</title>'
                "<p>账户已冻结</p>"
                '<form action="https://evil.net/collect"></form>'
            ),
        )
        with mock.patch.object(page, "_fetch_page", return_value=fetched):
            findings = page.detect(
                {"kind": "url"},
                {"final_url": "https://www.example.com/"},
            )
        ids = self._ids(findings)
        self.assertIn("CROSS_DOMAIN_FORM", ids)
        self.assertIn("URGENCY_KEYWORD", ids)
        self.assertIn("BRAND_IMPERSONATION", ids)


if __name__ == "__main__":
    unittest.main(verbosity=2)
