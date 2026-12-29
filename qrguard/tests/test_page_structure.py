# -*- coding: utf-8 -*-
"""P5 HTML 结构特征离线测试：只喂 raw_html，不联网、不执行 JS。"""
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


class TestPageStructure(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("结构解析禁止真实网络连接"),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def _extract(self, html: str, url: str = "https://www.example.com/login") -> list[dict]:
        return page.extract_structure_features(html, url, "html")

    def _one(self, findings: list[dict], rule_id: str) -> dict:
        matched = [item for item in findings if item["rule_id"] == rule_id]
        self.assertEqual(len(matched), 1, findings)
        return matched[0]

    def test_non_html_input_is_out_of_scope(self):
        self.assertEqual(page.extract_structure_features("<form>", "https://example.com/", "apk"), [])
        self.assertEqual(page.extract_structure_features(b"<form>", "https://example.com/", "html"), [])

    def test_same_site_and_relative_forms_do_not_score(self):
        html = """
            <form action="/local"><input type="text"></form>
            <form action="https://api.example.com/collect"></form>
            <form action=""></form>
            <form action="javascript:location.href='https://evil.net/'"></form>
        """
        findings = self._extract(html)
        self.assertNotIn("CROSS_DOMAIN_FORM", {item["rule_id"] for item in findings})

    def test_cross_domain_forms_are_aggregated_and_scored_once(self):
        html = """
            <form action="https://evil.net/collect"></form>
            <form action="//phish.example.org/verify"></form>
        """
        findings = self._extract(html)
        finding = self._one(findings, "CROSS_DOMAIN_FORM")
        self.assertEqual(finding["weight"], 25)
        self.assertEqual(finding["module"], "page")
        self.assertIn("evil.net", finding["evidence"])
        self.assertIn("phish.example.org", finding["evidence"])
        self.assertIn("example.com", finding["evidence"])

    def test_password_field_on_http_is_marker_but_https_is_not(self):
        html = '<input id="pwd" type="PASSWORD">'
        finding = self._one(
            self._extract(html, "http://www.example.com/login"),
            "PASSWORD_WITHOUT_HTTPS",
        )
        self.assertEqual(finding["weight"], 0)
        self.assertIn("pwd", finding["evidence"])
        self.assertIn("http", finding["evidence"])
        self.assertNotIn(
            "PASSWORD_WITHOUT_HTTPS",
            {item["rule_id"] for item in self._extract(html)},
        )

    def test_iframe_count_sources_and_domains_are_evidence(self):
        html = """
            <iframe src="https://cdn.example.net/frame"></iframe>
            <iframe src="/local-frame"></iframe>
        """
        finding = self._one(self._extract(html), "IFRAME_EMBED")
        self.assertEqual(finding["weight"], 0)
        self.assertIn("数量=2", finding["evidence"])
        self.assertIn("cdn.example.net", finding["evidence"])
        self.assertIn("www.example.com", finding["evidence"])

    def test_meta_refresh_is_marked_without_fetching_target(self):
        html = '<meta http-equiv="REFRESH" content="0; url=https://evil.net/landing">'
        with mock.patch.object(page, "_fetch_page", side_effect=AssertionError("禁止跟跳")) as fetch:
            finding = self._one(self._extract(html), "META_REFRESH")
        self.assertEqual(finding["weight"], 0)
        self.assertIn("evil.net", finding["evidence"])
        fetch.assert_not_called()

    def test_js_location_variants_are_one_static_marker(self):
        html = """
            <script>location.href = 'https://one.example/';</script>
            <script>window.location.replace('https://two.example/');</script>
            <script>top.location = 'https://three.example/';</script>
        """
        finding = self._one(self._extract(html), "JS_LOCATION_REDIRECT")
        self.assertEqual(finding["weight"], 0)
        self.assertIn("location", finding["evidence"])
        self.assertIn("未执行", finding["reason"])

    def test_location_text_outside_script_is_not_js_feature(self):
        findings = self._extract('<p>location.href = "not code"</p>')
        self.assertNotIn("JS_LOCATION_REDIRECT", {item["rule_id"] for item in findings})

    def test_truncated_script_is_still_statically_examined(self):
        findings = self._extract("<script>location.assign('https://evil.net/')")
        self._one(findings, "JS_LOCATION_REDIRECT")

    def test_all_findings_follow_contract_and_bound_evidence(self):
        html = f"""
            <form action="https://evil.net/{'x' * 800}"></form>
            <input type="password" name="password">
            <iframe src="https://frame.example/"></iframe>
            <meta http-equiv="refresh" content="1; url=/next">
            <script>location.href='/jump'</script>
        """
        findings = self._extract(html, "http://www.example.com/")
        self.assertEqual(len(findings), 5)
        for finding in findings:
            self.assertEqual(set(finding), {"module", "rule_id", "weight", "reason", "evidence"})
            self.assertEqual(finding["module"], "page")
            self.assertTrue(finding["reason"])
            self.assertTrue(finding["evidence"])
            self.assertLessEqual(len(finding["evidence"]), page._MAX_EVIDENCE_CHARS)
            expected_weight = 25 if finding["rule_id"] == "CROSS_DOMAIN_FORM" else 0
            self.assertEqual(finding["weight"], expected_weight)

    def test_detect_consumes_safe_fetcher_raw_html(self):
        fetched = page._empty_fetch_result("https://www.example.com/")
        fetched.update(
            category="html",
            content_kind="html",
            raw_html='<form action="https://evil.net/collect"></form>',
        )
        with mock.patch.object(page, "_fetch_page", return_value=fetched):
            findings = page.detect(
                {"kind": "url"},
                {"final_url": "https://www.example.com/"},
            )
        self._one(findings, "CROSS_DOMAIN_FORM")


if __name__ == "__main__":
    unittest.main(verbosity=2)
