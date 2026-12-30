# -*- coding: utf-8 -*-
"""P5 HTML 资源特征离线测试：只静态解析链接，不下载、不打分、不联网。"""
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


class TestResourceFeatures(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("资源特征提取禁止真实网络连接"),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def _extract(self, html: str, url: str = "https://www.example.com/login") -> list[dict]:
        return page.extract_resource_features(html, url, "html")

    def _ids(self, findings: list[dict]) -> set[str]:
        return {item["rule_id"] for item in findings}

    def test_non_html_input_is_out_of_scope(self):
        self.assertEqual(page.extract_resource_features("<img>", "https://e.com/", "apk"), [])
        self.assertEqual(page.extract_resource_features(b"<img>", "https://e.com/", "html"), [])

    def test_download_links_are_extracted_with_kind_and_no_score(self):
        html = (
            '<a href="https://cdn.example.net/app.apk">下载</a>'
            '<a href="/client.exe">exe</a>'
            '<a href="https://example.com/archive.zip?token=1">zip</a>'
        )
        findings = self._extract(html)
        matched = [f for f in findings if f["rule_id"] == "FORCED_DOWNLOAD_LINK"]
        self.assertEqual(len(matched), 1)
        finding = matched[0]
        self.assertEqual(finding["weight"], 0)
        for kind in ("apk", "exe", "zip"):
            self.assertIn(kind, finding["evidence"])

    def test_ordinary_links_are_not_download_features(self):
        html = '<a href="https://example.com/page.html">page</a><a href="/docs">docs</a>'
        self.assertNotIn("FORCED_DOWNLOAD_LINK", self._ids(self._extract(html)))

    def test_single_external_cdn_is_marked(self):
        """全部图片集中于同一外部域且数量达标 → 标记模板图线索。"""
        html = "".join(
            f'<img src="https://cdn.example.net/pic{i}.jpg" alt="图{i}">' for i in range(4)
        )
        findings = self._extract(html)
        matched = [f for f in findings if f["rule_id"] == "SUSPICIOUS_IMAGE_PATTERN"]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["weight"], 0)
        self.assertIn("cdn.example.net", matched[0]["evidence"])

    def test_single_logo_image_is_not_marked(self):
        """登录页挂一张外部 logo（旧口径唯一命中场景）→ 新口径不判。"""
        html = '<img src="https://cdn.example.net/logo.png">'
        self.assertNotIn("SUSPICIOUS_IMAGE_PATTERN", self._ids(self._extract(html)))

    def test_missing_alt_is_marked_as_text_as_image_clue(self):
        html = (
            '<img src="https://www.example.com/a.jpg" alt="">'
            '<img src="https://www.example.com/b.jpg">'
            '<img src="https://www.example.com/c.jpg">'
            '<img src="https://www.example.com/d.jpg" alt="正常图">'
        )
        findings = self._extract(html)
        matched = [f for f in findings if f["rule_id"] == "SUSPICIOUS_IMAGE_PATTERN"]
        self.assertEqual(len(matched), 1)
        self.assertIn("缺少 alt", matched[0]["evidence"])

    def test_few_missing_alt_images_are_not_marked(self):
        """图片少、或缺 alt 只是零星几张 → 不构成正文图片化线索。"""
        html = (
            '<img src="https://www.example.com/a.jpg" alt="">'
            '<img src="https://www.example.com/b.jpg" alt="图">'
            '<img src="https://www.example.com/c.jpg" alt="图">'
            '<img src="https://www.example.com/d.jpg" alt="图">'
        )
        self.assertNotIn("SUSPICIOUS_IMAGE_PATTERN", self._ids(self._extract(html)))

    def test_local_images_with_alt_are_benign(self):
        html = '<img src="/logo.png" alt="logo"><img src="/photo.jpg" alt="产品照片">'
        self.assertNotIn("SUSPICIOUS_IMAGE_PATTERN", self._ids(self._extract(html)))

    def test_same_site_cdn_subdomain_is_not_external(self):
        """同注册域的 cdn/static 子域不算外部资源，不应触发模板图线索。"""
        html = "".join(
            f'<img src="https://cdn.example.com/pic{i}.jpg" alt="图{i}">' for i in range(4)
        )
        self.assertNotIn("SUSPICIOUS_IMAGE_PATTERN", self._ids(self._extract(html)))

    def test_relative_image_urls_are_resolved(self):
        html = "".join(f'<img src="/images/promo{i}.png" alt="">' for i in range(3))
        findings = self._extract(html)
        # 相对路径解析到同域，不应被判为外部 CDN；仅缺少 alt 触发标记
        matched = [f for f in findings if f["rule_id"] == "SUSPICIOUS_IMAGE_PATTERN"]
        self.assertEqual(len(matched), 1)
        self.assertNotIn("外部", matched[0]["evidence"])

    def test_resources_are_never_downloaded(self):
        with mock.patch.object(page.net, "_establish_stream", side_effect=AssertionError("禁止下载")):
            findings = self._extract(
                '<img src="https://cdn.example.net/x.png" alt="">'
                '<img src="https://cdn.example.net/y.png" alt="">'
                '<img src="https://cdn.example.net/z.png" alt="">'
            )
        self.assertIn("SUSPICIOUS_IMAGE_PATTERN", self._ids(findings))

    def test_all_resource_findings_are_unscored_with_evidence(self):
        html = (
            '<img src="https://cdn.example.net/a.png" alt="">'
            '<img src="https://cdn.example.net/b.png" alt="">'
            '<img src="https://cdn.example.net/c.png" alt="">'
            '<a href="https://example.net/app.apk">apk</a>'
        )
        findings = self._extract(html)
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertEqual(set(finding), {"module", "rule_id", "weight", "reason", "evidence"})
            self.assertEqual(finding["module"], "page")
            self.assertEqual(finding["weight"], 0)
            self.assertTrue(finding["reason"])
            self.assertTrue(finding["evidence"])

    def test_detect_runs_resource_extraction_too(self):
        fetched = page._empty_fetch_result("https://www.example.com/")
        fetched.update(
            category="html",
            content_kind="html",
            raw_html='<a href="https://example.net/app.apk">apk</a>',
        )
        with mock.patch.object(page, "_fetch_page", return_value=fetched):
            findings = page.detect({"kind": "url"}, {"final_url": "https://www.example.com/"})
        self.assertIn("FORCED_DOWNLOAD_LINK", self._ids(findings))


if __name__ == "__main__":
    unittest.main(verbosity=2)
