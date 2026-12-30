# -*- coding: utf-8 -*-
"""P7 评分引擎单元测试 —— 主人：A（队长）。全程离线，无网络。

运行：python -m qrguard.tests.test_score
"""
import unittest

from .. import score as score_mod
from ..score import score


def finding(module, rule_id, weight, reason="原因", evidence="证据"):
    return {
        "module": module,
        "rule_id": rule_id,
        "weight": weight,
        "reason": reason,
        "evidence": evidence,
    }


class TestConfig(unittest.TestCase):
    def test_config_loads(self):
        cfg = score_mod._load_config()
        self.assertEqual(cfg["thresholds"]["safe_max"], 24)
        self.assertEqual(cfg["thresholds"]["suspicious_max"], 59)
        self.assertIn("BLACKLIST_HIT", cfg["veto"])
        self.assertEqual(cfg["page_weights"]["CROSS_DOMAIN_FORM"], 25)
        self.assertGreater(cfg["cap"], 0)


class TestGrading(unittest.TestCase):
    def test_empty_is_safe(self):
        r = score([])
        self.assertEqual(r["level"], "safe")
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["reasons"], [])

    def test_weighted_sum_levels(self):
        # 0–24 safe
        r = score([finding("static", "SENSITIVE_KEYWORD", 15)])
        self.assertEqual(r["level"], "safe")
        self.assertEqual(r["score"], 15)
        # 25–59 suspicious
        r = score([
            finding("static", "SENSITIVE_KEYWORD", 15),
            finding("net", "DOMAIN_TOO_YOUNG", 40),
        ])
        self.assertEqual(r["level"], "suspicious")
        self.assertEqual(r["score"], 55)
        # 60+ high（BLACKLIST_HIT 是一票否决项，不能用在这里测加权路径）
        r = score([finding("net", "DOMAIN_TOO_YOUNG", 40), finding("static", "AT_TRAP", 30)])
        self.assertEqual(r["level"], "high")
        self.assertEqual(r["score"], 70)

    def test_cap_at_100(self):
        r = score([
            finding("static", "AT_TRAP", 30),
            finding("static", "SHORT_LINK", 30),
            finding("net", "DOMAIN_TOO_YOUNG", 40),
            finding("forensic", "MULTI_CODE_DIFFERENT_DOMAIN", 60),
        ])
        # MULTI_CODE_DIFFERENT_DOMAIN 是否决项，走否决路径
        self.assertEqual(r["level"], "high")
        self.assertEqual(r["score"], 100)
        # 非否决路径封顶
        r = score([
            finding("net", "DOMAIN_TOO_YOUNG", 40),
            finding("net", "SELF_SIGNED_CERT", 35),
            finding("net", "HOSTNAME_MISMATCH", 35),
        ])
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["level"], "high")

    def test_veto_forces_high_and_marks(self):
        r = score([finding("net", "BLACKLIST_HIT", 50), finding("page", "URGENCY_KEYWORD", 0)])
        self.assertEqual(r["level"], "high")
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["veto"], "BLACKLIST_HIT")

    def test_veto_multi_code(self):
        r = score([finding("forensic", "MULTI_CODE_OVERLAP", 60)])
        self.assertEqual(r["level"], "high")
        self.assertEqual(r["score"], 100)


class TestUnknownSemantics(unittest.TestCase):
    def test_unverifiable_blocks_safe(self):
        """查不了 ≠ 安全：score=0 且有 UNVERIFIABLE → unknown。"""
        r = score([
            finding("net", "UNVERIFIABLE", 0, "严格模式零出站", "channel"),
            finding("page", "UNVERIFIABLE", 0, "未取得落地页", "final_url"),
        ])
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["level"], "unknown")
        self.assertEqual(len(r["unverifiable"]), 2)

    def test_weighted_plus_unverifiable_is_not_unknown(self):
        """有正向证据时按分数正常定级，UNVERIFIABLE 只进明细。"""
        r = score([
            finding("static", "IP_LITERAL", 25),
            finding("net", "UNVERIFIABLE", 0),
        ])
        self.assertEqual(r["level"], "suspicious")
        self.assertEqual(len(r["unverifiable"]), 1)


class TestPageWeights(unittest.TestCase):
    def test_page_markers_get_config_weight(self):
        r = score([finding("page", "CROSS_DOMAIN_FORM", 0, "表单提交到外部域", "form")])
        self.assertEqual(r["score"], 25)
        self.assertEqual(r["level"], "suspicious")

    def test_all_page_markers_scored(self):
        cfg = score_mod._load_config()
        for rid in cfg["page_weights"]:
            with self.subTest(rule=rid):
                r = score([finding("page", rid, 0)])
                self.assertEqual(r["score"], cfg["page_weights"][rid])

    def test_non_page_zero_weight_stays_zero(self):
        """只有 page 的 0 权重标记会被收编，其他模块 weight=0 保持 0。"""
        r = score([finding("forensic", "LOGO_OCCLUSION_DETECTED", 0)])
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["level"], "safe")


class TestRobustness(unittest.TestCase):
    def test_dedup_same_key(self):
        """同 module+rule_id+evidence 去重；同规则不同证据保留。"""
        r = score([
            finding("static", "IP_LITERAL", 25, evidence="1.2.3.4"),
            finding("static", "IP_LITERAL", 25, evidence="1.2.3.4"),
            finding("static", "IP_LITERAL", 25, evidence="5.6.7.8"),
        ])
        self.assertEqual(r["score"], 50)
        self.assertEqual(len(r["reasons"]), 2)

    def test_reasons_traceable_and_sorted(self):
        fs = [
            finding("static", "AT_TRAP", 30, reason="a"),
            finding("static", "IP_LITERAL", 25, reason="b"),
        ]
        r = score(fs)
        self.assertEqual([x["rule_id"] for x in r["reasons"]], ["AT_TRAP", "IP_LITERAL"])
        for reason, src in zip(r["reasons"], [fs[0], fs[1]]):
            self.assertEqual(reason["reason"], src["reason"])
            self.assertEqual(reason["evidence"], src["evidence"])

    def test_bad_inputs_do_not_crash(self):
        r = score([
            None,
            "garbage",
            {},
            {"rule_id": "NO_WEIGHT"},
            {"module": "static", "weight": "abc", "reason": "x"},
            {"module": "net", "rule_id": "WEIRD", "weight": None, "reason": "y"},
        ])
        self.assertIn(r["level"], {"safe", "unknown"})
        self.assertIsInstance(r["score"], int)

    def test_non_list_input(self):
        r = score({"not": "a list"})
        self.assertEqual(r["level"], "safe")


if __name__ == "__main__":
    unittest.main()
