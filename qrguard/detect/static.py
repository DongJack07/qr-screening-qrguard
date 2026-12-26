# -*- coding: utf-8 -*-
"""P3 URL 静态特征 —— 主人：C
契约见 docs/interfaces.md 第 3 节。规则一律写进 rules/rules.yaml，不许写死在代码里。
"""


def detect(parsed: dict, context: dict) -> list:
    """纯文本规则检测，不联网。TODO(C): 实现 P3。

    首批规则：IP 直连、短链域名、@ 陷阱、廉价顶级域、
    超长 URL、多重编码、敏感词堆叠、非标端口。
    每条规则独立命中、独立给分、独立给理由。
    """
    raise NotImplementedError("P3 未实现：主人 C")
