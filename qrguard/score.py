# -*- coding: utf-8 -*-
"""P7 评分 —— 主人：A（队长）
契约见 docs/interfaces.md 第 4 节。
"""


def score(findings: list) -> dict:
    """findings -> 分数 + 等级 + 理由。TODO(A): 实现 P7。

    要求：加权累加 + 一票否决；阈值 0–24 safe / 25–59 suspicious / 60+ high；
    每条 reason 能对回某条 finding；UNVERIFIABLE 不加分但要在结论里提示。
    """
    raise NotImplementedError("P7 未实现：主人 A")
