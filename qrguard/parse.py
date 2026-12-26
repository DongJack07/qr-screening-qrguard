# -*- coding: utf-8 -*-
"""P2 解析层 —— 主人：B
契约见 docs/interfaces.md 第 2 节。
"""


def parse_payload(text: str) -> dict:
    """二维码字符串 -> 结构化 dict。TODO(B): 实现 P2。

    要求：
    1. 按 scheme 分流：url / wifi / tel / sms / vcard / text / unknown；
    2. WIFI:T:WPA;S:ssid;P:pass;; 是分号格式，单独写解析，别用 urllib 一把梭；
    3. @ 陷阱：host 取 @ 之后的真实主机；
    4. 没有的字段填 null，不许省略字段。
    """
    raise NotImplementedError("P2 未实现：主人 B")
