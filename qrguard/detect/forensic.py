# -*- coding: utf-8 -*-
"""P6 二维码本体取证 —— 主人：F
契约见 docs/interfaces.md 第 3 节。只依赖 decode 的 position，可独立开发。

验收底线：D5a（一图多码/重叠）+ D5b（贴纸覆盖）两项做完即合格，
D5c（logo遮挡/纠错级别）、D5d（结构合法性）、D5e（支付码篡改）算超额。
"""


def detect(parsed: dict, context: dict) -> list:
    """图像取证。TODO(F): 实现 P6，先做 D5a + D5b。

    要求：
    1. 用 context["codes"] 里的 position，不重复解码；
    2. 一图多码且指向不同域 -> 高危 finding；
    3. 每个取证项可在配置里单独开关；
    4. 命中项输出证据图（画框存 PNG），路径写进 evidence；
    5. 手机翻拍照片只提示不下结论，README 里写明准确率边界。
    """
    raise NotImplementedError("P6 未实现：主人 F")
