# -*- coding: utf-8 -*-
"""P9 呈现 —— 主人：A（队长）
终端报告 + JSON / 静态 HTML。链接一律打码呈现（hxxp://），不给可点击链接。
"""


def render(result: dict, fmt: str = "text") -> str:
    """评分结果 -> 报告文本。TODO(A): 实现 P9。

    fmt: text（终端框线报告）/ json / html（静态单文件）。
    退出码约定：0 safe / 2 suspicious / 3 high / 1 unknown。
    """
    raise NotImplementedError("P9 未实现：主人 A")
