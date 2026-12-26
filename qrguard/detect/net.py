# -*- coding: utf-8 -*-
"""P4 网络取证（跳转链/证书/whois/黑名单）—— 主人：D
契约见 docs/interfaces.md 第 3 节。
"""


def detect(parsed: dict, context: dict) -> list:
    """联网只读取证。TODO(D): 实现 P4。

    安全边界（红线，必须遵守）：
    1. timeout=3，allow_redirects=False，手动跟跳最多 5 跳；
    2. 不执行 JS、不提交表单、不带 Cookie；
    3. 证书错误当数据记录，不当失败；
    4. 访问不通返回 UNVERIFIABLE，绝不静默当安全；
    5. 把最终落地地址写进 context["final_url"] 供 page 模块用。
    """
    raise NotImplementedError("P4 未实现：主人 D")
