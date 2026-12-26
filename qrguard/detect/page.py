# -*- coding: utf-8 -*-
"""P5 落地页分析 —— 主人：E
契约见 docs/interfaces.md 第 3 节。依赖 D 写入的 context["final_url"]，
D 没写完就用假数据：{"final_url": "http://tp.example.cn/login"}。
"""


def detect(parsed: dict, context: dict) -> list:
    """抓 HTML 只做提取，不渲染。TODO(E): 实现 P5。

    要求：
    1. 只取文本，限 1MB / 3 秒 / 1 次，不执行 JS；
    2. Content-Type 先分流：html / apk / zip / 其它；
    3. 特征：表单 action 跨域、有密码框无 HTTPS、iframe 套壳、
       仿冒品牌标题、催办词、强制下载链接；
    4. 相对路径先 urljoin 再比域；
    5. 抓不到（含 JS 渲染空壳）返回 UNVERIFIABLE，不引入无头浏览器。
    """
    raise NotImplementedError("P5 未实现：主人 E")
