# P6 工作日志 — 二维码本体取证（D5a–D5e）

- 日期：2026-12-30
- 负责人：F（P6）
- 目标分支：`p6-forensic-F`（基于 `origin/main` 的 `3b0a44c`，不直接修改 `main`）
- 实现提交：`ba95fb5`；本工作日志单独追加提交。
- 认领边界：仅实现/新增 P6 自身文件，未改动 `docs/interfaces.md`、`README.md`、`qrguard/score.py`、`qrguard/report.py`、`qrguard/__main__.py`、`qrguard/rules/rules.yaml`，也未改动 B/C/D/E/A 已完成的解码、解析、静态、网络、页面代码与测试。`requirements.txt` 未改动，未引入新依赖。

> **2026-12-30 队长补充（作废说明）**：本文档记录的原始实现里，以下三条**画面比例类**
> 规则已按队长要求作废，相关代码、开关、权重与阈值均已移除（详见 `docs/forensic.md`
> 「已作废的规则」一节）：`QR_QUAD_IRREGULAR`（四边形角度/边长比例）、
> `STRUCTURE_FINDER_INVALID`（定位图案 7×7 / 1:1:3:1:1）、
> `QUIET_ZONE_MISSING`（静区模块数与浅色占比）。
> 理由：真实用法是"别人随手截一张图发过来让我扫"，截图/转发/裁边必然让画面比例走形，
> 这类判断在主场景里只会稳定制造误报。下文提到这三条的部分为**历史实现记录**，
> 当前代码不再产出对应 finding。

## 一、交付文件清单

1. `qrguard/detect/forensic.py`：实现 `detect(parsed, context) -> list[dict]`，替代原 `NotImplementedError("P6 未实现：主人 F")` 骨架，覆盖 D5a–D5e。
2. `qrguard/forensic_config.yaml`：P6 独立配置，外置全部功能开关、finding 权重、图像阈值、纠错容量近似值、证据图目录；不与 C 的 `rules/rules.yaml` 混在一起。
3. `qrguard/tests/test_forensic.py`：P6 专属离线回归测试，21 个用例，只用仓库现有样本和 Pillow/qrcode 合成图片，全程禁止真实网络连接。
4. `docs/forensic.md`：D5 实现说明、context 扩展字段、规则/权重表、各分支准确率边界与研究型限制。
5. `docs/p6-worklog.md`：本工作日志。

## 二、功能实现（对应总体骨架 D5）

### D5a 一图多码 / 重叠
- 位置只取 `context["codes"]` 的 `position`，不为了拿位置再解码一遍；对解码框做凸多边形裁剪求交，不用粗略包围盒代替。
- 同图多个 URL 码按 `parse.registered_domain` 比较（IP 直连按 IP 本身）：不同注册域产 `MULTI_CODE_DIFFERENT_DOMAIN`（weight 60）。
- 两个码的 position 交集面积占较小码框比例超过阈值（默认 2%）产 `MULTI_CODE_OVERLAP`（weight 60）；同文本且几乎完全重合（交集占比 >90%）视为解码器重复命中，不误报叠贴。
- 按入口逐码调用时，D5a 图片级结论只在主码（`codes[0]` 的文本等于 `parsed["raw"]`）那次调用输出一次，避免同一结论被两个码各记一次分。
- 同一注册域的不同子域/路径不按“不同域”处罚；D5a 来自解码文本+位置几何，不受翻拍照片降权。

### D5b 贴纸覆盖（图像取证核心）
- 四边形规整度：计算四条边、四角角度与最长/最短边比；最大角偏离 >12° 或边长比 >1.25 产 `QR_QUAD_IRREGULAR`（weight 10）。
- 码外第二轮廓：从码符号边界向外 0.75–24 模块（最多占边长 42%）沿各边外法线采样，找“整条边中位亮度跳变 ≥18、强跳变覆盖 ≥70%”的平行边；至少 3 边同距（距离容差 25%）才产 `STICKER_OUTER_CONTOUR`（weight 25）。
- 亮度/色温台阶：在轮廓距离确定的“贴纸边距带”与“外部背景带”比较平均值，分别看亮度差 ΔL、RGB 通道差、色温差 Δ(R-B)；至少 2 边达到阈值才产 `STICKER_TONE_STEP`（weight 20）。
- ELA 双压缩痕迹：仅对 JPEG 原图运行（PNG 无压缩历史直接跳过，不硬报）；按 quality=90 重存后取 RGB 三通道最大差，沿码外扫描重压缩误差峰值，至少 3 边在相近距离出现高于基线（默认 1.8 倍）的误差才产 `STICKER_ELA_RECTANGLE`（weight 20）。
- 命中项均输出画框 PNG 证据图；ELA 证据图是放大后的误差图（蓝框=码框，红框=检出的矩形），避免只给一句结论没有可复核材料。

### D5c logo 遮挡与纠错级别
- 对标准 QR 做透视整流（默认 256×256），只看码符号中心 62% 区域；按灰度 10%/90% 分位估计深/浅码元 RGB 聚类中心，到两中心的 RGB 欧氏距离都超过容差（默认 80）的像素视为非码元色块。
- 用半径 1 的形态学开运算去掉模块抗锯齿细边，再取面积 ≥符号 0.2% 且紧凑度 ≥0.30 的连通色块，汇总中心遮挡面积占比。
- 按标称近似容量反推至少需要的纠错级别：L 7% / M 15% / Q 25% / H 30%；检出遮挡即产 0 分信息标记 `LOGO_OCCLUSION_DETECTED`。
- 若实测遮挡占比超过声明纠错级别近似容量（含 2 个百分点测量余量）却仍能解码，额外汇总 `LOGO_EC_INCONSISTENT`（weight 45）；只表示“疑似二次合成/声明级别与实际不一致”，不直接下恶意结论。
- 元数据来源：`context["codes"]` 若带 `version`/`ec_level` 直接使用；实际 decode 不返回这两项时，对原图做一次只读 zxing 元数据探针取 Version/ECLevel（定位仍以 decode 的 position 为准）。拿不到元数据时落 `UNVERIFIABLE`，不当安全。

### D5d 结构合法性
- 按 zxing 版本推出标准模块数 `17 + 4 × version`，从整流图按模块中心二值化采样。
- 定位图案：检查左上/右上/左下三个 7×7 图案共 147 个模块的匹配率，并在每个定位图案中心行、中心列检查游程是否恰为 `1:1:3:1:1`（6 条扫描线）；尝试 4 个旋转 × 镜像共 8 种对齐取最佳，正常旋转 15°/90°/180°/270° 不误报。匹配率 <85% 或 6 条线少于 5 条命中产 `STRUCTURE_FINDER_INVALID`（weight 20）。
- 静区：向外 0.25–3.5 模块采样（规范 4 模块，留 0.5 模块边界余量），四边浅色占比均须 ≥75%；任一边不足或越出图片即产 `QUIET_ZONE_MISSING`（weight 10）。
- 版本号/数据量：以 qrcode 库 RS 块表取当前版本+纠错级别的数据码字总数，扣掉模式指示符和字符计数位；按“数字 10bit/3字符、字母数字 11bit/2字符、其余至少 8bit/字符”的保守下界估算所需位数，忽略分段头开销。仅当文本长度或所需位数**绝不可能**装下时产 `QR_VERSION_CAPACITY_MISMATCH`（weight 30），避免把 numeric/alphanumeric 模式编码误杀。版本号与符号模块结构不符同样命中。

### D5e 支付码篡改（研究型，放最后）
- 仅当 `parsed["payment_app"]` 非空才运行，避免对普通链接无意义比较。
- 调用方通过 `context["payment_template"]` 提供参考模板（图片路径或 PIL Image），通过 `context["payment_rois"]` 提供归一化 ROI：`{"amount": [x1,y1,x2,y2], "merchant": [...]}`。
- 当前图与模板宽高比差在 2% 内才对齐，必要时缩放当前图到模板尺寸；分别比较金额区、商户名区的灰度平均绝对差与变化像素占比，超阈值产 `PAYMENT_AMOUNT_REGION_CHANGED`（weight 20）或 `PAYMENT_MERCHANT_REGION_CHANGED`（weight 25）。
- 未提供模板/ROI、模板坏或宽高比不一致时一律落 `UNVERIFIABLE(weight=0)`，绝不静默返回“安全”；仓库不内置任何真实支付模板。结果明确标注“研究型线索，不等同于篡改结论”，因为合法金额变化、版式/分辨率差异也可能造成像素差。

### 配置、证据图与翻拍照片边界
- 所有取证项在 `forensic_config.yaml` 的 `features` 中可单独开关；权重在 `weights`、阈值在 `thresholds`、证据目录在 `evidence`。测试/调参可用 `context["forensic_features"]`、`context["forensic_thresholds"]` 临时覆盖。
- 命中项默认把框画到原图保存到 `output/forensic/<图片名>_<规则>.png`（已被 `.gitignore` 的 `output/` 忽略）；`evidence` 末尾写 `证据图: 路径`，并附带 `evidence_image`。可用 `context["forensic_evidence_dir"]` 改目录、`forensic_evidence=False` 关闭。写图失败不中断检测，也不伪造路径。
- 翻拍照片识别：图片 EXIF 含相机 Make/Model/Lens/GPS 等标记，或 `context["capture_source"]="photo"`；此时 D5b/D5c/D5d/D5e 的像素线索统一 `weight=0`、理由前缀“翻拍照片仅提示，不下结论”。局限：EXIF 被社交软件剥离的翻拍图可能仍按普通图处理，因此 D5b 视觉线索本身也只是低权重线索。
- 配置坏、图片读不了、position 缺失/非法、D5c/D5d 元数据拿不到、支付码缺模板/ROI 等全部返回 `UNVERIFIABLE(weight=0)` 并说明卡在哪，遵循“查不了 ≠ 安全”。
- 纯本地离线：不联网、不上传图片、不执行 JS；只使用 requirements.txt 已有的 Pillow / PyYAML / zxing-cpp / qrcode 和标准库。

## 三、自查修复记录

1. **轮廓搜索法线偏移写漏乘距离**：初版 `sample_gray(bx ± normal)` 只偏了 1 像素，导致远离码边仍采到符号边界梯度、漏掉真正的第二轮廓；改为 `d ± 1` 后彩色底贴纸样本稳定检出约 4.0 模块处外轮廓，白底干净样本仍为 0 命中。
2. **版本容量判据过松**：初版只按“数字模式 3.34bit/字符”的绝对上限，版本 1-L（可用 140bit）装 34 字符 URL 也判“可能”；补上按字符类别的保守下界后 1-L/1-M 下该 URL 能正确命中矛盾，同时 `"1"*42` 仍不误判（纯数字可走 numeric 模式）。
3. **多码重复计分**：总入口按每个码各调一次 `detect`，图片级 D5a 若每次调用都输出会被记两次；改为只在主码调用输出一次，并用 synthetic 双码测试验证第一次命中、第二次不重复。
4. **证据图路径与测试临时目录**：证据目录默认放 `output/forensic`，属 `.gitignore` 忽略范围；测试临时目录也放仓库 `output/` 下并在 tearDown 清理，避开本机受限沙箱系统 Temp 不可写问题，不在仓库留下图片/临时文件。
5. **D5e 无模板处理**：确认支付码没有模板时返回 `UNVERIFIABLE` 而非空列表；相同模板 ROI 比较为 0 命中、金额区改动命中而商户区不命中，分别有测试覆盖。

## 四、测试结果

- 运行环境：Python 3.14.3 venv，Pillow 13.0.0、PyYAML 6.0.5、zxing-cpp 3.2.2、qrcode 8.3.1（与 `requirements.txt` 一致）。
- `python -W ignore::ResourceWarning -m qrguard.tests.test_forensic`：**21/21 通过**（约 4.2 秒）。
  - 覆盖：正常单码零误报；D5a 不同域/同域/位置相交/只报一次；D5b 四边形不规整、彩色底轮廓+台阶、JPEG ELA、干净 JPEG 不误报、EXIF 与显式翻拍降权、开关与证据关闭；D5c logo 面积/所需级别、声明 L 与 H 实际不一致；D5d 静区裁切、15°/90°/180°/270° 旋转不误报、定位图案失配、版本容量矛盾、缺图/非法 position 落 UNVERIFIABLE；D5e 无模板、金额区差异、照片降权、同模板零命中。
- `python -m qrguard.tests.test_static_rules`：33/33 通过（设置 `PYTHONIOENCODING=utf-8` 后控制台中文/✅正常，未改他人测试）。
- `python -m qrguard.tests.test_rule_maintenance`：静态审查 + 动态演练 6/6 通过。
- `test_page_fetch` 12/12、`test_page_resources` 10/10、`test_page_structure` 11/11、`test_page_text` 12/12 通过（均未被本次改动影响）。
- 环境说明：本机受限沙箱下 `test_net_rules` 因测试自行 `tempfile.mkdtemp` 创建临时目录后无权写入报 `PermissionError`，属既有测试与沙箱环境问题，本次未改 D 的测试/代码；不影响 P6 用例全部通过。
- `git diff --check` 通过；新增/修改仅限 P6 文件，提交后工作区干净。

## 五、未验证项与后续协调

- 未使用真实标注样本集评估准确率：目前用仓库白底样本和合成的彩色底贴纸图、JPEG 重存图、大 logo 二维码验证“典型命中/干净不误报”，不能等同于真实反欺诈准确率；详细边界见 `docs/forensic.md`。
- D5b 轮廓/台阶对“印刷在彩色底上的普通二维码”也可能命中，ELA 只适用于 JPEG；D5c 对纯黑/纯白且与码元同色的 logo 可能漏检；这些目前作为低权重线索或 0 分提示，需 P7 结合其他模块综合评分。
- D5e 仅完成研究型模板比对框架，未附真实支付码模板；需后续提供同版式参考图和 ROI 才能实测，且合法金额变化也会命中，不应作为篡改定论。
- 总入口 `python -m qrguard scan` 的 `score.py` / `report.py` 仍由队长 A 负责、当前仓库还是 P7/P9 骨架，未实现前完整 CLI 仍会停在那里；本次未越界修改。P6 已通过 `forensic.detect(parsed, context)` 独立联调验收，权重组暂时放在 `qrguard/forensic_config.yaml` 的 `weights`，待 A 在 P7 统一收编。
- `README.md` 属队长领地，本次未改；D5 准确率边界写在 `docs/forensic.md`，队长可按需在 README 增加链接。
- 只推送到个人分支 `p6-forensic-F`，未合并 `main`；等待队长审查合并。
