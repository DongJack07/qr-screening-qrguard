# P6 二维码本体取证（D5）说明与准确率边界

> 主人：F。对应文件：`qrguard/detect/forensic.py`、`qrguard/forensic_config.yaml`、
> `qrguard/tests/test_forensic.py`。未修改接口契约、评分/报告/入口、规则库和其他模块。
> README 属队长领地，此处单独记录说明，队长可按需在 README 增加链接。

## 1. 接口与接入方式

保持 `docs/interfaces.md` 第 3 节统一签名：

```python
from qrguard.detect import forensic
findings = forensic.detect(parsed, context)
```

- `parsed`：`parse_payload()` 的输出。
- `context` 使用已有字段 `image_path`、`codes`（decode 原始输出，含 `position`）。
- `codes` 里每条可选带 `version` / `ec_level`（实际 decode 不返回，本模块会在需要时
  对原图做一次只读 zxing 元数据探针；position 始终以 `context["codes"]` 为准）。
- 返回标准 finding 五键 `module / rule_id / weight / reason / evidence`，
  `module` 固定 `"forensic"`。命中项额外附带 `evidence_image`（路径同时写进 `evidence`）。
- 查不了（配置坏、图片读不了、position 缺失、元数据拿不到、支付码无模板）返回
  `rule_id="UNVERIFIABLE"`、`weight=0`，不会静默当安全。
- 纯本地离线分析，不联网、不上传图片、不执行 JS。

可选 context 字段（仅本模块使用）：

| 字段 | 用途 |
| --- | --- |
| `forensic_features` | 临时覆盖 `forensic_config.yaml` 的开关，如 `{"D5b_ela": False}` |
| `forensic_thresholds` | 临时覆盖阈值（测试/调参用） |
| `forensic_evidence_dir` | 证据图输出目录，默认 `output/forensic`（已被 `.gitignore` 忽略） |
| `forensic_evidence` | 设为 `False` 不生成证据图 |
| `capture_source` | 图像来源声明：`"photo"` 强制按翻拍照片降权；`"screenshot"` 强制按屏幕截图降权；`"file"`/`"synthetic"` 明确按原始文件处理（不降权）；不设时按 EXIF 相机标记推断 |
| `payment_template` | D5e 参考模板：图片路径或 PIL Image |
| `payment_rois` | D5e 区域：`{"amount": [x1,y1,x2,y2], "merchant": [...]}`，归一化到 0–1 |

## 2. 规则、权重与配置

所有开关/权重/阈值外置在 `qrguard/forensic_config.yaml`，每个取证项可单独 `true/false`：

| 分支 | 开关 | rule_id | 权重 | 含义 |
| --- | --- | --- | --- | --- |
| D5a | `D5a_multi_code` | `MULTI_CODE_DIFFERENT_DOMAIN` | 60 | 同图多个 URL 码指向不同注册域 → 直接高危线 |
| D5a | `D5a_overlap` | `MULTI_CODE_OVERLAP` | 60 | 解码位置框相交/叠贴 → 直接高危线 |
| D5b | `D5b_outer_contour` | `STICKER_OUTER_CONTOUR` | 25 | 码外同距平行第二轮廓 |
| D5b | `D5b_tone_step` | `STICKER_TONE_STEP` | 20 | 边距与外部背景亮度/通道/色温台阶 |
| D5b | `D5b_ela` | `STICKER_ELA_RECTANGLE` | 20 | JPEG 重存误差沿码外矩形集中 |
| D5c | `D5c_logo_ec` | `LOGO_OCCLUSION_DETECTED` | 0 | 中心遮挡面积与所需纠错级别（信息标记） |
| D5c | `D5c_logo_ec` | `LOGO_EC_INCONSISTENT` | 45 | 遮挡占比超过声明级别近似容量却仍可解码 |
| D5d | `D5d_structure` | `QR_VERSION_CAPACITY_MISMATCH` | 30 | 版本/符号结构或版本/文本容量矛盾 |
| D5e | `D5e_payment_template` | `PAYMENT_AMOUNT_REGION_CHANGED` | 20 | 金额区与参考模板像素差异（研究型） |
| D5e | `D5e_payment_template` | `PAYMENT_MERCHANT_REGION_CHANGED` | 25 | 商户名区与参考模板像素差异（研究型） |

### 已作废的规则（2026-12-30 队长决定）

以下三条**画面比例类**规则已作废，相关代码、开关、权重与阈值全部移除：

| 原开关 | 原 rule_id | 原权重 | 作废理由 |
| --- | --- | --- | --- |
| `D5b_quad_geometry` | `QR_QUAD_IRREGULAR` | 10 | 看的是四边形角度偏离与边长比例（画面比例） |
| `D5d_structure` | `STRUCTURE_FINDER_INVALID` | 20 | 看的是定位图案 7×7 / 1:1:3:1:1（画面比例） |
| `D5d_structure` | `QUIET_ZONE_MISSING` | 10 | 看的是静区模块数与浅色占比（画面比例） |

理由：真实用法是"别人随手截一张图发过来让我扫"。截图/转发/裁边必然让画面比例走形，
这类判断在主场景里只会稳定制造误报，却几乎不可能指向真实攻击。
保留的是两类判断：**"有没有被做手脚"**（贴纸轮廓、亮度台阶、ELA、logo 遮挡），
以及**与画面无关的逻辑矛盾**（声明版本号装不下当前文本）。

`qrguard/tests/test_forensic.py` 的 `test_ratio_based_rules_are_retired` 锁住了这三条
不再产出 finding，防止以后被重新加回来。

权重由 P7 统一收编前暂时写在本模块配置；D5a 的 60 是按契约阈值 `high ≥ 60` 设定的
一票到高危权重。D5b 多个线索叠加才容易达到高危：例如彩色底上的白色贴纸图（PNG）通常
命中轮廓+台阶=45（suspicious），再叠加 ELA 20 才到 high。

D5a 是图片级结论。按现有入口逐码调用 `detect` 时，只在主码（`codes[0]` 的文本等于
`parsed["raw"]`）那次调用输出，避免两个码各记一次分；单码图无影响。

## 3. 证据图

每个命中 finding 都会把框画到原图并保存 PNG（默认 `output/forensic/<图片名>_<规则>.png`），
`evidence_image` 给出路径，`evidence` 末尾也带 `证据图: ...`。ELA 的证据图是放大后的
重压缩误差图，蓝框=码框、红框=检出的 ELA 矩形。写图失败不会中断检测，也不会伪称有图。

## 4. 准确率边界（重要）

### D5a 一图多码 / 重叠
- 结论来自解码文本与 position，最可靠。不同域按 `parse.registered_domain`（IP 为其本身）
  比较，同一注册域的不同子域/路径不按“不同域”处罚；同文本且几乎完全重合的位置框视为
  解码器重复命中而忽略。
- 局限：被覆盖到完全无法解码的码不会出现在 `codes` 中，本模块拿不到位置，无法凭空发现；
  这属于 B 解码层召回边界。只有两个码都可解码且位置框相交才命中 OVERLAP。

### D5b 贴纸覆盖（图像线索，不作定性）
- 第二轮廓：在各边中部沿外法线搜索“中位亮度跳变强且覆盖整条边”的同距离平行强边，
  至少 3 边同距才输出。**印刷在彩色底上的普通二维码（无贴纸）也会命中**，这是外观线索，
  不能单独说明恶意。
- 亮度/色温台阶：依赖上一步轮廓距离，比较贴纸边距带与外部背景的平均 RGB 亮度、通道差、
  `R-B` 粗细色温差，命中 ≥2 边才输出。
- ELA：只对 JPEG 原图运行，重存 quality=90 后看码外是否存在高误差矩形边。PNG 无压缩历史，
  不做 ELA 也不输出该项。正常只压缩过一次、但码正好压在强边缘的 JPEG 也可能有边缘误差；
  合成样本只能证明算法对典型拼接有效，不能代表真实反欺诈准确率。
- 照片边界：有相机 EXIF（Make/Model/Lens/GPS 等）或 `capture_source="photo"` 时，
  D5b/D5c/D5d/D5e 的像素规则权重全部置 0、理由加“翻拍照片仅提示，不下结论”。
  局限：EXIF 被社交软件剥离的翻拍照片可能被当成普通图处理，此时线索仍只是低权重线索。
- 截图边界（2026-12-30 队长增补）：真实用法是"别人随手截一张图发过来让我扫"，
  这类图的像素已被缩放与压缩，码元边缘不再可靠。`capture_source="screenshot"` 时，
  同样把 D5b/D5c/D5d/D5e 的像素规则降为仅提示（理由前缀"屏幕截图仅提示，不下结论"）。
  只认调用方声明的来源，**不自动猜测画质**——猜不准就不下结论，而不是给一个可能被
  误读的分数；需要时用 CLI 的 `--capture-source screenshot` 显式声明。
  D5a 是解码内容层面的结论，任何来源下都不降权。
- 若要求零误报，可在配置关闭 `D5b_outer_contour` / `D5b_tone_step` / `D5b_ela`。

### D5c logo 遮挡与纠错级别
- 只整流标准 QR（Micro QR 不支持），取码符号中心 62% 区域，用与黑白码元聚类中心 RGB
  距离较远的像素建掩膜，再做半径 1 的形态学开运算去掉模块抗锯齿细边，统计紧凑色块面积。
- 能测的是**非码元颜色/中间灰度的色块**（常见彩色 logo、灰色贴图）。纯黑/纯白 logo 若与
  码元同色可能漏检；背景本身是渐变/强纹理也会影响聚类。占比是像素面积近似，不是
  Reed–Solomon 码字级精确损坏率；纠错容量 7/15/25/30% 是标称近似值。
- “遮挡 > 声明容量却仍能解码”有 2 个百分点测量余量，避免边界抖动；命中只说明
  “疑似二次合成/声明级别与实际不符”，不等于恶意。正常 H 级码配中等 logo 只输出 0 分信息标记。
- 元数据探针失败或注入版本/级别异常时落 UNVERIFIABLE 或按注入值计算。

### D5d 版本/数据量矛盾
- 以 zxing 读到的版本推出模块数 17+4×version。
- 版本/数据量：若声明版本对应数据码字能装下的**保守下界**都超过可用位，才判矛盾
  （数字按 10bit/3字符、字母数字按 11bit/2字符、其余≥8bit/字符，忽略分段头开销）。
  这是为了不误杀 numeric/alphanumeric 模式；它只证伪“绝不可能”，不证明一定原样生成。
- 该结论与画面无关（纯逻辑推演），所以不受来源降权影响。
- 原定位图案 7×7 与静区采样检查已作废，见上文「已作废的规则」。

### D5e 支付码篡改（研究型，最后做）
- 仅当 `parsed["payment_app"]` 非空才运行；必须有调用方提供的参考模板与 ROI 归一化坐标。
  未提供模板/ROI 时输出 UNVERIFIABLE（查不了≠安全），不输出“安全”。
- 有模板时先把当前图按同宽高比缩放到模板尺寸，分别计算金额区、商户名区灰度平均绝对差
  与变化像素占比，超阈值输出研究型线索。**合法金额变化也可能命中**，且模板需同版式、
  同分辨率/同裁剪，故权重只有 20/25，绝不应当作篡改定论。仓库不内置任何真实支付模板。

## 5. 验证与已知环境说明

在仓库根目录（Python 3.14.3 venv，依赖版本同 requirements.txt）：

```powershell
python -W ignore::ResourceWarning -m qrguard.tests.test_forensic
```

21 项用例全部通过：干净样本零误报、D5a 不同域/同域/相交/只报一次、D5b 轮廓/台阶/
JPEG ELA/照片降权/开关、D5c logo 面积与级别不一致、D5d 静区已作废/旋转/版本容量/
缺图缺位置 UNVERIFIABLE、D5e 无模板与 ROI 命中。测试生成的临时文件放在已忽略的
`output/` 下并在 tearDown 清理，不提交进仓库。

现有其他模块测试的独立观察（非本次改动引入）：`test_page_*` 与 `test_rule_maintenance`
通过；`test_static_rules` 在未设置 UTF-8 控制台时会因打印 ✅ 触发 GBK
`UnicodeEncodeError`（33/33 用例本身全 PASS）；`test_net_rules` 在本机受限沙箱下
`tempfile.mkdtemp` 创建目录不可写而报 PermissionError。均未改动他人文件去“修”。
