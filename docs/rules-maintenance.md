# P3 URL 静态检测与规则库维护说明

> 对应开发指南表 **P3（D1 静态：URL 纯文本特征规则）**，并覆盖开发指南表里未必单列、但本阶段必须一起交付的 **规则库维护**。
> 规则文件主人：C；测试与维护说明由 C 配套维护。

## 0. 先把两件事分清楚

P3 和规则库维护共用 `rules.yaml` 与 `rule_id`，但有各自独立的交付标准：

| 维度 | P3 URL 静态检测 | 规则库维护 |
|---|---|---|
| 核心问题 | 给定一个 URL，能不能稳定、合理地检出风险线索？ | 规则能不能安全地增、删、改、停用、回滚，并且不会悄悄失效？ |
| 主要产物 | `qrguard/detect/static.py` 的 `detect(parsed, context)` | `qrguard/rules/rules.yaml` 的规范、版本、清单/阈值组织、用例追溯与维护自检 |
| 关键要求 | 纯文本离线；每条规则独立命中/给分/给理由；不用巨型正则；`@` 后取真实主机；输出符合接口契约 | ID 唯一、正则有效、清单去重与转义、权重/理由可追溯、`enabled` 下线不影响测试基线、每条启用规则有用例覆盖、坏配置落 `UNVERIFIABLE` |
| 验证方式 | `test_static_rules.py`（P3 行为回归 + 契约边界） | `test_rule_maintenance.py`（静态审查 + 6 组维护操作动态演练） |
| 不做什么 | 不联网、不抓页面、不做图像取证、不汇总总分、不做一票否决 | 不改 `docs/interfaces.md` 契约字段、不把业务判断写进 Python 的 `if rule_id` 分支、不擅自调 P7 阈值 |

**重合点**：两者都以 `rules.yaml` 为唯一规则源，都要求每条规则能通过 `rule_id` 追溯理由、权重和测试样本。
**不重合点**：P3 修“检出逻辑/边界对不对”，改的是检测引擎与规则语义；规则库维护修“配置全生命周期可不可控”，改的是清单、阈值、启停状态、权重文案、版本和审查流程。

---

## 1. 仓库规则与协作边界（必须遵守）

1. **文件认领**（`README.md`）：
   - C 负责 `qrguard/detect/static.py` 与 `qrguard/rules/rules.yaml`；
   - `parse.py` 归 B，`decode.py` 归 B，`score.py` / `__main__.py` / `docs/interfaces.md` 归队长 A。C 不直接改这些文件。
2. **分支纪律**：每人一个分支，只有队长合 `main`，合并前本人必须能讲清自己的代码。本次工作在 C 分支 `c-p3-rules` 进行，不直接在 `main` 开发、不自行合并或推送。
3. **接口契约**（`docs/interfaces.md` 第 3 节）：
   - 签名：`detect(parsed: dict, context: dict) -> list[dict]`；
   - 单条 finding 固定五个键：`module / rule_id / weight / reason / evidence`；
   - `module` 固定 `"static"`；`weight` 和 `reason` 必须实时来自 `rules.yaml`，不在代码里写死；
   - 查不了 ≠ 安全：规则库加载失败或单条规则配置异常时，返回 `rule_id: "UNVERIFIABLE"`、`weight: 0` 的 finding，不静默跳过、不让坏规则把别的健康规则拖垮。
4. **跨模块解耦**：契约基础字段是 `kind/raw/scheme/host/registered_domain/path/query`；B 额外提供了 `port`。P3 的非标端口优先用 `parsed["port"]`，缺失时从 `raw` 的 authority 段兜底解析，避免强绑 B 的扩展字段。

---

## 2. P3：检测范围、语义与边界

### 2.1 基础行为

- 只处理 `parsed["kind"] == "url"`；`wifi / tel / sms / vcard / text / unknown` 一律返回 `[]`。
- 纯 Python 文本/正则计算，**零网络请求**，可用假数据独立开发，不等待 P1/P2 或网络模块。
- 每条启用规则在循环里独立求值，命中一条就产出一条 finding；同一条规则的 `weight` 不因为关键词重复出现而刷多次分，不同规则之间绝不互斥吞并。
- `context` 可为 `None` 或包含 `final_url` 等键；P3 是 URL 原文静态检测，不越界消费 P4 落地后的 `final_url`（那是 P4/P5 的职责）。
- 正常命中必须有非空 `evidence`（命中的主机片段、关键词、端口或编码片段等），便于报告向用户解释“为什么”。
- `score` 累加、等级阈值与一票否决由 P7（A）处理；P3 只如实给权重，不自行截断总分。

### 2.2 `@` 陷阱与真实主机

`parse_payload` 已按浏览器语义取 authority 中最后一个 `@` 之后的部分作为 `host`。P3 配套约定：

- **主机身份类规则**（`IP_LITERAL`、`SHORT_LINK`、`CHEAP_TLD`、`MULTI_SUBDOMAIN` 等）的 `field` 写 `host`；例外是 `PUNYCODE_IDN` 查 `raw` 的 authority 段（兼容上游 parse 将 `xn--` 转成 Unicode `host` 的实现，同时用正则限定只在 authority 内匹配）。
  - 例：`http://45.32.1.7@safe.example.com/` 的 `host` 是 `safe.example.com`，只报 `AT_TRAP`，不误报 IP 直连；
  - 例：`http://bank.example@45.32.1.7/verify` 的 `host` 是 `45.32.1.7`，`AT_TRAP` 与 `IP_LITERAL` 同时独立命中。
- **AT_TRAP 自身**是 `raw` 上的独立正则 `^[a-z][a-z0-9+.-]*://[^/\\?#@]*@`：只认 authority 段内的 `@`，不会把 `?email=a@b.com` 里的邮箱 `@` 当陷阱，也不会把 userinfo 里的 `:9999` 当目标端口。

### 2.3 当前 12 条规则清单

加粗编号为最初开发骨架点名的 8 类核心静态特征；其余 4 条是在不冲突前提下补充的仿冒/混淆线索。

| rule_id | 来源 | 类型（`field` / `check`） | 权重 | 说明 |
|---|---|---|---|---|
| `IP_LITERAL` | 骨架核心 | regex (`host`) | 25 | 真实主机为 IPv4 字面量，IP 直连无域名 |
| `IP_BRAND_PREFIX` | 补充 | regex (`host`) | 25 | 品牌/域名前缀拼在 IP 前伪装 |
| `PUNYCODE_IDN` | 补充 | regex (`raw` authority 段) | 25 | authority 含 `xn--` 标签；查原文可同时兼容上游把 host 转成 Unicode 的情况，且不误扫 query |
| `MULTI_SUBDOMAIN` | 补充 | check (`domain_labels_gt`) | 15 | 非 IP 域名标签数超过阈值（默认 3） |
| `SHORT_LINK` | 骨架核心 | regex (`host`) | 30 | 命中公开短链服务域名清单 |
| `CHEAP_TLD` | 骨架核心 | regex (`host`) | 20 | 命中廉价/历史滥用率较高的 TLD 清单（只加权，不定性） |
| `SENSITIVE_KEYWORD` | 骨架核心 | regex (`raw`) | 15 | URL 含登录、验证、退款、bank 等诱导词（只加权，不定性） |
| `AT_TRAP` | 骨架核心 | regex (`raw`) | 30 | authority 段存在 userinfo `@` |
| `NONSTANDARD_PORT` | 骨架核心 | check (`port_not_in`) | 20 | 端口不在常规端口表内（默认 80/443/8080/8443） |
| `OVERLONG_URL` | 骨架核心 | check (`length_gt`) | 15 | `raw` 长度严格大于 `max_url_length`（默认 2048） |
| `EXCESSIVE_ENCODING` | 骨架核心 | check (`encoding_ratio_gte`) | 20 | 编码字符占比（`%XX` 三元组数 × 3 / URL 长度）≥ `encoding_ratio`（默认 0.25） |
| `MULTI_ENCODING` | 骨架核心 | regex (`raw`) | 20 | 含二次编码 `%25XX`（如 `%252e`） |

注意：
- `.me`、`.ru`、`.app` 等广义后缀以及 `login` 等常见词可能在正规网站出现，所以权重保持中等偏低，并结合其他规则累加；维护时应重点看良性样本误报情况。
- `IP_LITERAL` 与 `MULTI_SUBDOMAIN` 不互相吞并：`bank-login.45.32.1.7` 不是纯 IP，因此同时命中品牌前缀拼 IP、多级标签和敏感词，符合“独立命中”要求。

---

## 3. 规则库维护：目录、格式与通用能力

### 3.1 文件分工

| 文件 | 归属 | 维护职责 |
|---|---|---|
| `qrguard/rules/rules.yaml` | C（P3） | 唯一规则源：`version`、`rules`、`lists`、`thresholds` |
| `qrguard/detect/static.py` | C（P3） | 通用加载、清单占位展开、正则/通用 check 执行、异常兜底；**不写具体 rule_id 分支** |
| `qrguard/tests/static_cases.yaml` | C 配套测试 | 行为回归样本：`text / expect / level_hint / note` |
| `qrguard/tests/test_static_rules.py` | C 配套测试 | **只管 P3 行为与契约边界**：严格比对命中集合（多报也算失败） |
| `qrguard/tests/test_rule_maintenance.py` | C 配套维护 | **只管规则库维护健康度**：schema 审查、覆盖追溯、启停/调参/容错演练 |

### 3.2 规则字段规范

`rules.yaml` 顶层：

- `version`：正整数。任何改变检出行为的修改（pattern/check/weight/lists/thresholds）都应递增，便于 PR 评审与回滚追踪。
- `rules`：规则列表。正常规则必须包含：
  - `id`：大写蛇形命名（如 `IP_LITERAL`），全库唯一，禁止占用保留字 `UNVERIFIABLE`；
  - `type`：`regex` 或 `check`；
  - `field`：`raw / host / path / port`（`port` 仅作配置标识，实际值由端口检查器统一解析）；
  - `weight`：正数；`weight=0` 只留给 `UNVERIFIABLE` 不可用项；
  - `reason`：面向用户的中文短理由，非空；
  - `tags`：非空分类标签列表，便于按类别统计误报/漏报；
  - `enabled`：布尔值 `true` / `false`；
  - `regex` 规则另需非空 `pattern`；正则不能匹配空字符串（否则会对所有非空 URL 无差别加分）。
- `lists`：三个非空且去重的字符串列表（忽略大小写与首尾空格检查重复）：
  - `short_domains` → 占位符 `<SHORT_DOMAINS>`；
  - `risky_tlds` → 占位符 `<RISKY_TLDS>`；
  - `sensitive_words` → 占位符 `<SENSITIVE_WORDS>`。
- `thresholds`：集中存放数值和端口列表，供 `check` 规则通过 `threshold` 或 `list` 键名引用。

列表展开时由代码统一 `re.escape`（因此清单里出现 `+`、`.` 等正则符号不会被当成语法），并按长度降序拼接避免短词截胡。若运行期某清单被临时置空，对应正则使用永不命中的安全组 `(?!)`，不会抛异常或误命中（维护自检脚本仍会把空清单判为不规范配置，提醒发布前修正）。

### 3.3 通用 `check` 类型（新增规则无需改 Python）

| `check` | 必填配置 | 判断逻辑 | 典型 `field` |
|---|---|---|---|
| `port_not_in` | `list: standard_ports` | 有效端口不在指定端口列表中；无有效端口不命中 | `port` |
| `domain_labels_gt` | `threshold: max_subdomain_labels` | 非 IP 域名点分标签数严格大于阈值 | `host` |
| `length_gt` | `threshold: max_url_length` | 指定文本字段长度严格大于阈值 | `raw` |
| `encoding_ratio_gte` | `threshold: encoding_ratio` | `%XX` 三元组数 × 3 / 文本长度 ≥ 阈值 | `raw` |

若新增语义超出现有 4 种通用检查器，优先拆成正则或组合现有规则；确实必须新增检查器时，只能按**新的通用 check 类型**扩展 `_check_hit`，并在维护自检的 `_ALLOWED_CHECK_LISTS` 中登记和补演练，严禁写 `if rule["id"] == "NEW_RULE"`。

---

## 4. 常见维护操作 SOP

### 4.1 新增一条 regex 规则

1. 在 `rules.yaml` 的 `rules` 下添加完整字段，确认 `id` 不重复、`field` 选对（查主机身份用 `host` 防 `@` 前缀欺骗）。
2. 在 `static_cases.yaml` 增加至少 1 条 `expect` 包含该 `id` 的正向用例，并增加/确认良性样本不会被它误伤。
3. 递增顶层 `version`。
4. 依次运行第 5 节两条测试命令；`test_rule_maintenance.py` 会拦住“启用但零用例覆盖”“正则能匹配空串”“ID 重复”等问题。

### 4.2 修改短链、TLD 或敏感词清单

只改 `lists` 并递增 `version`，不改 Python。同时在 `static_cases.yaml` 为新增项补 1 条命中样本；如果新词容易误伤正规站（如品牌通用词），必须补对应的 `level_hint: benign` 防误报样本并跑通严格比对。

### 4.3 调整权重、理由或阈值

- 只改 YAML 中对应 `weight` / `reason` / `thresholds` 并递增 `version`；P3 加载 YAML 后按文件修改时间自动刷新缓存，不用重启进程。
- 修改权重前评估对 P7 总分的影响（例如从 suspicious 推入 high）；改完用 `test_rule_maintenance.py` 的“权重/理由同步”逻辑和全量回归确认。

### 4.4 临时下线与重新启用规则

- 下线只把 `enabled` 改为 `false`（保留规则和注释说明原因），**不需要删改测试用例**：
  - 运行时完全跳过该规则；
  - `test_static_rules.py` 自动从用例原始 `expect` 中扣除已停用规则，同时仍严格禁止它多报；
  - `test_rule_maintenance.py` 对停用规则豁免正向覆盖要求，并动态验证 `enabled=false` 确实不产 finding。
- 重新启用时把 `enabled` 改回 `true`，原有用例自动恢复要求，递增 `version` 并跑两套测试。

### 4.5 回滚

规则库是纯声明式 YAML，回滚时只恢复 `rules.yaml`（必要时连同 C 的测试说明）到上一版本，不要 `git reset --hard` 或顺手回滚工作区里 B/D/E/F 的未提交文件。回滚后同样要跑两套自检。

---

## 5. 交付前自检（两套都要跑）

在仓库根目录（`Desktop\ProgramCyb\qrguard`）执行：

```bash
# 1) P3 检测本身：33 条行为样本严格比对 + 契约边界/禁网检查
python -m qrguard.tests.test_static_rules

# 2) 规则库维护：静态审查 + 6 组维护动态演练（不修改磁盘 YAML）
python -m qrguard.tests.test_rule_maintenance
```

当前预期结果：

- 第一条输出 `通过 33/33` 和 `P3 行为测试全部通过 ✅`；
- 第二条输出 `静态审查全部通过` 及 `动态演练 6/6`。

也可以使用虚拟环境解释器 `./venv/Scripts/python.exe -m ...` 运行，两条脚本都不依赖 `pytest`。

### 6. 合并前本人讲解代码的提纲（对应仓库规矩 3）

向队长讲解时按这条线即可：

1. `rules.yaml` 三层结构（规则条目、lists、thresholds）与 `version`；
2. `_load_rules` 懒加载 + mtime 缓存刷新 + `_materialize` 清单转义展开；
3. `detect` 主循环：`kind` 过滤、`enabled` 过滤、regex / check 两条通用路径、每条独立产出 finding；
4. `AT_TRAP` 用 authority 正则、`IP_LITERAL` 等用 `host` 字段如何配合解决 `@` 陷阱；
5. 异常隔离与 `UNVERIFIABLE`：坏正则/坏 check 如何只影响自己，`weight=0` 不污染评分；
6. 两套测试分别证明什么：P3 检出正确性 vs 规则库长期维护不腐化。
