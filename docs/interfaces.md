# qrguard 接口契约（全队唯一标准）

> 本文件是全队并行的前提。**改接口必须队长审**，任何人不许私改字段名。
> 各模块开发时，上游还没写完就用本文的示例 JSON 当假数据，不要等。

## 1. decode 输出（B 负责，P1）

`decode_image(image_path) -> dict`

```json
{
  "image": "samples/normal.png",
  "codes": [
    {
      "text": "https://www.example.com/index.html",
      "position": [[10, 10], [210, 10], [210, 210], [10, 210]]
    }
  ]
}
```

- 解码失败：`"codes": []`，不抛异常给上层。
- 一图多码：全部返回，不许只取第一个。
- `position` 是码的四角像素坐标，P6 图像取证要用，必须给。

## 2. parse 输出（B 负责，P2）

`parse_payload(text) -> dict`，对 decode 出的每条 text 各调一次。

```json
{
  "kind": "url",
  "raw": "http://www.bank.com@evil.cn/verify",
  "scheme": "http",
  "host": "evil.cn",
  "registered_domain": "evil.cn",
  "path": "/verify",
  "query": {}
}
```

- `kind` 取值：`url | wifi | tel | sms | vcard | text | unknown`。
- `host` 必须是真实主机：`@` 陷阱取 `@` 之后的部分。
- 非 URL 类型没有的字段填 `null`，不许省略字段。
- 认不出的 scheme：`kind: "unknown"`，不猜。

## 3. detect 输出（C/D/E/F 负责，P3–P6）

四个检测模块统一签名：`detect(parsed: dict, context: dict) -> list[dict]`

- `parsed`：第 2 节的 parse 输出。
- `context`：共享上下文，含 `image_path`、`codes`（decode 原始输出）、`final_url`（net 模块拿到的落地地址，page 模块用）。
  - net 相关的可选扩展键（不改契约字段）：`proxy_url`（单个 http 代理）、
    `proxy_urls`（候选代理列表，按序故障切换，只在候选之间换，绝不回落本机直连）、
    `net_step_timeout`、`net_time_budget`、`net_isolated_env`、`dns_records`、`net_openphish` 等，
    完整清单见 `qrguard/detect/net.py` 文件头注释。
- 返回 findings 列表，每条：

```json
{
  "module": "static",
  "rule_id": "IP_LITERAL",
  "weight": 25,
  "reason": "IP 直连，无域名",
  "evidence": "45.32.1.7"
}
```

- `module` 取值：`static | net | page | forensic`。
- **查不了 ≠ 安全**：网络失败、页面抓不到时返回 `rule_id: "UNVERIFIABLE"`、`weight: 0`，不许静默当没事。
- **2026-12-30 增补（队长授权）**：UNVERIFIABLE 允许携带可选键 `not_applicable: true`，
  表示该维度按安全策略/内容形态**不适用**（如严格模式禁止本机 DNS 解析、非 http 内容
  没有落地页可查），与"查了没结论"区分。P7 据此判定：不适用不参与 unknown 判定，
  报告里单独列在"[不适用]"分区。其余 finding 的键集仍严格限定为五键。
- `weight` 从 rules.yaml 读（static），其余模块可先写常量，P7 统一收编。

## 4. score 输出（A 负责，P7）

`score(findings: list) -> dict`

```json
{
  "score": 82,
  "level": "high",
  "veto": "BLACKLIST_HIT",
  "reasons": [
    {"rule_id": "SHORT_LINK", "module": "static", "weight": 30,
     "reason": "短链，跳转到未知域名", "evidence": "bit.ly/3xY9k2p"}
  ],
  "unverifiable": [
    {"module": "net", "rule_id": "UNVERIFIABLE", "weight": 0,
     "reason": "严格模式零出站", "evidence": "channel"}
  ]
}
```

- `level` 取值：`safe(0–24) | suspicious(25–59) | high(60+) | unknown`。
- 一票否决项命中时直接 `high`，score 拉到 100。否决清单在 `qrguard/score_config.yaml` 的 `veto`。
- 每条 reason 必须能对回某条 finding，不许凭空生成。
- **2026-12-30 加字段（队长已批准，群里已说）**：`veto`（命中的否决规则 id，未命中为 null）；
  `unverifiable`（UNVERIFIABLE 明细列表，不计分但要展示）；reasons 条目的 `module`/`evidence`。
- **2026-12-30 再加（队长批准）**：
  - `score(findings, context=None)` 增加可选 `context` 参数，形如 `{"parsed": [parse 输出, ...]}`，
    用于可信名单与"该维度不适用"判定；**不传时行为与原契约一致**（查不了 → unknown）。
  - 输出新增 `trusted`（是否命中可信名单）、reasons 条目的 `exempt`（是否被可信豁免）、
    unverifiable 条目的 `applicable`（false = 该维度对本次内容不适用，而非"查不了"）。
  - 输出新增 `verified`（bool）：所有"适用"的检查是否都完成了。
    `level=safe` + `verified=false` 的含义是"按已完成的检查没发现风险"，
    **不等于**"已全面核实安全"；报告会在标题标注"未完整核实"并给出复查建议。
  - 可信名单命中时：弱信号（< `trusted_min_weight`）不计分但保留可追溯；强信号与否决项照常生效。
- **unknown 语义**：score=0 且存在 UNVERIFIABLE 时 level=unknown（查不了 ≠ 安全）；
  score=0 且无 UNVERIFIABLE 才是 safe。
- page 模块的 weight=0 特征标记由 P7 按 `score_config.yaml` 的 `page_weights` 收编分值。

## 5. 全队规矩

1. 一个文件一个主人，见 README 的认领表。
2. 每人一个 git 分支，只有队长能合 main。
3. 字段要加可以，要改名/删字段必须先在群里说，队长点头才动。
