# P4 工作日志 — 网络取证模块（D2 跳转链 + D3 域名与证书）

- 日期：2026-12-28
- 负责人：D（P4）
- 目标分支：`p4-net-D`（基于最新 `origin/main` 快进提交，不直接修改 `main`）
- 认领边界：仅新增/修改 P4 自身文件，未改动 `docs/interfaces.md` 及 B/C/E/F/A 的任何现有文件，`requirements.txt` 未纳入提交（与 `origin/main` 保持一致）。

## 一、交付文件清单

1. `qrguard/detect/net.py`：实现 `detect(parsed, context) -> list[dict]`，替代原 `NotImplementedError` 骨架。
2. `qrguard/tests/test_net_rules.py`：P4 专属离线 mock 测试（32 个用例，全程禁真实联网）。
3. `deploy/p4-net/Dockerfile`：P4 隔离镜像（Python 3.13-slim，非 root uid 10001，默认开启隔离与容器身份核验开关）。
4. `deploy/p4-net/p4_entry.py`：容器内独立入口（`decode -> parse -> static + net`），支持直接传 URL 或容器内二维码图片路径，绕开会卡在 E/F 骨架的总入口 `__main__.py`。
5. `deploy/p4-net/run_docker.ps1` / `deploy/p4-net/run_docker.sh`：一键构建与加固运行脚本（Windows 脚本为纯 ASCII）。
6. `docs/p4-worklog.md`：本工作日志。

## 二、功能实现（对应总体骨架 D2 + D3）

### D2 跳转链（联网只读）
- 手写 HTTP/1.1 请求，`http.client` 仅解析响应头，绝不自动跟跳（等价 `allow_redirects=False`）。
- 手动逐跳最多跟随 5 次 `Location`（301/302/303/307/308），相对路径用 `urljoin` 拼接。
- 只跟 `http/https`，拒绝 `file://`、`ftp://` 等协议；禁止 HTTPS 降级跳明文 HTTP（`HTTPS_TO_HTTP_DOWNGRADE`，weight 30，拒跳且不向明文目标发包）。
- 产出 `REDIRECT_CHAIN`（10 起每跳 +5 封顶 25）、`CROSS_DOMAIN_REDIRECT`（20，按注册域比较）、`REDIRECT_LIMIT_EXCEEDED`（25）。
- 2026-12-30 队长授权修正 `REDIRECT_CHAIN` 口径：**同注册域内的跳转（http→https、www↔裸域、登录服务分发到 api 子域）不算跳转链信号**，
  只在"出现跨域跳"或"站内连跳超过 2 次"时才产出，权重按跨域跳数计。旧口径只要有 1 跳就计 10 分，
  把超星学习通登录码（`passport2.chaoxing.com` → `passport2-api.chaoxing.com`）这类正常码推成了可疑。
  跨域风险仍由 `CROSS_DOMAIN_REDIRECT` 独立判定，两条规则不再重复计分。
- `context["final_url"]`：正常落地写最终 URL；超 5 跳未落地写 `None`；中途失败写最后确认可达的地址；降级拦截停在最后确认的 https 地址。
- 落地 URL 复跑 `static.detect`（D1），按 `(rule_id, evidence)` 扣除原 URL 已有命中防止重复计分；落地为 IP 额外产 `REDIRECT_TO_IP`(25)。

### D3 域名与证书（对原始域名与最终落地域名均检查）
- 域名年龄：whois TCP 43 解析 Creation Date，注册 < 90 天产 `DOMAIN_TOO_YOUNG`(40)；查不到日期或超时落 `UNVERIFIABLE`。
- TLS 证书：自签 `SELF_SIGNED_CERT`(35)、主体与域名不符 `HOSTNAME_MISMATCH`(35)、过期 `CERT_EXPIRED`(20)、免费 DV 线索 `FREE_DV_CERT`(10)、其余证书校验错误兜底 `CERT_VERIFY_FAILED`(25)。
- DNS 廉价云主机线索：匹配内置 `_CHEAP_HOST_CIDRS` 产 `CLOUD_HOST_IP`(10)。
- 黑名单：本地 `blocklist.txt`（可选路径覆盖）+ OpenPhish 公开 feed 本地比对（默认开启）；URLhaus、PhishTank 代码已具备但默认关闭（避免向第三方外发被检 URL / 需 API key）。命中产 `BLACKLIST_HIT`(50)。

## 三、安全访问原则落地（最高红线）

1. **timeout=3 拆四件事**：
   - 连接超时：TCP、TLS 握手、读写、whois 全部每步 `min(3s, 剩余预算)` 设置到具体 socket，禁止 `setdefaulttimeout`；DNS `getaddrinfo` 与代理域名解析均用 daemon 线程 + `join(timeout)` 强制卡超时。
   - 总预算：`_Budget` 单调时钟 deadline，默认 20s（`context["net_time_budget"]` 可调），所有步骤共用，耗尽即停并落 `UNVERIFIABLE`。
   - 零直连回落：唯一出站抽象 `_Channel`（`_ProxyChannel` HTTP CONNECT 隧道 / `_SandboxChannel` 隔离环境直连 IP）；代理失败绝不回落本机直连，https 失败绝不降级 http。
   - 零 DNS 泄露（乙定义）：`_connect_ip` 强制只连 IP 字面量；代理模式目标域名交远端代理解析；非隔离严格模式绝不解析目标域名，D3 DNS 只消费外部 `dns_records`；隔离容器边界内允许做带硬超时的解析。
2. **allow_redirects=False 手动最多 5 跳**：见上文 D2。
3. **不执行 JS、不提交表单、不带 Cookie**：只发 `HEAD`（405/501 补一次不读响应体的只读 `GET`）；请求头固定 `Host/User-Agent/Accept/Connection: close`，无 `Cookie/Referer/Authorization`；不读 HTML 不跑脚本；目标站绝不发 POST。
4. **证书错误当数据不当失败**：严格握手捕获 `SSLCertVerificationError` 记录 `verify_code/verify_message` 后，经同一安全通道用不校验上下文继续只读跟跳，不产 network 类 `UNVERIFIABLE`，也不中断跳转链。
5. **高风险样本放 docker / 云服务器，不在本机**：
   - 默认严格模式（无代理且未声明隔离）零出站，全部落 `UNVERIFIABLE(weight=0)`。
   - `QRGUARD_ISOLATED_ENV=1`（或 `context["net_isolated_env"]=True`）声明隔离环境；`QRGUARD_REQUIRE_CONTAINER=1`（镜像默认开启）核验 `/.dockerenv` 等容器特征，宿主机误跑隔离入口也拒绝直连。
   - 容器运行脚本封装非 root、`--cap-drop=ALL`、`no-new-privileges`、`--read-only`、`/tmp` noexec 内存盘、PID/内存/CPU 限额、样本目录只读挂载、`--rm` 用完即毁。

## 四、审查修复记录（自查 8 项）

1. 代理域名 `getaddrinfo` 原先未受 timeout 约束 → 改为带超时的封装解析。
2. OpenPhish 原先不检查 HTTP 状态码，错误页会被当 feed 静默放行 → 非 2xx 抛错并落 `UNVERIFIABLE`。
3. URLhaus 限流（`limit_reached`）/ PhishTank 异常 JSON 原先被静默吞掉 → 仅认可明确的命中/未命中状态，其余落 `UNVERIFIABLE`。
4. URLhaus / PhishTank 原先只查原始 URL → 改为同时查原始与最终落地 URL（去重且受预算约束）。
5. 容器入口原先默认关闭 OpenPhish → 改为默认开启（提供 `--no-openphish` 关闭项）。
6. whois 一字未收到即超时原被报成"无注册时间" → 区分"读取超时"与"查到内容但无日期"。
7. whois 无时区日期按本机时间相减有 ±8h 偏差 → 统一按 UTC 处理。
8. 代理 CONNECT 状态码改精确比对 200；Dockerfile 基础镜像对齐 `python:3.13-slim`。
9. 入口脚本在非 `/app` 布局下的 `sys.path` 引导修正，兼容仓库根直接运行（且宿主机非容器会被正确拒网）。

## 五、测试结果

- `python -m qrguard.tests.test_net_rules`：32/32 通过（全部离线 mock，基座禁用真实 socket connect 与全局默认超时）。
  - 注：32/32 为 Python 3.13 下验证结果；Python 3.14 下 `test_fetch_via_channel_rejects_non_2xx`
    会因 ssl 握手前置 `getsockopt` 检查而报错，已由 main（2d97129）改用 http 假地址修复，两个版本现均通过。
- `python -m qrguard.tests.test_static_rules`：33/33 通过（无回归）。
- `python -m qrguard.tests.test_rule_maintenance`：静态审查 + 动态演练 6/6 通过（无回归）。

## 六、未验证项与后续协调

- 开发机未安装 Docker（无 `docker` 命令），镜像尚未实机 `docker build`；需在装有 Docker 的机器或云服务器执行 `deploy/p4-net/run_docker.ps1`（或 `.sh`）首次验证。
- 本机命令行总入口 `__main__.py` 未传代理/隔离参数且会调用未实现的 P5/P6，属队长 A 的 P7 联调范围；本模块可通过 `context` 或环境变量 `QRGUARD_PROXY` / `QRGUARD_ISOLATED_ENV` 接入。
- 各 finding 的 `weight` 为模块常量 `_WEIGHTS`，待队长 A 在 P7 `score.py` 统一收编；本地黑名单文件 `qrguard/rules/blocklist.txt` 目录归 C/G，本次未擅自新建。
