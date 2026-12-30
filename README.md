# qrguard —— 二维码安检

**qr-screening-qrguard**

An introductory cybersecurity course project that decodes a QR code, analyzes the embedded link, and warns the user of potential risks before the link is opened.

把二维码截图丢给它，它告诉你这条链接安不安全、为什么。
命令行工具，无界面、无服务器、无数据库。

## 文件认领表（一个文件一个主人）

| 文件                                          | 主人           | 阶段    |
| ------------------------------------------- | ------------ | ----- |
| qrguard/decode.py                           | B            | P1    |
| qrguard/parse.py                            | B            | P2    |
| qrguard/detect/static.py + rules/rules.yaml | C            | P3    |
| qrguard/detect/net.py                       | D            | P4    |
| qrguard/detect/page.py                      | E            | P5    |
| qrguard/detect/forensic.py                  | F            | P6    |
| qrguard/score.py / report.py / __main__.py  | A（队长）        | P7/P9 |
| qrguard/score_config.yaml                   | A（队长）        | P7    |
| eval/（samples.yaml + run_eval.py）           | A（队长）        | P8    |
| docs/interfaces.md                          | A（队长，改动需队长审） | —     |

## 开发规矩

1. 接口契约在 docs/interfaces.md，改字段必须队长点头。
2. 上游没写完就用契约里的示例 JSON 当假数据，不等。
3. 每人一个分支，只有队长合 main；合并前本人讲解自己的代码。
4. 查不了 ≠ 安全：失败一律 UNVERIFIABLE / unknown。

## 组员环境配置（照抄执行）

1. 装 Python 3.13（3.10+ 均可，官网安装器，必须勾 Add python.exe to PATH）。不要用 Anaconda。
2. 装 VS Code + Python 扩展；装 Git。
3. 获取代码，统一放 桌面\ProgramCyb\qrguard：
   - 新机器：git clone https://github.com/DongJack07/qr-screening-qrguard.git "C:\Users\你的用户名\Desktop\ProgramCyb\qrguard"
   - 已按旧清单建过 venv 的：不用删文件夹，在项目目录里执行
     git init
     git remote add origin https://github.com/DongJack07/qr-screening-qrguard.git
     git fetch origin
     git checkout -b main origin/main
     （venv 已被 .gitignore 排除，不会冲突）
4. 配置你自己的 git 身份（必做，推送记录的作者信息以这里为准）：
   git config --global user.name "你的名字"
   git config --global user.email "你的邮箱"
   - 不要用别人的邮箱（尤其不要用队长的）：仓库不保存任何人的身份配置，但复用旧文件夹时
     可能继承别人机器上的本地配置，身份错了推送记录里就改不掉了；
   - 跳过这步 git 会直接拒绝提交，不会静默记错作者。
5. 建环境装依赖（PowerShell，在项目目录里）：
   py -3.13 -m venv venv
   .\venv\Scripts\Activate.ps1
   python -m pip install --only-binary=:all: -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
6. 验收：python -c "import zxingcpp,PIL,yaml,qrcode; print('环境OK')"
   输出 环境OK 即合格。
7. 常见报错：
   - 提示符没有 (venv) 就敲 python -> 用错解释器，先激活；
   - 激活报"禁止运行脚本" -> Set-ExecutionPolicy -Scope CurrentUser RemoteSigned 后重试；

## 跑起来

    python -m qrguard scan samples\normal.png

**平时最省事的用法**：把二维码图片**直接拖到桌面上的 `扫二维码.cmd`**（项目根目录也有 `scan-qr.cmd`）。
脚本会自动探测本机可用代理、跑完整联网取证、生成 HTML 报告并用浏览器打开，
终端同时打印文字报告。不开代理也能用，只是联网取证那几项会标注"未完成"。

命令行完整参数：

    python -m qrguard scan <图> [--json] [--html [--out PATH]] [--html-out PATH]
                                    [--proxy URL|auto] [--net-step-timeout SEC] [--no-openphish]
                                    [--capture-source auto|file|screenshot|photo]

- `--proxy auto`：自动探测本机**可用**代理，候选顺序 = Windows 系统代理 → 环境变量
  （`QRGUARD_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY`）→ 常见端口（10808/10809/7890/7897/1080/8888 等）。
  每个候选都实测一次 HTTP CONNECT **并真做一次 TLS 握手**（`CONNECT 200` 不代表隧道通：
  v2rayN / xray 对上游节点不可达的目标域名照样秒回 200，但隧道里零数据）；
  只留真能通数据的；多个可用时逐个故障切换。**只在候选代理之间换，绝不回落本机直连。**
- `--net-step-timeout`：单步超时秒数（默认 3，境内直连境外大站建议 8）
- `--html-out PATH`：文字报告照常打印，同时把 HTML 报告写到文件
- `--no-openphish`：关掉 OpenPhish 在线黑名单比对（该源被墙时用，避免留一条无解的"未完成"）
- `--capture-source`：声明图像来源。`screenshot`（屏幕截图）与 `photo`（手机翻拍）时，
  像素级取证结论（贴纸轮廓、亮度台阶、定位图案等）只作提示、不计分——这类图的码元边缘
  已被缩放压缩磨过，硬下结论容易误报。内容级结论（URL 规则、多码判定）不受影响。
  别人随手发来的截图，建议加 `--capture-source screenshot`。

全链路：decode → parse → static + net + page + forensic → score → report。
net 模块默认严格模式（本机零出站），联网取证需在隔离环境或配置 QRGUARD_PROXY 代理。

**启用联网取证（姿势一：走代理）**

最省事的是 `--proxy auto`，不用记端口：

```powershell
python -m qrguard scan <图> --proxy auto
```

它会把探测过程打出来，例如：

```
[proxy] 可用：http://127.0.0.1:10808
[proxy] 跳过 9 个候选（连接超时 —— 端口没有监听、被防火墙静默丢弃，或该端口不是 HTTP 代理）：127.0.0.1:10809、127.0.0.1:7890、…
```

显式指定代理（端口按你本机客户端的实际值填，Clash 类常见 7890，v2rayN 类常见 10808）：

```powershell
python -m qrguard scan <图> --proxy http://127.0.0.1:7890
```

显式指定的代理会先实测一次，不可用时立刻告警（仍按你指定的跑，不会偷偷换）：

```
[proxy] 警告：http://127.0.0.1:7890 不可用 —— 端口拒绝连接 —— 代理客户端（v2rayN / Clash 等）没启动，或端口填错；可用 --proxy auto 自动探测
```

也可以用环境变量（`--proxy` 优先）：

```powershell
# PowerShell（注意是 $env: 写法，不是 cmd 的 set）
$env:QRGUARD_PROXY="http://127.0.0.1:7890"
python -m qrguard scan <图>
```

```cmd
:: cmd
set QRGUARD_PROXY=http://127.0.0.1:7890
python -m qrguard scan <图>
```

自检：设完先跑一次，报告里不应再出现"未配置代理且未声明隔离环境"；
代理不可达时报告会直接写明原因和代理地址，例如
`代理 127.0.0.1:7890 不可达：端口拒绝连接 —— 代理客户端没启动，或端口填错`。
代理不可达时程序**零直连回落**（不会偷偷直连目标），这是安全设计。

**代理客户端活着但节点挂了**（v2rayN / Clash 最常见的坑）：进程在、端口在听、
`CONNECT` 秒回 200，但隧道里一个字节都回不来。这时报告里所有联网项会一起
TLS 握手超时。`--proxy auto` 会在开头直接点出来：

```
[proxy] 跳过 1 个候选（CONNECT 应答正常但隧道内无数据 —— 代理上游节点不可达，换个节点或更新订阅）：127.0.0.1:10808
```

解决办法在代理客户端里：**换节点或更新订阅**，qrguard 这边不用动任何东西。

**姿势二：容器隔离环境**（P4 提供的加固镜像，非 root + 只读根 + 限额，需先装 Docker）

```powershell
powershell -ExecutionPolicy Bypass -File deploy\p4-net\run_docker.ps1
```

报告格式与退出码：

    python -m qrguard scan <图>              # 终端报告，退出码 0
    python -m qrguard scan <图> --json       # JSON，退出码同上
    python -m qrguard scan <图> --html --out report.html   # 静态 HTML 写文件

退出码：0 safe / 2 suspicious / 3 high / 1 unknown（可作脚本判据）。
报告里的链接一律打码（hxxp://）呈现，无可点击链接。

**safe 有两种，报告里会分开写**：

| 报告措辞 | 含义 |
|---|---|
| 安全 —— 全部适用的检查已完成 | 所有该做的检查都做了，没发现风险 |
| 安全（未完整核实）—— 已完成的检查未发现风险特征，但还有 N 项检查未完成 | 静态层/图像层干净，但联网取证没做（离线或无代理），建议联网复查 |

`--json` 输出里有 `verified` 字段可直接判别（true = 全部适用检查已完成）。

## 评分与配置（P7/P9，A 维护）

* `qrguard/score_config.yaml`：等级阈值、一票否决清单、落地页特征权重（改权重只动这里）。
* `python -m qrguard.tests.test_score` / `test_report`：评分与报告回归。

### 可信名单（微信等官方来源不再显示 unknown）

`score_config.yaml` 里的 `trusted_domains` / `trusted_schemes` 是官方来源白名单：

- 命中可信名单 → 不再因为"联网取证没做"被判 unknown，弱信号（如 officialaccounts 里的
  `account` 碰敏感词）会被豁免并标注"已豁免"；
- **强信号与否决项不豁免**：@ 陷阱、IP 直连、黑名单命中照常计分，可信名单不会洗白恶意链接；
- 只豁免"不适用"的维度（`weixin://` 这类应用 URI 没有落地页可查）；
- 想加自己公司的官方域名，直接往 `trusted_domains` 里加一行。

## 召回率回归（P8，A 维护）

    python eval/run_eval.py                # 离线样本集，18 样本全链路核对
    python eval/run_eval.py --include-net  # 纳入需联网样本（离线跑预期失败）

报告产出在 `eval/output/`（recall_report.md / .json），按规则统计召回率。
