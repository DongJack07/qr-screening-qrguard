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
4. 建环境装依赖（PowerShell，在项目目录里）：
   py -3.13 -m venv venv
   .\venv\Scripts\Activate.ps1
   python -m pip install --only-binary=:all: -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
5. 验收：python -c "import zxingcpp,PIL,yaml,qrcode; print('环境OK')"
   输出 环境OK 即合格。
6. 常见报错：
   - 提示符没有 (venv) 就敲 python -> 用错解释器，先激活；
   - 激活报"禁止运行脚本" -> Set-ExecutionPolicy -Scope CurrentUser RemoteSigned 后重试；
   - 不要装 opencv-python、pyzbar，本项目用 zxing-cpp。

## 跑起来

    python -m qrguard scan samples\normal.png

骨架阶段会提示卡在哪一层、该找谁；各层实现后即为全链路。
