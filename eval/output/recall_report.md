# P8 召回率报告

- 样本总数：24（评测 22，通过 22，失败 0，联网跳过 2）
- 样本通过率：100.0%
- 联网样本：默认跳过（net/page 召回由 D/E mock 套件背书）

## 按规则召回率

| 规则 | 被期望样本数 | 命中 | 召回率 |
|---|---|---|---|
| AT_TRAP | 1 | 1 | 100% |
| CHEAP_TLD | 1 | 1 | 100% |
| EXCESSIVE_ENCODING | 1 | 1 | 100% |
| IP_BRAND_PREFIX | 1 | 1 | 100% |
| IP_LITERAL | 2 | 2 | 100% |
| LOGO_EC_INCONSISTENT | 1 | 1 | 100% |
| MULTI_CODE_DIFFERENT_DOMAIN | 1 | 1 | 100% |
| MULTI_CODE_OVERLAP | 1 | 1 | 100% |
| MULTI_ENCODING | 1 | 1 | 100% |
| MULTI_SUBDOMAIN | 1 | 1 | 100% |
| NONSTANDARD_PORT | 1 | 1 | 100% |
| OVERLONG_URL | 1 | 1 | 100% |
| PUNYCODE_IDN | 1 | 1 | 100% |
| SENSITIVE_KEYWORD | 1 | 1 | 100% |
| SHORT_LINK | 1 | 1 | 100% |

## 样本明细

| 样本 | 状态 | 分数/等级 | 命中 | 缺失 | 多余命中 |
|---|---|---|---|---|---|
| s01_benign_example | ✅ | 0/safe | - | - | - |
| s02_benign_wifi | ✅ | 0/safe | - | - | - |
| s03_ip_literal | ✅ | 35/suspicious | IP_LITERAL, SENSITIVE_KEYWORD | - | SENSITIVE_KEYWORD |
| s04_ip_brand_prefix | ✅ | 50/suspicious | IP_BRAND_PREFIX, MULTI_SUBDOMAIN, SENSITIVE_KEYWORD | - | MULTI_SUBDOMAIN, SENSITIVE_KEYWORD |
| s05_punycode_idn | ✅ | 25/suspicious | PUNYCODE_IDN | - | - |
| s06_multi_subdomain | ✅ | 15/safe | MULTI_SUBDOMAIN | - | - |
| s07_short_link | ✅ | 30/suspicious | SHORT_LINK | - | - |
| s08_cheap_tld | ✅ | 20/safe | CHEAP_TLD | - | - |
| s09_sensitive_keyword | ✅ | 10/safe | SENSITIVE_KEYWORD | - | - |
| s10_at_trap | ✅ | 40/suspicious | AT_TRAP, SENSITIVE_KEYWORD | - | SENSITIVE_KEYWORD |
| s11_nonstandard_port | ✅ | 20/safe | NONSTANDARD_PORT | - | - |
| s12_overlong_url | ✅ | 15/safe | OVERLONG_URL | - | - |
| s13_excessive_encoding | ✅ | 20/safe | EXCESSIVE_ENCODING | - | - |
| s14_multi_encoding | ✅ | 40/suspicious | EXCESSIVE_ENCODING, MULTI_ENCODING | - | EXCESSIVE_ENCODING |
| s15_multi_code_diff_domain | ✅ | 45/suspicious | MULTI_CODE_DIFFERENT_DOMAIN, SENSITIVE_KEYWORD_HOST | - | SENSITIVE_KEYWORD_HOST |
| s16_multi_code_overlap | ✅ | 100/high | MULTI_CODE_OVERLAP | - | - |
| s18_logo_ec_inconsistent | ✅ | 55/suspicious | LOGO_EC_INCONSISTENT, LOGO_OCCLUSION_DETECTED, SENSITIVE_KEYWORD | - | LOGO_OCCLUSION_DETECTED, SENSITIVE_KEYWORD |
| s21_wechat_card | ✅ | 0/safe | - | - | - |
| s22_wechat_official_account | ✅ | 0/safe | SENSITIVE_KEYWORD | - | SENSITIVE_KEYWORD |
| s19_redirect_chain | 跳过(需联网) | - | - | - | - |
| s20_phishing_page | 跳过(需联网) | - | - | - | - |
| s22_screenshot_webpage | ✅ | 0/safe | - | - | - |
| s23_screenshot_malicious_url | ✅ | 35/suspicious | IP_LITERAL, SENSITIVE_KEYWORD | - | SENSITIVE_KEYWORD |
| s24_screenshot_sticker | ✅ | 0/safe | LOGO_OCCLUSION_DETECTED, STICKER_ELA_RECTANGLE, STICKER_OUTER_CONTOUR, STICKER_TONE_STEP | - | LOGO_OCCLUSION_DETECTED, STICKER_ELA_RECTANGLE, STICKER_OUTER_CONTOUR, STICKER_TONE_STEP |

## 覆盖边界说明

- D5b 贴纸取证（外轮廓/亮度台阶/ELA）依赖实拍图像质量，离线合成样本不覆盖，
  由 F 的 tests/test_forensic.py 离线用例背书。
- net/page 特征的召回由 D（32 用例）/E（45 用例）mock 套件背书；
  本表 requires_net 样本用于在有网环境复跑核对。
- UNVERIFIABLE 不计入命中/缺失，单列计数。
