# recipes/ — 「一键做题」配方模板

每个 `.json` 是一道「常用步骤串」的配方，由 automation 方向的两个工具使用：

- `auto_recipe_list`：列出本目录所有配方（名字/标题/说明/变量/步数）
- `auto_recipe_run --recipe <名字或路径> --vars "file=samples/chal.bin; url=http://127.0.0.1:8899/"`

执行等价于按 steps 顺序跑 `pipeline`（每步 `工具id 参数...`，参数里可用 `{变量}` 占位），
跑之前会检查必需变量是否都给齐（缺了报错并列出缺哪个），每步走 ctfkit 的 manifest 工具，退出码全 0 才算成功。

## 配方格式

```json
{
  "name": "misc_file_triage",
  "title": "未知文件三步走（Misc）",
  "desc": "一句话说明",
  "category": "misc",
  "vars": [{"name": "file", "label": "文件路径", "example": "samples/chal.bin"}],
  "steps": ["misc_file_magic --file {file}", "misc_strings_entropy --file {file}"],
  "notes": "可选提示"
}
```

## 现有配方（21 个 = 第 13 轮 6 个 + 第 16 轮 7 个 + 第 20 轮 6 个 + 第 23 轮 2 个）

| 配方 | 方向 | 变量 | 做什么 |
|---|---|---|---|
| misc_file_triage | misc | file | file magic 认类型 + strings/熵 |
| pwn_elf_triage | pwn | file | checksec 保护检查 + ROP gadget 扫描 |
| crypto_auto_decode | crypto | text | encoding_tool auto 自动剥编码 + hash_id 认哈希 |
| web_jwt_triage | web | token | JWT decode + alg=none 伪造两版 |
| web_site_headers | web | url | 安全响应头/Cookie 审计 + CORS 探测 |
| reverse_python_bytecode | reverse | file | pyc 头/co_names + 编译器/打包器指纹 |
| traffic_pcap_triage | traffic | file | 流量包六连：总览 → HTTP → DNS → webshell → 参数键值 → ICMP |
| traffic_file_restore | traffic | file, out | TCP 文件还原写盘 + TCP 流概况 |
| forensics_dir_triage | forensics | dir | 真实文件类型核对 + 目录时间线 |
| forensics_zip_triage | forensics | file | 归档结构体检 + 魔数雕刻内嵌文件 |
| forensics_lnk_triage | forensics | file | .lnk 快捷方式解析（目标/参数/时间戳） |
| kernel_triage | kernel | file | modinfo → 导入导出符号 → 重定位 → ELF 段/符号 → gadget |
| kernel_protect_plan | kernel | config, vuln, smep, smap, kpti, kaslr | 内核保护检查 + 提权路线建议 |
| **misc_stego_triage** | misc | file | 第 20 轮：真实类型 → strings+熵 → 位平面/位抽取看 LSB 线索 |
| **crypto_rsa_triage** | crypto | n, e | 第 20 轮：RSA 基础分解 → rsa_extra(wiener) → rsa_wiener 连分数攻击 |
| **pwn_binary_triage** | pwn | file | 第 20 轮：checksec → GOT/动态符号速查 → ROP gadget 扫描 |
| **ai_output_audit** | ai_security | text | 第 20 轮：输出泄露扫描 → 风险打分 → PII 脱敏 → 间接注入特征扫描 |
| **forensics_log_triage** | forensics | file | 第 20 轮：通用日志分析（Top IP/攻击行）→ SSH 暴力破解识别 |
| **kernel_banner_triage** | kernel | file, config | 第 20 轮：内核 banner 解析（版本/gcc/发行版）→ 内核 config 保护检查 |
| **mobile_apk_triage** | mobile | file | 第 23 轮：APK 结构清单 → AndroidManifest 扫描 → DEX 字符串表 → 签名证书速查（四连） |
| **blockchain_tx_triage** | blockchain | raw, selector | 第 23 轮：原始交易解码 → 选择器识别 → keccak 校验 tx hash（三连） |
| **watch_url_triage** | automation | url | 第 28 轮：加清单 → 到期判定 → 跑巡检写状态/历史 → 出报告（四步） |
| **watch_full_triage** | automation | url | 第 28 轮：状态码/关键词告警 → 响应体 diff（首次建基线）→ 状态/历史快照概览（三步） |

加新配方：在 `recipes/` 里丢一个新的 `<name>.json`，`auto_recipe_list` 立即能看到。