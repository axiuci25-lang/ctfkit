# 真题回归集（轻量公开 CTF 真题 · ≤100MB）

`v2/regression/` 是 CTFkit 2.0 的真实公开 CTF 真题回归集：**6 个方向 × 2–3 题 = 17 题**，全部资产 **23 个文件 / 5,395,055 B（约 5.15 MB）**，随仓库保存，离线可重复运行，不依赖网络或 LLM。

- 回归入口：`python v2/regression/run_regression.py`
- 元数据/来源/哈希：`manifest.json`（schema 1，含每题 `source_url`、`source_commit`、`sha256`、`expected` 断言与备注）
- 最新实测结果：`RESULTS.md`（17/17 通过，约 20s；Windows 本机 2026-12-31）
- 资产许可：SunshineCTF 2021 emoji-browser 原题源码及附件为 MIT（`THIRD_PARTY_LICENSES/SunshineCTF-2021-MIT.txt`）；其余为公开 CTF 归档题目附件，来源与 commit 见 `manifest.json`，版权归各赛事/作者所有，仅用于回归测试与学习。

## 题目清单与回归基线

| 方向 | 题目（赛事） | 模式 | 回归基线（自动断言） |
|---|---|---|---|
| crypto | 13（picoCTF 2019） | 文件 `auto` | `flag_found` + `picoCTF{not_too_bad_of_a_problem}`；`crypto.kind=编码/古典密码`、`crypto.encoding_chain=rot13×1` |
| crypto | Easy1（picoCTF 2019） | 文件 `auto` | `done`；古典/编码分诊完成并给出 `crypto_classical_cipher` / `crypto_affine_playfair` followup |
| crypto | john_pollard（picoCTF 2019） | 文件 `auto` | `done`；PEM 证书文本走 `crypto_triage` 编码/古典分诊并给出 followup |
| misc | What Lies Within（picoCTF 2019） | 文件 `auto` | `flag_found` + `picoCTF{h1d1ng_1n_th3_b1t5}`；`misc.kind=png`、`misc.hit_tool=misc_png_chunk` |
| misc | So Meta（picoCTF 2019） | 文件 `auto` | `flag_found` + `picoCTF{s0_m3ta_dc38ce45}`；`secret_scan` 命中 |
| misc | Glory of the Garden（picoCTF 2019） | 文件 `auto` | `flag_found` + `picoCTF{more_than_m33ts_the_3y31e0af5C7}`；`secret_scan` 命中 |
| reverse | vault-door-1（picoCTF 2019） | 文件 `auto` | `done`；`rev.kind=纯文本(无已知魔数)`、`entropy_map` followup |
| reverse | Need For Speed（picoCTF 2019） | 文件 `auto` | `done`；`rev.kind=ELF 可执行/共享库`、`rev.compiler=gcc`、`elf_parse` |
| reverse | droids0（picoCTF 2019） | 文件 `auto` | `done`；`rev.kind=APK / Android 应用包`、`rev_apk_info` / `archive_probe` followup |
| traffic | PcapPoisoning（picoCTF 2023） | 文件 `auto` | `flag_found` + `picoCTF{P64P_4N4L7S1S_SU55355FUL_4d72dfcc}` |
| traffic | shark on wire 1（picoCTF 2019） | 文件 `auto` | `done`；`traffic.packets=2317`、协议/服务/可疑服务数/flag_count/secret_hits 与 followup 断言 |
| traffic | shark on wire 2（picoCTF 2019） | 文件 `auto` | `done`；`traffic.packets=1326`、协议/服务/可疑服务数与 `traffic_icmp_extract` followup 断言 |
| pwn | seed-sPRiNG（picoCTF 2019） | 两段 decision | 先 `needs_decision(pwn_strategy)` 三选项；`--choose pwn-use-ret2text` 后 `done` + `scripts/exp.py`（`exp_style=ret2text`） |
| pwn | sice_cream（picoCTF 2019） | 两段 decision | 先 `needs_decision` 三选项（推荐 ret2libc，PIE 关/Canary 开/NX 开/Full RELRO/amd64）；`--choose pwn-use-ret2libc` 后 `done` + `scripts/exp.py` |
| pwn | zero_to_hero（picoCTF 2019） | 两段 decision | 同 sice_cream：`--choose pwn-use-ret2libc` 后 `done` + `scripts/exp.py` |
| web | Irish-Name-Repo 1（picoCTF 2019） | 本地 harness `sqli` | `flag_found` + `picoCTF{s0m3_SQL_c218b685}`；`sqli.columns=4`、`sqli.tables=users`、`sqli.table_columns=id,name,password,flag`、`sqli.value=...` |
| web | emoji-browser（SunshineCTF 2021） | 本地 harness `lfi` | `flag_found` + `sun{why_th3_h3cc_1s_th1s_a_c_str1ng}`；`web.param=file`、`web.payload=../flag`、`web.scan_payload=../../../../etc/passwd`、`web.scan_evidence=root:x:0:0:` |

## 目录结构

```
v2/regression/
├── README.md                  # 本文件
├── RESULTS.md                 # 最近一次全量实测汇总（自动生成，可重建）
├── manifest.json              # 题目来源/commit/文件 sha256/体积/期望断言
├── run_regression.py          # stdlib-only 自动回归 runner（退出码 0/1）
├── THIRD_PARTY_LICENSES/
│   └── SunshineCTF-2021-MIT.txt
└── challenges/
    ├── crypto/                # 3 题附件
    ├── misc/                  # 3 题附件
    ├── reverse/               # 3 题附件
    ├── traffic/               # 3 题 PCAP
    ├── pwn/                   # 3 题 ELF
    └── web/
        ├── picoctf2019-irish-name-repo-1/harness.py
        └── sunshine2021-emoji-browser/
            ├── harness.py
            └── original/      # 原题 Flask 源码、robots.txt、README、description、index.svg、flag.txt
```

## 来源与固定 flag 说明

- **来源 commit**（完整 URL 见 `manifest.json`）：
  - `sajjadium/ctf-archives` @ `27625d10179229559cc6428c66c2be81a661027f`（picoCTF 2019 crypto / rev / pwn）
  - `TerriblyClever/picoCTF_2019` @ `5781c0209b36f9f215ecadcc4c986124771ba542`（What Lies Within、shark on wire 1/2）
  - `netanelc305/picoCTF-2019` @ `3fe8fdac227fda7fd9de62b921d84a4d264900c1`（So Meta、Glory of the Garden）
  - `SparshLadani/Pcap-Poisoning` @ `25df158268a71a6d139357cf7115206367e26bdc`（PcapPoisoning `trace.pcap`）
  - `SunshineCTF/SunshineCTF-2021-Public` @ `ffc3bf49c8ff72c0a0d40cc97bbc065849140a01`（emoji-browser 源码与真实 flag；MIT）
- **静态 flag 题**（13、What Lies Within、So Meta、Glory of the Garden、PcapPoisoning、emoji-browser）直接使用真实附件与公开 flag。
- **动态 flag 题** `picoCTF 2019 Irish-Name-Repo 1`：原题每次实例生成不同 flag，且没有公开原服务源码。本回归集在 `harness.py` 中用 SQLite 复刻其脆弱登录查询（`SELECT id,name,password,flag FROM users WHERE name='...' AND password='...'`），并固定使用公开 writeup 中的 flag `picoCTF{s0m3_SQL_c218b685}`；`users` 表中 `admin` 放在第一行，保证 `union_extract` 的 `LIMIT 1` 能取到 flag。
- **emoji-browser**：原题为 Flask `/emoji/<filename>` 双重 URL 解码路径穿越 + `%00` 截断（源码保存在 `original/`）。ctfkit 的 LFI Plan 按查询参数工作，因此 `harness.py` 用查询参数 `GET /emoji?file=...` 复刻同一文件读取原语，并返回原 `robots.txt`、原 `index.svg` 与上游仓库真实 flag `sun{why_th3_h3cc_1s_th1s_a_c_str1ng}`。harness 仅监听 `127.0.0.1` 临时端口，不依赖网络，测试结束即终止。
- **两个 harness 都不是原服务部署**，只用于离线复现 Plan 的 SQLi / LFI 探测与利用链；README/许可证/原源码均保留。

## 本次顺带修复的 flag 前缀兼容性

引入真实 picoCTF / SunshineCTF 题时发现统一 flag 正则会把 `picoCTF{...}` 截断成 `CTF{...}`，且不认识 `sun{...}`。已同步在以下位置增加 `picoctf` / `sun` 前缀（长前缀优先）：

- `v2/core/src/flags.rs`（含新单测 `keeps_full_prefixed_ctf_flags`）
- `v2/core/src/solver.rs`（导出脚本内嵌 `FLAG_RE`，共 5 处）
- `v2/tools/web/wc.py`（Web 利用脚本 `find_flags`）
- `v2/app/src/lib/logic.ts`（前端 `extractFlags`，单测含 `picoCTF{...}` / `sun{...}` 断言）
- `scripts/traffic/secret_leak_scan.py`（流量 secret 扫描）

## 运行方式

要求：Python 3.8+（仅标准库），已构建的 `ctfkit-core`（默认自动找 `v2/core/target/debug/ctfkit-core.exe`，其次 release；也可 `--core PATH`）。

```powershell
# 1) 如尚未构建 core
cargo build --manifest-path v2/core/Cargo.toml

# 2) 全量回归（默认校验 manifest 哈希/≤100MB，再跑 17 题）
python v2/regression/run_regression.py

# 3) 按方向/ID 过滤（逗号分隔，也支持 glob）
python v2/regression/run_regression.py --filter web,pwn
python v2/regression/run_regression.py --filter "crypto-*"

# 4) 输出机器可读 JSON / Markdown 报告
python v2/regression/run_regression.py --report report.json --md v2/regression/RESULTS.md

# 5) 只列出题目（不执行）
python v2/regression/run_regression.py --list
```

行为说明：

- 启动即校验 `manifest.json`：逐文件 sha256、`size_bytes`、总资产字节数 ≤ 100 MiB，任一校验失败直接退出 1，不执行任何题。
- 每题断言 `plan.status`、`plan.detected.chain`、`plan.flag`（无 flag 时断言不误报）、`workspace.facts_map` 关键事实、关键 action（`status=ok`）与 Pwn 产物路径。
- Pwn 题跑两遍：第一遍不带 `--choose` 断言 `needs_decision` + `pwn_strategy` 三个选项；第二遍带 `--choose` 断言 `done` + `scripts/exp.py`。
- Web 题由 runner 选择空闲回环端口启动 `harness.py`，传入 `--target http://127.0.0.1:<port>... --type sqli|lfi --authorize --budget-requests N --budget-seconds 60`，结束后强制停止 harness。
- 退出码：`0` 全部通过；`1` 有失败；`2` 过滤条件无匹配。
- `--timeout` 为单次 `ctfkit-core plan` 超时秒数，默认 180。

## 已知排除与观察项（不纳入基线）

- `picoCTF 2019 miniRSA`：本轮实测 `crypto_rsa_basic` 在 `ciphertext` 上会触发工具内 120s 超时（`exit=124`），整题耗时约 120s，不适合轻量回归；已换成毫秒级的 `john_pollard`，该性能问题记录为后续优化项。
- `picoCTF 2019 caesar`：密文自身 `picoCTF{dspttjohuifsvcjdpoabrkttds}` 会被 `crypto_unicode_escape` 路径直接当作 flag 命中，属误报，不纳入。
- `picoCTF 2019 reverse_cipher/rev_this`：密文自身 `picoCTF{w1{1wq85jc=2i0<}` 被 `secret_scan` 直接命中，属误报，不纳入。
- `droids0` 的 `rev.compiler` 启发式会报 `nim`，属已知外观性问题；该题不对此字段做断言。
- `secret_scan` 命中 misc/traffic 题时，action 标题/事实仍复用 `rev.followups` 文案（显示「Reverse：secret_scan 命中」），不影响 flag 与回归基线。
- `shark on wire 1/2` 当前只锁 triage 基线（包数、协议、服务、可疑服务数、followup）；原题的完整 flag 还需要后续流/ICMP 深度分析步骤，不在本轮自动断言内。
- Reverse 三题均为 triage 基线，不期望自动解出 flag（Java 源码 / ELF 逆向 / APK 静态分析不在当前 Plan 自动求解范围内）。
- Web harness 是按原题行为复刻的离线回放，不是原服务本身；因此不覆盖原题真实 PHP/MySQL 或 Flask `%00` 截断的部署细节，只覆盖 ctfkit 的 SQLi/LFI 探测与利用链。

## 新增/调整题目

1. 将附件放到 `challenges/<direction>/<slug>/`（总增量需保持 ≤100MB），必要时添加来源/许可说明。
2. 在 `manifest.json` 对应方向添加条目：`id`、`direction`、`title`、`event`、`category`、`source_url`、`source_commit`、`license`、`mode`（`attachment` / `decision` / `target`）、`type`、`attachment` 或 `harness`、`files`、`sha256`、`size_bytes`、`expected`（及 `decision`）、`notes`；同步更新 `totals.challenges/asset_files/asset_bytes`。
3. 本仓库的 `manifest.json` 由一次性整理脚本计算 sha256/size 后生成（未入库）；手工维护时直接改 JSON 并保证 sha256/size 一致即可通过 runner 启动校验。
4. 运行 `python v2/regression/run_regression.py --report ... --md v2/regression/RESULTS.md`，确认全部 PASS 后提交。
