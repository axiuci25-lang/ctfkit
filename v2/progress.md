# CTFkit 2.0 progress（v2 分支）

## 版本与分支

- 分支：`v2`（从 `main` `8d7f077` release: v1.14.0 切出；`main` 未改动）
- 当前版本：`2.1.0`（次版本 minor 正式版：2.1.0 系列正式收口；不新增工具/功能，仍 363 工具 / 115 契约 / 14 包 / 57 scan=true）
- 推进计划：`2.0.0-beta1 → beta2 → beta3 → beta5 → 2.0.0-canary1 → 2.0.0-canary2 → 2.0.0-canary3 → 2.0.0-rc1 → 2.0.0-rc2 → 2.0.0 → 2.0.1 → 2.1.0-beta1 → 2.1.0-beta2 → 2.1.0-beta2.1（补丁版 patch） → 2.1.0-beta3（D Reverse 深度 + Pwn 堆） → 2.1.0-beta4（D 内核 QEMU + 整合） → 2.1.0-beta4.1（补丁版 patch：beta4 巡检修复） → 2.1.0-beta5（次版本 minor：内核利用路线与 exp 模板增强） → 2.1.0-rc1（候选版 rc：巡检修复与收口） → 2.1.0-rc2（候选版 rc / patch：rc1 后深度巡检修复收口） → 2.1.0（当前，正式版）`
- 发布策略：关键节点才发预发布 + 安装包；新增工具/新功能升 minor，补丁沿用「累计满 3 个 bug 再统一升 patch」并统一发一次 Release；预发布链补丁用 SemVer 预发布补丁号（beta2 < beta2.1 < beta3）；**2.1.0-beta2.1 已发布（补丁版 patch，2027-01-01）；2.1.0-beta3 已发布（D 前半包 Reverse 深度 + Pwn 堆）；2.1.0-beta4 已发布（次版本 minor，D 收尾包内核 QEMU 编排 + 整合）；2.1.0-beta4.1 已发布（补丁版 patch：beta4 自动巡检 7 个内核 QEMU / Plan 问题修复，2027-01-01）；2.1.0-beta5 已发布（次版本 minor：内核利用路线评估与 exp 模板增强，2027-01-01）；2.1.0-rc1 已发布（rc 候选版预发布：巡检修复与收口，2027-01-01）；2.1.0-rc2 已发布（rc 候选版预发布 / patch：rc1 后深度巡检修复收口，2027-01-01）；2.1.0 已发布（次版本 minor 正式版：2.1.0 系列正式收口，2027-01-02）**

## 2027-01-02 · 2.1.0 正式版：2.1.0 系列正式收口（minor）

### 版本与打包
- 版本：`2.1.0`（次版本 minor 正式版；不新增工具/功能，仍 363 工具 / 115 契约 / 14 包 / 57 scan=true）；`v2` 分支；`main` 根 README 同步 2.1.0 展示，`main` 代码保持 1.14 不动。
- 版本收口：Cargo/npm/Tauri、core `VERSION`、manifest 生成器、Mock/TopBar 兜底与前端更新通道测试统一到 `2.1.0`；正式版未保存更新通道偏好时默认「仅正式版」，已保存设置保持。
- Manifest：1,110,450 B / SHA-256 `502740f1cd4a78c010e10478d461a3a6843083352f194ef4c928b810fcc5154e`；14 包 SHA-256 全部回填且与 `releases_v2.1.0` 0 不匹配（总 2,792,818 B，离线全量 1,363,253 B，core 176,724 B）。
- 安装包：`CTFkit-2.1.0-x64.msi` 9,047,756 B / SHA-256 `24f7fb8c5893d09aa7888493f225eecea156b5485b05847396333f463e37c2c2`；14 个 `ctfkit-2.1.0-*.zip`；`SHA256SUMS.txt` 15 行。
- 发布：`v2` 分支提交推送 + `v2.1.0` tag，GitHub 正式 Release（次版本 minor，16 附件，`prerelease=false`）。

### 验证与真机验收
- Python **41 passed**（`test_rc1_audit.py` 7 + 内核 14 + Reverse 12 + Pwn 堆 7 + 时间预览 1）；Rust **85 passed**（51 lib + 1 CLI + 33 invariants，invariants 225.32s）；前端 **78 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；Tauri `cargo check` 通过；30 题真题回归 **30/30 PASS（42.52s，36 文件 / 5,576,613 B）**；`ctfkit-core version` → `2.1.0`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0 OK`。
- 真机静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{1271A424-99B5-42A7-97EA-0C814D811FAA}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0`（26,380,368 B，SHA-256 `1d6225bac5d71867935d517a765c69ff9054be776055bc942346c29ae77a3b15`）；安装目录 manifest 与仓库一致，363/363 工具 checksum 匹配（0 missing / 0 mismatch），57 scan=true、14 包 SHA 全回填；安装版脚本验收 29 项全过（`unicode_extract` 各编码/代理对/边界、`capstone_dump` 未知架构/边界/坏文件/stub、`kernel_triage --target`、`kernel_qemu_launch --target`、`kernel_exp_template` modprobe_path）；GUI 实拍首页、设置「环境与更新」（当前 v2.1.0 / 最新 v2.1.0-rc2（发布前最新预发布）/ 已是最新）、工具库 363、命令面板搜索「检查应用更新」；静默卸载 exit 0，保留 `CTFkit 1.13.4`。验收产物在 `screenshots_v2.1.0_accept/`（截图 4 张 + REPORT + hash/CLI/安装日志）。

## 2027-01-01 · 2.1.0-rc2 候选版预发布：rc1 后深度巡检修复收口（rc / patch）

### 版本与打包
- 版本：`2.1.0-rc2`（候选版 rc，补丁收口；不新增工具，仍 363 工具 / 115 契约 / 14 包，`scan=true` 57）；`v2` 分支，`main` 未动。
- Manifest：1,110,510 B / SHA-256 `7fdff7ab7f4646707b3ddf2b80714cf29e67fd98576d0be1a1a29a8d6c83a26f`；14 包 SHA-256 全部回填且与 `releases_v2.1.0-rc2` 0 不匹配（总 2,792,873 B，离线全量 1,363,257 B，core 176,728 B）。
- 安装包：`CTFkit-2.1.0-rc2-x64.msi` 9,047,756 B / SHA-256 `0933fe6d96ae0a79e76708ee75ff723e23b713cd80309a6b93fa7c3525a2245a`；14 个 `ctfkit-2.1.0-rc2-*.zip`；`SHA256SUMS.txt` 15 行。
- 发布：`v2` 分支提交推送 + `v2.1.0-rc2` tag，GitHub 预发布（rc / patch，16 附件，`prerelease=true`），未动 `main`。

### 修复摘要
- `unicode_extract`：UTF-16 代理对按 4 字节消费保持相位；`-n` 缺值打印用法、非法/0/负值 exit 2。
- `capstone_dump`：`--rva/--off/-n` 缺值/非法/负值、坏文件/截断 ELF/PE、缺失文件均友好报错 exit 2，不再抛 Traceback。
- `build_manifest_v2.py`：按当前 entry 重算 363 工具 SHA-256（0 missing/0 mismatch）；`SCAN_EXTRA` 覆盖主动扫描/注入/发包/批量/流水线/配方（scan=true 57）。
- 授权：Rust `policy_urls_for` 覆盖 `url/urls/base/paths`、raw_replay Burp Host、auto_port_probe host、watchlist 文件、batch targets+args、pipeline steps、recipe vars；Tauri `manual_policy_urls` + 前端逐目标预检、多目标逐 host 授权、确认后重新完整预检。
- 非 Python 条目：Rust `NotExecutable` + 前端 `isExecutableToolEntry` 显示「不可运行」；长选项 `--key=value` 解析/预览；手动结果按当前工具展示。

### 验证与真机验收
- Python **41 passed**（`test_rc1_audit.py` 7 + 内核 14 + Reverse 12 + Pwn 堆 7 + 时间预览 1）；Rust **85 passed**（51 lib + 1 CLI + 33 invariants，invariants 182.89s）；前端 **78 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；Tauri `cargo check` 通过；30 题真题回归 **30/30 PASS（35.20s）**；`ctfkit-core version` → `2.1.0-rc2`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-rc2 OK`。
- 真机静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{86364995-B7EF-48B3-B23D-0F1212E24217}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0-rc2`（26,383,597 B）；安装目录 manifest 与仓库一致，363/363 工具 checksum 匹配（0 missing / 0 mismatch），57 scan=true、14 包 SHA 全回填；安装版脚本验收 29 项全过（`unicode_extract` 各编码/代理对/边界、`capstone_dump` 未知架构/边界/坏文件/stub 正常、`kernel_triage --target`、`kernel_qemu_launch --target`、`kernel_exp_template` modprobe_path）；GUI 实拍首页、命令面板「当前 2.1.0-rc2 · 最新 2.1.0-rc1」、`frida_hook_template`「不可运行」、`auto_batch_targets` 预览 `--args="--comment \"-- -\" --url {target}"`、点击运行弹新目标首次授权框并确认写入白名单（`manual_policy_urls` 生效）；静默卸载 exit 0，保留 `CTFkit 1.13.4`。验收产物在 `screenshots_v2.1.0-rc2_accept/`（截图 8 张 + REPORT + hash/CLI/安装日志）。

## 2027-01-01 · 2.1.0-rc1 后续深度巡检修复（已随 rc2 发布；工作区阶段记录）

> 状态：该批修复先在已发布 `v2.1.0-rc1`（commit `94ebbce`）后的工作区完成（当时 manifest 1,110,510 B / SHA-256 `63c6f6a3…`），现已随上节 `2.1.0-rc2` 统一收口发布；rc1 附件保持原样。

### 修复清单
- **`unicode_extract` 代理对与边界**：UTF-16 2 字节解码失败时尝试 4 字节代理对（解出 1 字符消费 4 字节，否则消费 2 字节保持相位），修复 emoji/非 BMP 字符后中文丢失；`-n` 缺值打印用法，非法值/`<1` 报错 exit 2。
- **`capstone_dump` 边界**：`--rva/--off/-n` 缺值打印用法，非法/负值/`-n<1` exit 2；坏文件/截断 ELF/PE 友好报错；raw 文件提示偏移 0；入口兜底异常打印 `[!] 类型: 消息`。
- **manifest 校验和/scan 契约**：`build_manifest_v2.py` 对全部 363 工具按当前 entry 重算 SHA-256（0 missing / 0 mismatch）；新增 `SCAN_EXTRA` 19 项（含 `auto_batch_targets`/`auto_pipeline`/`auto_recipe_run`），`scan=true` 54 → **57**。
- **授权覆盖**：`runner.rs::policy_urls_for` 覆盖 `url`/`urls`/`base`/`paths`/`raw_replay --file`/`auto_port_probe --host`/`auto_watch_run/loop --file`（watchlist JSON）/`auto_batch_targets`（targets + args 模板）/`auto_pipeline --steps`/`auto_recipe_run --vars`；新增 Tauri `manual_policy_urls` 与前端 `runManualTool` 多目标逐 host 预检、确认后重新完整预检；`AuthDialog` 支持多目标顺序授权。
- **非 Python 条目不可运行**：Rust `RunnerError::NotExecutable`（`prepare_run` 拒绝非 `.py`），前端 `isExecutableToolEntry` 在 store 与 `ToolboxView` 拦截并展示「不可运行」说明。
- **前端结果/命令行**：手动结果按 `manualRecord.tool === selected.id` 显示；长选项值以 `-` 开头统一用 `--key=value`（Rust `resolve_argv`、Runner resolved 解析、前端预览），修 `--args "--url {target}"` 等值被 argparse 误判的问题；`mock.ts` 补 `manual_policy_urls`。
- **未改架构的边界说明**：`pwn_canary_bruteforce` 只生成文本模板不发请求；单请求 watch 工具已由 `url` 覆盖；动态拼接目标的自动化脚本仍有 sidecar 层理论边界，留待后续评估。

### 验证（Windows 本机，2027-01-01）
- **Python**：`test_rc1_audit.py` **7 passed** + 内核 14 + Reverse 12 + Pwn 堆 7 + 时间预览 1 = **41 passed / 0 failed**。
- **Rust 全量**：`cargo test -- --test-threads=1` → **51 lib + 1 CLI + 33 invariants = 85 passed / 0 failed**（invariants 182.89s）；Tauri `cargo check` 通过。
- **前端**：`npm test -- --run` → **78 passed（9 files）**；`npm run check` 0 errors / 27 warnings；`npm run build` 成功。
- **真题回归**：30/30 PASS（35.20s），36 文件 / 5,576,613 B。
- **CLI/manifest**：`ctfkit-core version` → `2.1.0-rc1`；`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-rc1 OK`；工作区 manifest **1,110,510 B**，SHA-256 `63c6f6a306cbc1390ff38b29d5cbd6bee161636174eb1e06f25c5af3183495ee`，363 工具 / 115 契约 / 14 包 / 57 scan=true，checksum 0 缺失 0 不匹配。

## 2027-01-01 · 2.1.0-rc1 候选版预发布：巡检修复与收口（rc）

### 修复清单
- **`unicode_extract`（`scripts/reverse/03_strings/unicode_extract.py`）**：新增 `normalize_enc()`（`both/all/空 → ["gbk","utf-16-le"]`，`utf16/utf16le/utf-16/utf-16-le → ["utf-16-le"]`，`utf16be/utf-16-be → ["utf-16-be"]`，其他自定义编码透传），`--enc` 缺值打印用法返回；修复 `scan()` 逐字节解码导致 GBK 双字节中文无法命中的真实 bug（非 UTF-16 按 1–4 字节尝试解码并按实际长度前进）；manifest `enc` select 改为 `both/gbk/utf16le` + `allowCustom=True`。
- **`capstone_dump`（`scripts/reverse/07_disasm/capstone_dump.py`）**：`--arch` 缺值打印用法；未知架构打印「不支持的架构 xxx，可选: x86, x64, arm, thumb, arm64, mips」并 exit 2，不再静默回退 x64；manifest `arch` select 补全 6 选项 + `allowCustom=True`。
- **遗留单短横线参数**：Rust `manifest.rs::resolve_argv` 增 `cli_flag()`；前端 `ToolboxView.svelte` 增 `argFlag()`、`AiSecurityView.svelte` 与 `mock.ts::addAction` 同步；8 个工具 15 个参数（`fileheader_dump:-o,-n`、`strings_scan:-n`、`secret_scan:-o`、`unicode_extract:-n`、`entropy_map:-b`、`capstone_dump:-n`、`mem_scan:-s,-C`、`batch_run:-c,-e,-r,-j,-t,-o`）不再拼成 `---n`/`---o`。
- **数字输入 `.trim()` 崩溃修复**：`ToolboxView.svelte` / `AiSecurityView.svelte` 对 number 绑定值统一 `String(... ?? '').trim()`，真实 GUI 输入 `-n=4` 不再抛 `trim is not a function`。
- **契约/生成期断言/测试**：`CONTRACTS["flag_hunt"]` 移除无对应 args 的 `target.base` consume；`build_manifest_v2.py` 新增所有 select 必须 `allowCustom` 且 options 非空、契约 consumes.arg 必须存在于 args 的断言；`invariants.rs` 追加全量 select/consume 与 `-n 4` 解析断言；新增 `v2/tests/test_rc1_audit.py` 3 项；`views.test.ts` 新增 rc1 用例；`mock.ts` 补 `unicode_extract` / `capstone_dump` DEMO_TOOLS。

### 验证（Windows 本机，2027-01-01）
- **Python**：`test_rc1_audit.py` **3 passed**；内核 14 + Reverse 12 + Pwn 堆 7 + 时间预览 1，合计 **37 passed / 0 failed**。
- **Rust 全量**：`cargo test -- --test-threads=1` → **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**（invariants 215.28s）。
- **前端**：`npm test -- --run` → **75 passed（9 files）**；`npm run check` 0 errors / 27 warnings；`npm run build` 成功。
- **真题回归**：`run_regression.py --core v2\core\target\release\ctfkit-core.exe` → **30/30 PASS（40.58s）**，36 文件 / 5,576,613 B。
- **CLI/manifest**：`ctfkit-core version` → `2.1.0-rc1`；`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-rc1 OK`。

### 发布件与真机验收
- **发布件**：manifest **363 工具 / 115 契约 / 14 包 / `2.1.0-rc1`**，1,107,844 B，SHA-256 `53413e3b8d971ff6727309fa40d4b7374f5a28da5b6b82ccce72b7e33a888e5f`；14 包 SHA-256 全回填（总 2,791,629 B，离线全量 1,362,635 B，core 176,728 B）；`CTFkit-2.1.0-rc1-x64.msi` 9,027,276 B / SHA-256 `bc3d4a17201a424897330cc335aece7fd106762a04be122dba3345bc5df59b1a` + 14 zip + `SHA256SUMS.txt`（15 行）。
- **真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{44CCE5CA-DF21-486B-9164-75B9201A2D25}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0-rc1`（26,341,799 B），安装目录 manifest 与仓库 SHA-256 一致、2 个修复脚本 + 6 个内核脚本 8/8 一致；安装版 GUI 实拍首页、`unicode_extract` 详情（`-n`、`--enc` 三预设 + 自定义输入框）、自定义 `gb18030` 命令预览（`-n 4 --enc gb18030`，无 `---n`）、点击运行成功（38ms / exit 0 / stdout 含 `中文测试样本`）、`capstone_dump` 架构 6 预设 + 自定义输入、命令面板「当前 2.1.0-rc1 · 最新 2.1.0-beta5」、插件面板 `ctfkit-2.1.0-rc1-*.zip`；内核 Plan 真实点击 **5/5 步完成、30 项事实（1160ms / 180s，plan-20270101-193449）**，工作区 `%TEMP%\ctfkit-v2-7744-20270101-193124.675-1` 写出 `run.sh`/`run.ps1`/`kernel.gdb`/`launch.json`/`exp.c`（4635 B）/`Makefile`/`notes.md`（3221 B），`launch.json arch=arm64`、`args[0]=qemu-system-aarch64.exe`。
- **安装版脚本直接验证**：manifest `2.1.0-rc1 / 363 工具 / 115 契约 / 14 包`；`unicode_extract` `both` 抽 GBK「中文测试样本」+ UTF-16LE「宽字符测试样本」、`gbk`/`gb18030` 抽 GBK、`utf16le` 抽宽字符、`utf8` exit 0 无命中；`capstone_dump` 缺 capstone 库 exit 1 提示安装，stub capstone 下 `--arch riscv64` exit 2 提示「不支持的架构 riscv64」、缺 `--arch` 值 exit 0 打印 usage；`kernel_triage` → arm64_Image/ext_image/kaslr=False/version 6.1.50-arm64-ctf；`kernel_qemu_launch` dry-run → ok/arm64/qemu-system-aarch64.exe/rootfs.ext4；`kernel_exp_template --arch arm64 --vuln unknown --kaslr off` → `ok=True`、`route=modprobe_path`、`recommended=modprobe_path`、score 85、`exp.c` 4635 B、`notes.md` 3221 B。
- **卸载验收**：静默卸载 exit 0，安装目录已移除，ARP 仅保留 `CTFkit 1.13.4`；报告/截图/日志 `screenshots_v2.1.0-rc1_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-rc1` tag，GitHub Release 预发布（rc，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2027-01-01 · 2.1.0-beta5 次版本预发布：内核利用路线与 exp 模板增强（minor）

### 本轮完成
- **`kernel_exp_template.py` 路线评估重写**：保留 4 条旧路线并新增 `cred_overwrite` 共 5 条（`modprobe_path` / `core_pattern` / `cred_overwrite` / `commit_creds` / `ret2usr`），路线别名归一；新增 `--vuln`（默认 unknown，支持 arb-write/stack-overflow/uaf/double-free/oob-read/write/null-deref 及自定义，下划线归一与别名）；按架构、保护开关（KASLR/SMEP/SMAP/KPTI/STATIC_USERMODEHELPER）与漏洞类型输出每条 `feasible`/`score`/`reasons`/`blockers`，自动选择最高分且未阻塞路线；显式 `--route` 仍生效并提示与自动推荐差异；arm64 不自动选 ret2usr 且 `commit_creds` 带架构阻塞提示。
- **模板增强**：`exp.c` 提供 `write_text`/`try_read_flags`（扫描常见 flag 路径）/`get_shell` 公共脚手架与 12 个统一宏占位（KERNEL_BASE、SYM_*、GADGET_*、ADDR_CURRENT_CRED），新增 `cred_overwrite_todo`，modprobe/core 触发脚本汇总常见 flag 到 `/tmp/flag` 并 chmod 666，banner 写入 route_reason/arch/vuln/保护；`notes.md` 含路线对比表（状态/评分/阻塞项/✅自动推荐）、必需符号/Gadget、步骤与 9 个真实工具引用（kernel_triage/kernel_rootfs_scan/kernel_protect_check/kernel_exploit_plan/kernel_elf_sections/kernel_gadget_scan/kernel_chain_plan/kernel_btf_dump/kernel_qemu_launch）；JSON 兼容旧字段并新增 auto_route/recommended/route_reason/candidates/arch_normalized/vuln/required_symbols/warnings。
- **Plan/Rust/manifest/前端**：`plan_rev_pwn.rs::stage_kernel_qemu` 传 `vuln`（读 `kernel.vuln`，缺省 unknown）并写入 `kernel.route_reason` 事实；`build_manifest_v2.py` 更新描述、route 预设加 `cred_overwrite`、arch 预设加 `arm64`、新增可自定义 select 参数 `vuln`，契约 consumes `kernel.vuln`/produces `kernel.route_reason`；`logic.ts` / `mock.ts` / `rev-pwn.test.ts` 同步 5 路线、route_reason 与 UAF mock 用例。
- **顺带修复时间盲注并发进度条伪 flag**：`scripts/web/05_time/time_engine.py` 新增 `preview_slots()`，进度预览将 `{`/`}` 替换为全角 `｛`/`｝`，避免中间态 `flag{...·}` 被 Rust `extract_flags` 当作最终 flag；新增 `v2/tests/test_beta4_time_preview.py`。
- **测试补充**：`test_beta4_kernel_tools.py` 12 → 14（新增路线评分/候选/理由与全路线脚手架/notes 工具引用测试）。

### 验证（Windows 本机，2027-01-01）
- **Python**：`test_beta4_kernel_tools.py` **14 passed**；beta3 `test_beta3_reverse_tools.py` 12 + `test_beta3_pwn_heap_tools.py` 7；`test_beta4_time_preview.py` 1；合计 **34 passed / 0 failed**。
- **Rust 全量**：`cargo test -- --test-threads=1` → **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**（invariants 通过；新增 manifest 的 `cred_overwrite`/`arm64`/`vuln` 断言与内核端到端 `kernel.route_reason` 断言）。
- **前端**：`npm test` → **74 passed（9 files）**；`npm run check` → 0 errors / 27 warnings；`npm run build` 成功。
- **真题回归**：`run_regression.py --core v2\core\target\release\ctfkit-core.exe` → **30/30 PASS（50.95s）**，36 文件 / 5,576,613 B。
- **CLI/manifest**：`ctfkit-core version` → `2.1.0-beta5`；`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-beta5 OK`。
- **发布件**：manifest **363 工具 / 115 契约 / 14 包 / `2.1.0-beta5`**，1,107,728 B，SHA-256 `fbc38c374af6b51413d9cd86671a17331cac35b23e273a43664c86eef2a1901c`；14 包 SHA-256 全回填且与 `releases_v2.1.0-beta5` 实测 0 不匹配（总 2,790,872 B，离线全量 1,362,245 B）；`CTFkit-2.1.0-beta5-x64.msi` 9,023,180 B / SHA-256 `e489faef1a334becbc2d35eedeee7a50b753494c6ec5108e573f65c19a36d737` + 14 zip + `SHA256SUMS.txt`（15 行）。
- **真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{0D522ABB-B95B-4092-B1C3-4020BC18F6F4}`），exe FileVersion/ProductVersion `2.1.0-beta5`（26,340,236 B），安装目录 manifest SHA-256 与仓库一致，6 个内核脚本 SHA-256 与仓库 6/6 一致；安装版 GUI 首页、手动做题 363 工具、`kernel_exp_template` 详情（5 路线描述 + `--route`/`--arch`/`--vuln` 下拉 + 可见自定义输入框）、命令面板「当前 2.1.0-beta5 · 最新 2.1.0-beta4.1」、插件面板 `ctfkit-2.1.0-beta5-*.zip`；真实输入 arm64 Image + rootfs.ext4 + `kaslr=off` 合成夹具与自定义题型 `kernel_qemu` 生成 Plan **5/5 步完成、30 项事实（725ms）**，工作区写出 `run.sh`（644 B）/`run.ps1`（635 B）/`kernel.gdb`（366 B）/`launch.json`（2589 B）/`exp.c`（4635 B）/`Makefile`（182 B）/`notes.md`（3221 B）；事实含 `kernel.route=modprobe_path` 与 `kernel.route_reason`（自动选择 modprobe_path，评分 85），`exp.c` banner 含 `arch=arm64 vuln=unknown kaslr=off` 与 route_reason，`notes.md` 含路线对比表与 9 个真实工具引用；`launch.json arch=arm64`、`args[0]=qemu-system-aarch64.exe`、`disk=rootfs.ext4`。
- **安装版脚本直接验证**：`kernel_triage` → arm64_Image/ext_image/kaslr=False；`launch` dry-run → ok/arm64/qemu-system-aarch64.exe/rootfs.ext4；`kernel_exp_template` UAF+amd64 全保护 → `cred_overwrite` 97（modprobe 90、core 90、commit 84、ret2usr no 0）、栈溢出+全保护 → `commit_creds` 92、arm64 unknown → `modprobe_path` 85、arm64 显式 ret2usr → 推荐 modprobe_path 并列出「非 x86 架构（arm64）」、STATIC_USERMODEHELPER=on+arb-write → `core_pattern` 95；假 QEMU `--run` → exit 1/ok=false/run.status=failed/panic_detected=true；`time_engine.preview_slots` 输出 `flag｛l4b_union_1s_e4s·｝` 不含原始 `flag{`。
- **卸载验收**：静默卸载 exit 0，安装目录已移除，ARP 仅保留 `CTFkit 1.13.4`；报告/截图/日志 `screenshots_v2.1.0-beta5_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta5` tag，GitHub Release 预发布（次版本 minor，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2027-01-01 · 2.1.0-beta4.1 补丁版预发布：beta4 自动巡检 7 个问题修复（patch）

### 修复内容
- **架构映射与 QEMU 参数**：`kernel_common.qemu_binary_name` 改为通用映射（amd64/x86_64/x64→x86_64、i386/x86/i686→i386、arm64/aarch64→aarch64，其它合法自定义架构如 riscv64→`qemu-system-riscv64`，Windows 加 `.exe`，非法字符回退 x86_64）；`kernel_qemu_env` 归一化 arch 别名，自定义 arch 也探测并写入 `binaries[arch]`，未安装提示使用实际 QEMU 名；`kernel_qemu_launch` 对 `riscv64/riscv32` 追加 `-machine virt`（显式 `--cpu` 时追加 `-cpu`）。
- **cpio 绝对路径拒绝**：`kernel_common.safe_rel_path` 对开头 `/`、`\`（替换后 `/`）及 Windows 盘符路径（如 `C:/evil`）返回 `None`，不再静默去根解包；`kernel_rootfs_scan --out` 计入 `skipped_unsafe`。
- **`kaslr=off` 解析**：`kernel_triage._apply_cmdline` 改显式集合：`nokaslr/kaslr=0/kaslr=off/kaslr=false/kaslr=no` → `False`；`kaslr/kaslr=on/kaslr=1/kaslr=true/kaslr=yes` → `True`；cmdline 正确覆盖 config。
- **嵌套目录与脚本相对路径**：`kernel_qemu_launch._discover_files` 对目录递归收集（最多 4 层 / 300 文件，跳过 `.git/.ctfkit/node_modules/__pycache__`），与 `kernel_triage` 对齐；脚本中相对 `-kernel`/`-initrd` 优先相对脚本所在目录解析，再回退题目根目录；输出 JSON 补 `script`。
- **GDB symbol-file 引号**：`kernel.gdb` 的 `symbol-file` 使用正斜杠并对路径加双引号（转义内部引号），含空格路径不再被拆分。
- **`--run` 失败状态**：panic / 非零退出 / 未检测到 boot / 超时未 boot → `ok=false`、exit 1、准确 `error` 与 hints；保留 timeout+boot 正常、exit 0+boot 正常语义。
- **Rust Plan ext rootfs 与 arm64**：`plan_rev_pwn.rs::stage_kernel_qemu` 对 `ext_image` 跳过 cpio `kernel_rootfs_scan` 并写 notes（Done 消息说明 `-drive` 挂载）；`kernel_exp_template` 的 `--arch` 传 triage 真实 arch（空才回退 `amd64`），arm64 Image 生成 `exp.c` banner 为 `arch=arm64`。

### 测试补充
- `v2/tests/test_beta4_kernel_tools.py` 6 → **12**：新增 `test_kernel_triage_kaslr_off_not_overridden`、`test_rootfs_scan_rejects_absolute_cpio_members`、`test_custom_arch_maps_to_qemu_system_binary`、`test_qemu_launch_nested_kernel_directory`、`test_qemu_launch_gdb_symbol_path_with_spaces`、`test_qemu_launch_run_failure_sets_ok_false`。
- `v2/core/tests/invariants.rs` 31 → **32**：新增 `plan_engine_kernel_qemu_ext_rootfs_and_arm64_end_to_end`（ext rootfs 跳过 cpio 扫描/无 failed 节点/`-drive`/Done 说明；arm64 Image → `launch.json arch=arm64`、`qemu-system-aarch64`、`exp.c arch=arm64`）。

### 验证（Windows 本机，2027-01-01）
- **Python**：`test_beta4_kernel_tools.py` **12 passed**；beta3 `test_beta3_reverse_tools.py` 12 + `test_beta3_pwn_heap_tools.py` 7 passed（合计 **31 passed**）。
- **Rust 全量**：`cargo test` → **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**（invariants 123.00s）。
- **前端**：`npm test -- --run` → **74 passed（9 files）**；`npm run check` → 0 errors / 27 warnings；`npm run build` 成功。
- **真题回归**：`run_regression.py --core v2\core\target\release\ctfkit-core.exe` → **30/30 PASS（73.97s）**，36 文件 / 5,576,613 B。
- **CLI/manifest**：`ctfkit-core version` → `2.1.0-beta4.1`；`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-beta4.1 OK`。
- **发布件**：manifest **363 工具 / 115 契约 / 14 包 / `2.1.0-beta4.1`**，SHA-256 `229164c5e23c32e4a244a1ad3301bbf4328cf2e041c88d43da17f4e5a80da46c`；14 包 SHA-256 全回填且与 `releases_v2.1.0-beta4.1` 实测 0 不匹配（总 2,778,410 B）；`CTFkit-2.1.0-beta4.1-x64.msi` 9,014,988 B / SHA-256 `3008a1aa52f6b7eb3e9895eccb263fd30dbdedb5155004ba48597abe23ca62c9` + 14 zip + `SHA256SUMS.txt`（15 行）。
- **真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{4734FE86-B6F6-4206-906D-0954384DCFE1}`），exe FileVersion/ProductVersion `2.1.0-beta4.1`，安装目录 manifest SHA-256 与仓库一致，6 个内核脚本 SHA-256 与仓库一致；安装版 GUI 首页浅色主题正常、手动做题 363 工具、`kernel_qemu_launch` 详情含 `--arch` 下拉 + 可见自定义输入框、Ctrl+K 命令面板显示「当前 2.1.0-beta4.1 · 最新 2.1.0-beta4」、插件面板资产名 `ctfkit-2.1.0-beta4.1-*.zip`；真实输入 arm64 Image + rootfs.ext4 + `kaslr=off` 合成夹具与自定义题型 `kernel_qemu` 生成 Plan **5/5 步完成、29 项事实（878ms）**，消息确认跳过 cpio 解包并走 `-drive`，工作区实测写出 `run.sh`（650 B）/`run.ps1`（641 B）/`kernel.gdb`（369 B）/`launch.json`（2617 B）/`exp.c`（2368 B）/`Makefile`（182 B）/`notes.md`（1105 B），`launch.json arch=arm64`、`args[0]=qemu-system-aarch64.exe`、`disk=rootfs.ext4`，`exp.c` banner `arch=arm64 kaslr=off`；安装版脚本直接验证 `kernel_triage` 输出 `arch=arm64/kaslr=false/ext_image`、`launch` 输出 `arch=arm64/qemu-system-aarch64.exe`、假 QEMU panic 时 `--run` exit 1 且 `ok=false/error` 含 panic；静默卸载 exit 0，保留 `CTFkit 1.13.4`；报告/截图/日志 `screenshots_v2.1.0-beta4.1_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta4.1` tag，GitHub Release 预发布（补丁版 patch，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2027-01-01 · 2.1.0-beta4 次版本预发布：D 内核 QEMU + 整合（minor）

### 本轮完成
- **内核 QEMU 5 工具（`v2/tools/kernel/33_kernel_qemu/`）**：`kernel_common.py`（flag 提取、gzip/bzip2/xz 解压、newc cpio 解析、内核镜像/rootfs 魔数识别、QEMU 查找与版本读取）；`kernel_triage`（题目目录/单文件静态分诊：bzImage HdrS、ARM64 Image、vmlinux banner、cpio/ext rootfs、.ko 模块、config 与 `run.sh -append` 保护开关 kaslr/smep/smap/kpti/stack_canary/kallsyms/static_usermodehelper/slab_freelist_random/hardened_usercopy，输出 kind/kernel/rootfs/assets/protections/cmdline/script_hints/recommended_tools/flags/summary/hints）；`kernel_rootfs_scan`（newc cpio 解压解析：entries/init_files/suid_files/interesting_files/flags，`--out` 安全解包拒绝 `../` 与绝对路径、不创建符号链接）；`kernel_qemu_env`（探测 qemu-system-x86_64/i386/aarch64 与 KVM 加速建议，不启动虚拟机）；`kernel_qemu_launch`（自动发现内核/rootfs/run.sh，`--protections full|off|debug|no-kaslr,no-smep,...`，默认 dry-run 生成 run.sh/run.ps1/launch.json/kernel.gdb 到 `--out-dir`，`--run` 才启动并检测 boot/panic/flag，未装 QEMU 时 dry-run 仍 ok、`--run` exit 2 但仍保留脚本，`--qemu` 可显式指定）；`kernel_exp_template`（route auto/modprobe_path/core_pattern/commit_creds/ret2usr，auto 规则：SMEP/SMAP 均关 → ret2usr，STATIC_USERMODEHELPER=on → core_pattern，否则 modprobe_path；生成 exp.c/Makefile/notes.md）。
- **测试**：`v2/tests/test_beta4_kernel_tools.py` 6 passed（现场合成 bzImage/rootfs/ko/config/run.sh、cpio 路径穿越、ext 镜像、保护组合、debug `-s -S`、假 QEMU `.bat` 的 `--run` 输出检测、4 路线与 auto）；beta3 两个测试脚本回归 12 + 7 passed，共 25。
- **Manifest/打包**：`build_manifest_v2.py` 版本 `2.1.0-beta4`、资产名全切，新增 `BETA4_TOOLS`（5 个 `kernel` 分类、`kernel-qemu-kit`、全部 select `allow_custom=true` 带 options）与 `KERNEL_QEMU_CONTRACTS`（5 个 pwn 方向契约）；`build_release_packages.py` pwn 包加入 `v2/tools/kernel`，offline-full 自动包含；`manifest.v2.json` 363 工具 / 115 契约 / 14 包；14 包 SHA-256 全回填与实测一致（总 2,776,246 B），pwn 与离线全量包含 `v2/tools/kernel/33_kernel_qemu` 全部 6 脚本。
- **Rust Plan 引擎**：`plan.rs` 链元 24 → 25 新增 `kernel_qemu`（family pwn，probe `kernel_triage`，base 0.70，cost 3.5，关键词 kernel/内核/qemu/bzImage/vmlinux/rootfs/initramfs/cpio/vmlinuz/.ko/内核模块/驱动/内核提权）；别名归一化；`LOCAL_FILE_EXTS` 增 `.ko/.cpio/.vmlinuz/.ext4`，`looks_like_file_path` 支持目录；文件模式关键词 +0.34、扩展名 +0.12；`plan_probe_evidence` 内核分支；本地文件校验对 `kernel_qemu` 放行目录；dispatch 接 `stage_kernel_qemu`。`plan_rev_pwn.rs` 新增 `pstate` 与 `stage_kernel_qemu`（复用/补跑 `kernel_triage` → flags 提前 FlagFound → 写 kernel.* 事实 → rootfs 非空时 `kernel_rootfs_scan` 到 `scripts/kernel_rootfs`，命中 flag 立即 FlagFound → `kernel_qemu_env` → `kernel_qemu_launch` 到 `scripts/qemu`（按 triage off 项拼 protections no-*，写 qemu_script/gdb/cmdline/command/arch/available/summary，未找到镜像记 kernel.qemu_error 继续）→ `kernel_exp_template` 到 `scripts/kernel_exp`（route=auto，写 route/exp_path/exp_summary）→ followups 与 Done 汇总）。
- **前端**：`types.ts` `WebChain` 增 `kernel_qemu`；`logic.ts` `FILE_CHAINS` 9 → 10、题型选项 24 → 25、`expectedFactsForChain`（`target.file/kernel.kind/kernel.version/kernel.rootfs/kernel.qemu_script/kernel.exp_path/kernel.route/kernel.followups`）、`isLocalFilePlanType` 与本地文件扩展；`mock.ts` `buildMockLocalPlan` 增 `useKernel` 分支（5 工具 Mock 动作、保护/路线推断、生成 `scripts/qemu/run.sh` 与 `scripts/kernel_exp/exp.c` 产物并登记 artifacts，状态 `done`）；`rev-pwn.test.ts`/`logic.test.ts` 同步计数并新增内核测试；版本/资产名统一 beta4；`environment.test.ts`/`layout.test.ts` 版本断言同步。

### 验证（Windows 本机，2027-01-01）
- **Python**：`python v2\tests\test_beta4_kernel_tools.py -v` → **6 passed / 0 failed**；beta3 回归 `test_beta3_reverse_tools.py` 12 passed、`test_beta3_pwn_heap_tools.py` 7 passed（合计 25 passed）。
- **Rust 全量**：`cargo test` → **51 lib + 1 CLI + 31 invariants = 83 passed / 0 failed**（新增 `plan_engine_kernel_qemu_triage_rootfs_launch_template_end_to_end`：目录夹具走 5 工具 → Done + 生成 run.sh/launch.json/kernel.gdb/exp.c/Makefile + facts/route=modprobe_path；rootfs 含 flag → FlagFound；manifest 测试 363 工具/`2.1.0-beta4`/beta4 契约/select allow_custom 全过；已先修复本地文件校验放行内核题目录与 `pstate` 辅助函数）。
- **前端**：`npm test -- --run` → **74 passed（9 files）**；`npm run check` → **0 errors / 27 warnings**；`vite build` 成功。
- **真题回归**：`run_regression.py --core v2\core\target\release\ctfkit-core.exe` → **30/30 PASS（59.19s）**，36 文件 / 5,576,613 B。
- **Manifest/发布件**：**363 工具 / 115 契约 / 14 包 / `2.1.0-beta4`**，manifest SHA-256 `87a1b1b38724eb89e6eba6436fe08a23775fa31beda215d9ded6890be228bdb0`；14 包 SHA-256 全回填与 `releases_2.1.0-beta4` 实测一致（总 2,776,246 B）；`CTFkit-2.1.0-beta4-x64.msi` 9,014,988 B / SHA-256 `7af29824f9ae141910b38e80930dae31a6fb14a31270b9c8c744f6d039ce9d39` + 14 zip + `SHA256SUMS.txt`（15 行）；`ctfkit-core version` → `2.1.0-beta4`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-beta4 OK`。
- **真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{1664A1BB-0FD9-4032-B976-1C60DB69CA80}`），exe FileVersion/ProductVersion `2.1.0-beta4`，安装目录 manifest SHA-256 与仓库一致；安装版 GUI 实拍首页、手动做题「363 工具」、`kernel_triage` 详情（内核题静态分诊，等价命令行 `python scripts/v2/tools/kernel/33_kernel_qemu/kernel_triage.py --max-mb 64 --json`）、插件面板 beta4 资产与 Pwn 包描述「栈/堆/格式化串/ROP + 内核 QEMU 编排（triage/rootfs/launch/template）」、命令面板显示当前 `2.1.0-beta4`；真实输入合成内核题目录 + 自定义题型 `kernel_qemu` 生成 Plan：6/6 步完成、33 项事实，消息显示 `内核 QEMU Plan 完成：识别 bzImage（Linux 5.15.0-ctf）+ rootfs.cpio.gz，init=init，rootfs 3 个文件；已执行 kernel_triage → kernel_rootfs_scan → kernel_qemu_env → kernel_qemu_launch → kernel_exp_template；已生成 scripts/qemu/run.sh（本机未检测到 QEMU）与 scripts/kernel_exp/exp.c（路线 modprobe_path）…QEMU 未安装: run.sh / launch.json / kernel.gdb 已生成`；临时工作区实测写出 `scripts/qemu/run.sh`（616 B）/`run.ps1`（596 B）/`kernel.gdb`（360 B）/`launch.json`（2490 B）与 `scripts/kernel_exp/exp.c`（2349 B）；静默卸载 exit 0，安装目录与 CTFkit 2.0 ARP 移除，保留 `CTFkit 1.13.4`；报告/截图/日志 `screenshots_v2.1.0-beta4_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta4` tag，GitHub Release 预发布（次版本 minor，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2027-01-01 · 2.1.0-beta3 次版本预发布：D Reverse 深度 + Pwn 堆（minor）

### 本轮完成
- **Reverse 深度 7 工具（`v2/tools/reverse/19_deep/`）**：`rev_deep_triage`（`deep_triage.py`，多载体静态分诊：ELF/PE/Mach-O、APK/Flutter、Godot PCK、Unity/IL2CPP、.NET、PyInstaller、WASM、ZIP/归档/脚本等；输出 `primary/family/carriers/recommended_tools/flags/hint`，原生二进制自动追加 `rev_ghidra_headless`）；`rev_godot_pck`（GDPC 目录/提取/flag）；`rev_unity_meta`（global-metadata.dat 版本与字面量线索）；`rev_dotnet_meta`（PE CLI/BSJB 流与 #US 串）；`rev_pyinstaller_scan`（MEI cookie/CArchive/PYZ）；`rev_flutter_scan`（APK libflutter/libapp/AOT 线索）；`rev_ghidra_headless`（查找本机 analyzeHeadless，调用 `ghidra_scripts/DumpDecomp.java` 导出反编译与函数数，未安装给提示，不执行目标）；全部标准库、`--json`、离线静态。
- **Pwn 堆 4 工具（`v2/tools/pwn/82_pwn_heap/`）**：`heap_common.py`（flag 扫描、glibc 版本解析/从 libc banner 或符号识别、特性推断）；`pwn_heap_triage`（复用 `elf_checksec.py`，堆/I/O/危险导入动态符号、菜单操作、7 种堆技术候选评分、`--libc` 或 ELF GLIBC 下限、tcache/tcache_key/hooks/safe-linking 特性）；`pwn_heap_planner`（auto 及 tcache_poison/fastbin_dup/unsorted_leak/uaf/house_of_force/fsop/largebin_attack，按 ops/glibc 特性选路线与目标，步骤/pitfalls）；`pwn_safe_link_calc`（encode/decode `target ^ (addr >> 12)`，32/64 位、on/off）；`pwn_heap_template`（按技术/版本生成可 compile 的 pwntools `scripts/exp.py` 骨架，含 `SAFE_LINKING/HOOKS_AVAILABLE` 与 helper）。
- **测试**：`v2/tests/test_beta3_reverse_tools.py` 12 passed；`v2/tests/test_beta3_pwn_heap_tools.py` 7 passed（现场构造最小 ELF/libc 文本，子进程真实执行）。
- **Manifest/打包**：`build_manifest_v2.py` 版本 `2.1.0-beta3`、资产名全切，新增 11 个 beta3 工具 + 契约（358 工具 / 110 契约 / 14 包）；`build_release_packages.py` pwn/reverse 方向包加入 `v2/tools/pwn` 与 `v2/tools/reverse`，离线全量包自动包含；14 包 SHA-256 回填并实测一致。
- **Rust Plan 引擎**：`plan.rs` 链元 22 → 24，新增 `reverse_deep` / `pwn_heap` 元数据、别名、heap 强关键词加权与 pwn 家族 retain、probe 评分证据与执行分发；`plan_rev_pwn.rs` 新增 `stage_reverse_deep`（复用/补跑 `rev_deep_triage` → flags 直接命中或按白名单截断执行载体工具/`rev_ghidra_headless`/`strings_scan` 兜底，写 facts）与 `stage_pwn_heap`（`pwn_heap_triage` → 写 pwn 事实 → `pwn_heap_planner` → `pwn_heap_template` 写 `scripts/exp.py` 并登记产物）；`manifest.rs` 修复 `allowCustom` 反序列化（rename + alias）；`invariants.rs` 同步 358 工具 / `2.1.0-beta3` 并新增 3 个端到端测试 + select allow_custom 断言。
- **前端**：`types.ts`/`logic.ts` 增加 `reverse_deep`/`pwn_heap`（`FILE_CHAINS` 7 → 9、题型选项 22 → 24、`expectedFactsForChain`、`isLocalFilePlanType`）；`mock.ts` 两个完整 Mock Plan 分支（Reverse 深度载体映射、Pwn 堆 glibc 特性与技术/目标/exp.py 产物）；`rev-pwn.test.ts`/`logic.test.ts` 同步计数并新增 2 个测试；版本/资产名统一 beta3。

### 验证（Windows 本机，2027-01-01）
- **Python**：`python v2\tests\test_beta3_reverse_tools.py` → **12 passed / 0 failed**；`python v2\tests\test_beta3_pwn_heap_tools.py -v` → **7 passed / 0 failed**；相关脚本/测试 `py_compile` 通过。
- **Rust 全量**：`cargo test` → **51 lib + 1 CLI + 30 invariants = 82 passed / 0 failed**（新增 Reverse 深度 Godot/Flutter flag、Pwn 堆 2.31 端到端、Pwn 堆 2.35 stdout/FSOP 模板三测试全部通过；manifest 测试 358 工具/`2.1.0-beta3`/beta3 契约/allow_custom 全过）。
- **前端**：`npm test -- --run` → **73 passed（9 files）**；`npm run check` → **0 errors / 27 warnings**；`vite build`/`tauri build -- --bundles msi` 成功。
- **真题回归**：`run_regression.py` → **30/30 PASS（46.00s）**，36 文件 / 5,576,613 B。
- **Manifest/发布件**：**358 工具 / 110 契约 / 14 包 / `2.1.0-beta3`**，manifest SHA-256 `5a104cd0e031823d3b846c027ad40fc9179502e4f2d95b44889fed62378f6bc5`；14 包总 2,717,780 B，SHA-256 全回填与 `releases_v2.1.0-beta3` 实测一致；pwn/reverse/离线全量包确认包含 11 个 beta3 工具与 `DumpDecomp.java`；`CTFkit-2.1.0-beta3-x64.msi` 8,964,883 B / SHA-256 `53f3582424f5a38f2710cc30fc62e6b1c346610b096237f746f2d4e3a3fed808` + 14 zip + `SHA256SUMS.txt`（15 行）；`ctfkit-core manifest-check` → `schema=2 tools=358 packages=14 version=2.1.0-beta3 OK`。
- **真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{DAB85F7F-0CEE-49C1-84F2-A0B480D25866}`），exe FileVersion/ProductVersion `2.1.0-beta3`；安装目录 manifest 与仓库字节一致；安装版 GUI 实拍首页、手动做题「358 工具」、`pwn_heap_triage` 与 `rev_deep_triage` 详情及等价命令行；真实输入堆 ELF + 题型 `pwn_heap` 生成 Plan，4/4 步完成（`tcache_poison → __free_hook`，glibc 2.31(min)，safe-linking=False，已生成 `scripts/exp.py`，事实 24 项）；静默卸载 exit 0，安装目录与 CTFkit 2.0 ARP 移除，保留 `CTFkit 1.13.4`；报告/截图/日志 `screenshots_v2.1.0-beta3_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta3` tag，GitHub Release 预发布（次版本 minor，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2027-01-01 · 2.1.0-beta2.1 补丁版预发布：beta2 环境/更新面板打磨（patch）

### 本轮修复（累计 4 个 bug）
- **Bug 1 核心 Python 依赖未计入必需项**：`v2/core/src/envprobe.rs` 将核心 Python 包（z3-solver / sympy / pwntools / capstone / pycryptodome）`required` 改为 `true`；缺核心依赖时 `summary.required_missing` / `all_required_ok` 与 TopBar 环境徽标、摘要「缺失必需项 N」一致提示；`EnvironmentPanel.svelte` 徽标优先按 `required + category=python` 显示「核心 · 未安装」（未装 Python 时不再降级成「可选」）；`mock.ts` 与 `environment.test.ts` 同步，Rust 单测断言核心包 `required` 与 `required_missing` 一致。
- **Bug 2 核心依赖补齐数量误算可选包**：`EnvironmentPanel.svelte` 新增 `corePythonMissing`，只统计 `category=python && required && !found`；聚合 pip 命令与「Python 核心依赖待补齐 N 项」严格一致；Mock 4 个 Python 缺项（2 核心 + 2 可选）测试断言标题 2 项、命令 `python -m pip install pwntools capstone`，可选 openvino 仍显示「可选 · 未安装」。
- **Bug 3 环境摘要重复系统名与原始 UTC 时间**：`EnvironmentPanel.svelte` 新增 `osSummary` 去重系统前缀（Windows → `Windows 10.0.26200.6584`，macOS/Linux 同理）与 `fmtIsoTime` 将 `generated_at` 格式化为本地 `YYYY-MM-DD HH:mm`（与更新「上次检查」风格一致）。
- **Bug 4 更新徽标遮挡环境徽标 + 双徽标挤压顶栏**：`TopBar.svelte` 两个徽标改为独立 `{#if}`，并输出 `topbar dual-status` 类；`app.css` ≤1280px 收紧顶栏间距与视图导航、≤1365px 双徽标时收起信息密度文字，品牌与 6 个视图导航完整显示；`environment.test.ts` 断言更新与环境徽标同时存在、环境数字 2 与 `.topbar.dual-status`。
- **版本**：14 个版本号文件统一 `2.1.0-beta2.1`（WiX 版本保持数字 `2.1.0`）；`update.rs` 新增 `beta2 < beta2.1 < beta3` 与 `is_prerelease("2.1.0-beta2.1")` 测试。

### 验证（Windows 本机，2027-01-01）
- **Rust 全量**：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **51 lib + 1 CLI + 27 invariants = 79 passed / 0 failed**（invariants 177.87s）。
- **前端**：`npm test -- --run` → **71 passed（9 files）**；`npm run check` → **0 errors / 27 warnings**；`npm run build`/`tauri build -- --bundles msi` 成功。
- **Manifest/发布件**：manifest **347 工具 / 99 契约 / 14 包 / `2.1.0-beta2.1`**，SHA-256 `5ad33e3c895ec4129cddfca3769090d9608587dd84ef5ee0b9ea64a9bc5862c9`；14 包 SHA-256 全回填（总 2,608,341 B）；`releases_v2.1.0-beta2.1/CTFkit-2.1.0-beta2.1-x64.msi` 8,884,880 B / SHA-256 `aa17a431cedcca693a09145d483f949b3700af276996a78310e4f95df4f373fc` + 14 zip + `SHA256SUMS.txt`（15 行，逐项校验 0 失败）。
- **真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{D571C3FA-22F5-42BD-8D53-A4EF86552E49}`），exe FileVersion/ProductVersion `2.1.0-beta2.1`，安装目录 manifest 与仓库一致，`manifest-check` → `schema=2 tools=347 packages=14 version=2.1.0-beta2.1 OK`；GUI 实测环境页「缺失必需项 3」、`Windows 10.0.26200.6584`（无重复前缀）、本地探测时间、「Python 核心依赖待补齐 3 项」与三行 pip 命令、三个核心缺项标「核心 · 未安装」；注入模拟新版缓存后 TopBar 同时显示更新「新」与环境「3」徽标、品牌 `CTFkit` 与 6 导航完整、点击更新徽标直达环境与更新页（`发现新版` v2.1.0-beta3）；静默卸载 exit 0，保留 `CTFkit 1.13.4` 不动，清理安装目录与 AppData 测试缓存。报告/截图/日志：项目目录 `screenshots_v2.1.0-beta2.1_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta2.1` tag，GitHub Release 预发布（补丁版 patch，16 附件），未动 `main`。

## 2027-01-01 · 2.1.0-beta2 次版本预发布：C 环境探测与更新

### 本轮完成
- **C1 Rust 环境探测 `v2/core/src/envprobe.rs`**：只读探测 Python、Node.js、curl、GCC/G++/GDB/objdump/make/Java/Git（Unix 另含 readelf）与 10 个 Python 依赖（z3-solver/sympy/pwntools/capstone/pycryptodome 核心，numpy/onnxruntime/openvino/openvino-genai/tokenizers 可选），Python 依赖用一次子进程 `find_spec` + `importlib.metadata.version` 批量探测；缺失项按平台生成 Windows winget / macOS brew / Linux apt 安装命令，核心 Python 包缺失聚合 `python -m pip install ...`；`EnvReport/EnvItem/EnvCategory/EnvSummary`；Windows 版本用 `cmd /U /C ver` UTF-16LE 解码避免中文系统乱码，二进制路径不截断；5 单测；CLI 新增 `ctfkit-core env`。
- **C2 Rust 更新检查/下载 `v2/core/src/update.rs`**：SemVer + 预发布通道（beta2<beta10<正式版）、GitHub Releases API（系统 curl）、6 小时本地缓存（原子写；失败回退旧缓存并标错误）、MSI 资产选择（x64 + ctfkit 优先）、GitHub 官方域名 HTTPS 校验（`api.github.com` 仅 releases/assets 资产端点）、文件名净化、SHA-256 校验（`finalize_download` 不匹配或校验格式无效均清理 `.partial`）、已有目标哈希匹配复用；`UpdateAsset` 同时记录 `url` 与 `api_url`，下载优先走 API 资产端点（`Accept: application/octet-stream`，规避本机 `github.com` 直链超时）；`download_update` 只下载校验不运行安装包/不提权；6 单测 + 真实 API 资产下载冒烟（8,786,576 B SHA-256 匹配、复用、错误摘要清理）；CLI 新增 `update-check [--include-prerelease|--stable] [--force] [--json]`。
- **C3 Tauri 命令**：`AppState` 增加 `update_cache`（`CTFKIT_UPDATE_CACHE` → app_local_data_dir/update-cache.json → repo/v2/.update-cache.json）与 `download_dir`（`CTFKIT_DOWNLOAD_DIR` → app download_dir → repo/downloads）；注册 `env_probe`/`update_check`/`update_download`/`reveal_update_file`（校验文件在下载目录内；Windows 打开所在文件夹、macOS `open -R`、Linux `xdg-open`）。
- **C3 前端环境与更新面板**：新增 `EnvironmentPanel.svelte` 并接入 `SettingsDialog` 第 6 页签「环境与更新」（应用版本与更新卡：当前/最新版本、缓存标记、时间、更新通道、检查更新、打开发布页、更新说明、下载 MSI、校验结果、打开所在文件夹、手动安装提示；本机运行环境：分类摘要、必需项齐全/缺失、Python 核心依赖补齐命令、三组环境项、缺失项安装提示/命令、逐项与分组复制、只读说明）；`store.svelte.ts` 增加 `SettingsTab='environment'`、`ctfkit.updatePrerelease`、启动后台探测/检查与全部方法；`TopBar.svelte` 增加更新「新」徽标与环境缺失徽标；`CommandPalette.svelte` 增加打开 环境与更新 / 检查应用更新 / 重新探测本机环境 3 条命令；`app.css` 徽标与状态按钮样式；`mock.ts` 环境报告与更新模拟；新增 `environment.test.ts` 4 测试。
- **时间盲注稳健性**：`scripts/web/05_time/time_engine.py` 小睡眠改为 `small_sleep = sleep_secs < 0.5` 标志并保持串行；`ask()` 先取 3 次中位数，3 次跨界时补 2 次取 5 次中位数；`invariants.rs` 的 `sqli_time` 改用 `seconds=0.6, repeat=1` 覆盖并发快路径（192.20s 全量 invariants 通过）。
- **版本/Manifest**：版本统一 `2.1.0-beta2`；manifest **347 工具 / 99 契约 / 14 包 / `2.1.0-beta2`**（14 包 SHA-256 全回填，14 zip 总 2,608,328 B）。

### 验证（Windows 本机，2027-01-01）
- **Rust 全量**：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **51 lib unit + 1 CLI unit + 27 invariants = 79 passed / 0 failed**（invariants 184.00s）；`cargo check --manifest-path v2\app\src-tauri\Cargo.toml` 通过。
- **前端**：`npm test -- --run` → **71 passed（9 files）**；`npm run check` → **0 errors / 27 warnings**；`npm run build` 成功。
- **CLI 实测**：`ctfkit-core env` 本机 20 项（运行环境 3/3、CTF 工具链 4/7、Python 依赖 7/10，必需项 0 缺失，`os_version=Windows 10.0.26200.6584`，长路径完整）；`ctfkit-core update-check` 当前 `2.1.0-beta2` 已是最新（最新 Release `v2.1.0-beta1`，含预发布通道）。
- **打包/真机验收/发布**：`releases_v2.1.0-beta2/CTFkit-2.1.0-beta2-x64.msi` 8,880,784 B / SHA-256 `6d3897fca1b5719ea962bbf001030bb5bf5a1b363d806344b630ba7653635268` + 14 zip + `SHA256SUMS.txt`（15 行，14 zip 总 2,608,328 B）。真机（PC-20261228QECA）静默覆盖安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{BD17CFB7-9F17-4AC1-BFD2-9DBFE9CE95C6}`），exe FileVersion/ProductVersion `2.1.0-beta2`，安装目录 manifest SHA-256 `700767bd57daf04a8392c9bdbe4921eb37a0d3fad1d080d1eae604c4064a2b77` 与仓库一致，`manifest-check` → `schema=2 tools=347 packages=14 version=2.1.0-beta2 OK`；GUI 实测设置 6 页签、环境与更新页真实探测与检查更新（当前 beta2 / 最新 beta1 / 通道切换仅正式版显示 v2.0.1）、核心缺项「核心 · 未安装」、单条/分组复制剪贴板校验、注入模拟新版缓存后的 TopBar「新」徽标/更新面板/下载校验复用路径（toast 8.38 MB SHA-256 校验通过、长路径换行、打开文件夹按钮）；静默卸载 exit 0 且保留 `CTFkit 1.13.4`，清理验收残留。`v2` 分支提交推送并打 tag `v2.1.0-beta2`，GitHub Release 预发布（16 附件）；未动 `main`。报告/截图/日志：项目目录 `screenshots_v2.1.0-beta2_accept/REPORT.md`。

## 2027-01-01 · 2.1.0-beta1 次版本预发布：A 做题档案/1.x 导入 + B 自动化提速 + 30 题真题回归

### 本轮完成
- **A · Rust 做题档案与 1.x 迁移**：新增 `v2/core/src/archive.rs`（`ArchiveStore` 本地 JSON 档案 `<root>/entries/<fnv64(id)>.json` 原子写 + `favorites.json`；`archive_from_session` / `archive_manual_run` / `archive_lab_result`；1.x `scan_legacy_dir` 只读容错扫描 `tool_favorites.json`、`runs/*/meta.json`+`stdout.txt`、`academy_progress.json`、`lab_progress.json`；`import_legacy` 幂等导入、id 前缀 `legacy-run-*` / `legacy-academy-progress` / `legacy-lab-progress`；`render_archive_markdown` / `export_entry` MD/JSON；3 单测）。`v2/app/src-tauri/src/lib.rs` 增加 `AppState.archive_dir`（env `CTFKIT_ARCHIVE_DIR` → app_local_data_dir/archive → repo/v2/.archive），`run_tool`/`run_script` 与全部 `plan_*` 自动归档，注册 `archive_list/get/delete/toggle_favorite/export/scan_legacy/import_legacy/favorites/toggle_tool_favorite/save_lab` 共 10 个命令。
- **A · 前端做题档案与收藏**：新增 `ArchiveView.svelte`（统计 chips/搜索/来源筛选/仅收藏/列表+详情/收藏/重开 Plan/打开工具/打开靶场/导出 MD·JSON/二次确认删除/1.x 导入弹窗：目录输入+选文件夹+扫描预览 4 统计+明细+候选目录+错误+确认导入）；`TopBar` 第 6 tab「档案」；`CommandPalette` 增加打开做题档案/从 1.x 导入命令；`ToolboxView` 工具收藏星标与「仅收藏（N）」筛选；`LabView` 监听 `labFocusId` 定位；`store.svelte.ts` 归档状态/方法/自动归档钩子/`archiveLabSubmit`；`mock.ts` 档案与迁移内存实现/演示数据/自动归档模拟；`archive.test.ts` 6 个前端测试，`layout.test.ts`/`views.test.ts` 同步 6 tabs/命令/版本。
- **B1 · 时间盲注并行加速**：`scripts/web/05_time/time_engine.py` `Timed` 新增 `--workers`（1–8 默认 3，按字符位置 ThreadPoolExecutor/as_completed 并发、长度阶段串行）；`sleep_secs < 0.5` 启用 reliable 模式强制 `workers=1` 并固定取 3 次耗时中位数 `samples[1] > threshold`，JSON 输出 `workers`；`scripts/manifest.json` 与 `build_manifest_v2.py` 增加 `workers` 参数并让 time_engine contract 消费 `web.time_workers`；不变量 `web_chains_end_to_end_on_local_lab` 的 sqli_time 改用 `seconds=0.15, repeat=1` 覆盖 reliable。本机默认 Plan `/vuln/time?id=1` 实测 **38.75s** 命中 `flag{l4b_union_1s_e4sy}`（time_calibrate 2.4s + time_engine 35.56s，3 workers，旧串行约 90–100s）。
- **B2 · auto_scan 纳入 Plan**：修复 `scripts/web/20_scan/auto_scan.py` 末行 `json_out(dict, path)` 参数顺序；`build_manifest_v2.py` 新增 `auto_scan` contract（scan=true / json_file_arg=json / timeout_s=90 / 消费 target.url、target.param），契约 98→99。`plan.rs` 新增 `auto_scan_chain_for` 映射、`plan_apply_auto_scan_hits`（确认 +0.22 conf/+0.30 diff、疑似 +0.12/+0.15，已有 Hypothesis 追加 `auto_scan` 证据并重算 score，缺失候选补入 `source="auto_scan"`，裁剪 `max_candidates_per_round.clamp(2,16)`，清理探针悬空边）、`plan_run_auto_scan_if_auto`（仅 auto/空题型 + HTTP URL + 无 `n-autoscan` 节点时在节点 1 插入 kind=probe/tool=auto_scan depends n-root，预算 requests+1/cost+1.0，facts `web.auto_scan_hits`/`web.auto_scan_note`，失败降级不阻断）；`plan_start_with_budget` 与 `plan_resume` 无 active_hypothesis 分支在语义先验前调用；探针结算前保留 `auto_scan` 证据/信号不被覆盖；显式 `sqli` 等跳过。新增不变量 `plan_engine_auto_scan_precheck_weights_hypotheses_and_respects_explicit_chain` 5.23s 通过（auto 断言 n-autoscan 节点 ok、auto_scan action ok、web.auto_scan_hits 含 SQL 注入、detected.reason 含 auto_scan、evidence/signals 保留 auto_scan、预算/DAG 合法；显式 sqli 无 auto_scan 节点/事实并正确 flag）。
- **B3 · 真题回归 20→30 题**：`v2/regression/manifest.json` 升 v1.1.0，新增 10 题（Mr-Worldwide、The Numbers、Flags、asm1、asm2、Forky、vault-door-3、vault-door-training、unzip、Irish-Name-Repo 2）与 `picoctf2019-irish-name-repo-2/harness.py`（SQLite 回放 + 独立 OR 关键字 WAF 拒绝 `OR 1=1`，ORDER BY/UNION SELECT 打通，公开 writeup flag `picoCTF{m0R3_SQL_plz_4273553e}`）；资产 30 题 / 36 文件 / 5,576,613 B（5.32 MB），分布 Crypto 8 / Misc 4 / Reverse 9 / Pwn 3 / Traffic 3 / Web 3；新增 asm2 从 sajjadium 固定 commit 拉取并纳入校验；更新 `v2/regression/README.md`、`RESULTS.md`。
- **flag 正则误报修复**：长随机凯撒密文试探中出现 `nss{o}` 被旧 `nss` 前缀当 flag 的误报；`flags.rs`、`solver.rs`（5 处内嵌 `FLAG_RE`）、`v2/tools/web/wc.py`、`v2/app/src/lib/logic.ts` 将 `nss` 改为完整 `nssctf`（保留 `NSSCTF{...}`，拒绝随机 `nss{...}`），补 Rust 单测 `rejects_random_nss_fragment_but_keeps_nssctf_flags` 与前端 `logic.test.ts` 正反例。
- **版本统一 `2.1.0-beta1`**：前端 `package.json` / `package-lock.json` / `mock.ts` / `TopBar`，Tauri `Cargo.toml` / `Cargo.lock` / `tauri.conf.json`（`version=2.1.0-beta1`，WiX `version=2.1.0` 满足数字版本格式）/ `lib.rs`，Rust core `Cargo.toml` / `Cargo.lock` / `lib.rs` / `invariants.rs`，`build_manifest_v2.py` 全部统一 `2.1.0-beta1`。
- **Manifest 与发布件**：`manifest.v2.json` 为 **347 工具 / 99 契约 / 14 包 / `2.1.0-beta1`**（14 包 SHA-256 全回填，SHA-256 `26793E5EC2F21133783A2DBF5A3E14FA2A6253F24D43762D6797AB3EF5CAD908`）；`releases_v2.1.0-beta1/CTFkit-2.1.0-beta1-x64.msi`（8,786,576 B，SHA-256 `4fc627206a75a1c3f8e274f6c909c83c336e55aafbe77768c42e51deb19b56c9`）+ 14 个 `ctfkit-2.1.0-beta1-*.zip`（总 2,608,014 B）+ `SHA256SUMS.txt`（15 行）。
- **真机验收（PC-20261228QECA）**：MSI 静默安装 exit 0（401 files / 30,538,888 B，`C:\Program Files\CTFkit 2.0`；ARP `CTFkit 2.0 / 2.1.0 / axiuci`，ProductCode `{0A230938-8FC1-4021-9AB3-96B9B73D8082}`）；安装目录 manifest 与仓库字节一致，`time_engine.py` 含 `--workers`、`auto_scan.py` 为修复版；exe FileVersion/ProductVersion `2.1.0-beta1`；启动窗口标题 `CTFkit 2.0`、Responding=True；真实鼠标点击第 6 tab「档案」展示空态，打开「从 1.x 导入」自动扫描无数据，在向导输入合成 1.x 目录（2 收藏/1 运行带 flag/2 学院/1 靶场）扫描预览真实 Rust 后端返回 2/1/2/1 与摘要，确认导入 toast 显示收藏 +2、运行 1、学院 2 步、靶场 1 关、新增档案 3 条，档案页展示 3 条/1 flag/3 条 1.x，`%LOCALAPPDATA%\com.better.ctfkit\archive` 实际写入 `favorites.json` + 3 entry；静默卸载 exit 0，安装目录与 CTFkit 2.0 ARP 移除，清理验收临时 fixture 与测试 archive。报告/截图/日志见项目目录 `screenshots_v2.1.0-beta1_accept/REPORT.md`。

### 验证（Windows 本机，2027-01-01）
- **真题回归**：30/30 PASS，36 文件 / 5,576,613 B，47.89s。
- **Rust 全量**：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **41 lib unit + 1 CLI unit + 27 invariants = 69 passed / 0 failed**（invariants 195.55s）。
- **前端**：`npm test -- --run` → **67 passed（8 files）**；`npm run check` → **0 errors / 27 warnings**；`npm run build` 成功；`cargo check --manifest-path v2\app\src-tauri\Cargo.toml` 通过。
- **CLI/Manifest**：`ctfkit-core version` → `2.1.0-beta1`；`manifest-check` → `schema=2 tools=347 packages=14 version=2.1.0-beta1 OK`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta1` tag，发布 GitHub Release `v2.1.0-beta1` 次版本预发布（`prerelease=true`；MSI + 14 zip + SHA256SUMS.txt 共 16 附件），未动 `main`。

## 2027-01-01 · 2.0.1 补丁版节点：3 个真实 bug 修复、全量回归与 Windows MSI/14 包发布

### 本轮完成（累计 3 个 bug 统一升 patch）
- **bug 1 · 全局输入纯描述误带旧目标/附件**：`v2/app/src/lib/store.svelte.ts` 的 `startPlanFromGlobal` 原先仅在解析到 target/attachment 时互斥清空；纯题目描述分支保留 `PlanView` 默认靶场 URL 或上次附件，`startPlan` 先对默认 `http://127.0.0.1:8899/vuln/get?id=1` 走 `check_target` 授权/探测。现增加 else 分支同时清空 `planTarget` / `planAttachment`，纯描述独立生成 Plan。新增 `v2/app/src/lib/regression-201.test.ts`（`plan_start` 收到 target/attachment 为空且不调用 `check_target`）。
- **bug 2 · 语义先验权重 0 被重置为 0.05**：`store.svelte.ts` `normalizeNpuConfig` 原先 `Number(this.semanticWeight) || 0.05` 把合法值 0 当缺省；现用有限数判断 + 钳制（0 保留并落盘，NaN/空值回退 0.05，上限 0.05），`llmTimeout` 同步改为空值回退 30、数值钳制 3–300。回归测试覆盖 0 / NaN / 0.2。
- **bug 3 · CLI 帮助漏列与别名不一致**：`v2/core/src/main.rs` `usage_text()` 补齐已有 `plan` / `solver` 子命令与参数说明，支持文档中的 `--attach` 作为 `--attachment` 别名；新增 `usage_lists_all_subcommands_and_plan_aliases` 单测；`v2/docs/ARCHITECTURE.md` §13.3 CLI 行同步。
- **版本统一**：前端 `package.json` / `package-lock.json` / `mock.ts` / `TopBar` / `layout.test.ts`，Tauri `Cargo.toml` / `Cargo.lock` / `tauri.conf.json` / `lib.rs`（`save_zip` 默认名与启动日志改为读取 `CARGO_PKG_VERSION`），Rust core `Cargo.toml` / `Cargo.lock` / `lib.rs` / `invariants.rs`，`build_manifest_v2.py`、`build_release_packages.py` 全部统一为 `2.0.1`。
- **Manifest 与发布件**：`manifest.v2.json` 为 **347 工具 / 98 契约 / 15 条 Web 链 + 7 条本地文件链 / 22 题型 / 14 包 / `2.0.1`**（SHA-256 `3D0F4F13E8C2DBB54620D99B1E92C73A9ABC71361519C6A74C776EDCAD13F3C5`），14 包 `sha256` 全部回填且与 `releases_v2.0.1` 内 zip 一致；`releases_v2.0.1/CTFkit-2.0.1-x64.msi`（8,647,312 B，SHA-256 `17c88355aeba678d43d27cadf502487f231588fb7f8052a13d762b7ff0a4bcd2`）+ 14 个 `ctfkit-2.0.1-*.zip`（总 2,605,511 B）+ `SHA256SUMS.txt`（15 行）。
- **真机验收（PC-20261228QECA）**：MSI 静默安装 exit 0（401 files / 30,021,303 B，`C:\Program Files\CTFkit 2.0`，与 `CTFkit 1.13.4` 并存）；ARP `CTFkit 2.0 / 2.0.1 / axiuci`、ProductCode `{16F23093-3A36-4C73-B99E-A29FCEE849F3}`；安装目录 manifest 与仓库字节一致；干净 PATH 启动安装版，窗口标题 `CTFkit 2.0`；release `ctfkit-core --repo "C:\Program Files\CTFkit 2.0" manifest-check` → `schema=2 tools=347 packages=14 version=2.0.1 OK`。日志见项目目录 `screenshots_v2.0.1_accept/`。

### 验证（Windows 本机，2027-01-01）
- **真题回归**：20/20 PASS，asset 26 files / 5,395,998 B，23.06s。
- **Rust 全量**：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **37 lib unit + 1 CLI unit + 26 invariants = 64 passed / 0 failed**（invariants 130.22s）。
- **前端**：`npm test -- --run` → **61 passed（7 files，49.85s，含新增 3 个回归）**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功。
- **CLI/Manifest**：`ctfkit-core version` → `2.0.1`；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.1 OK`；`--help` 列出 `plan` / `solver` 与 `--attach` 别名；`plan --desc ... --attach <missing>` 进入文件方向校验而非未知参数。
- **发布**：`v2` 分支提交推送并打 `v2.0.1` tag，发布 GitHub Release `v2.0.1` 补丁版（`prerelease=false`；MSI + 14 zip + SHA256SUMS.txt 共 16 附件），未动 `main`。

## 2026-12-31 · 2.0.0 正式版节点（首个 2.0 正式版）：版本收口、全量回归、Windows MSI/14 包与真机验收

### 本轮完成
- **版本统一**：前端 `package.json` / `package-lock.json` / `mock.ts` / `TopBar` / `layout.test.ts` / `app.html`，Tauri `Cargo.toml` / `Cargo.lock` / `tauri.conf.json` / `lib.rs`（窗口标题 `CTFkit 2.0`），Rust core `Cargo.toml` / `Cargo.lock` / `lib.rs` / `invariants.rs`，`build_manifest_v2.py`、`build_release_packages.py` 全部统一为 `2.0.0`；`app.html` 旧 `<title>CTFkit 2.0 rc1</title>` 清理为 `CTFkit 2.0`。
- **Manifest 与包**：`manifest.v2.json` 为 **347 工具 / 98 契约 / 15 条 Web 链 + 7 条本地文件链（22 题型）/ 14 包 / `2.0.0`**（SHA-256 `6E02B4F07AF1B3A8748D8FB5EA0DD2448722F0B52EF12072D49F7CE7BB3C8277`）；14 包 `sha256` 全部回填非空，与 `releases_v2.0.0` 内 14 个 zip 逐项一致。`ctfkit-core version` → `2.0.0`；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0 OK`。
- **Windows MSI 与发布件**：`releases_v2.0.0/CTFkit-2.0.0-x64.msi`（8,647,312 B，SHA-256 `8032f512e435acfec85d90b7463bc43c5835a281615c3b2317d5f7b11446ffc6`）+ 14 个 `ctfkit-2.0.0-*.zip`（总 2,605,511 B）+ `SHA256SUMS.txt`（15 行，1,421 B）；全部 zip `testzip` 与路径安全通过；`package_sha256.json` 与 manifest 同步。
- **真机验收（PC-20261228QECA）**：静默安装 MSI exit 0（401 files / 30,023,130 B，`C:\Program Files\CTFkit 2.0`，与 `CTFkit 1.13.4` 并存）；ARP `CTFkit 2.0 / 2.0.0 / axiuci`、ProductCode `{E356F773-6D28-4A35-B579-237140782ABE}`；安装目录 manifest 与仓库字节一致；干净 PATH 启动安装版，窗口标题 `CTFkit 2.0`、响应正常（启动约 13s）；真实鼠标点击复验 `Plan / 手动做题（347 工具）/ 靶场（54 关 + 7 真题精选，未启动态）/ AI 安全（20 工具）` 入口；用 release `ctfkit-core --repo "C:\Program Files\CTFkit 2.0"` 跑安装目录资源端到端 **7/7 PASS**（miniRSA `picoCTF{n33d_a_lArg3r_e_ccaa7776}`、caesar `picoCTF{crossingtherubiconzaqjsscr}`、reverse_cipher `done` 无 flag、NoSQL `flag{s2_nosql_regex_drawer}`、CRLF `flag{s2_crlf_boss_header}`、LDAP `flag{s2_hdr_ldap_bypass}`、XPath `flag{s2_hdr_xpath_bypass}`）；静默卸载 exit 0，安装目录 / CTFkit 2.0 ARP / 桌面与开始菜单快捷方式移除，8899 无监听，1.13.4 保留。截图与报告见项目目录 `screenshots_v2.0.0_accept/REPORT.md`。
- **文档**：README 标题/顶部更新块/2.0.0 正式版章节/底部版本与发布规则与已知限制、`docs/ARCHITECTURE.md` §17.9、本文件顶部与本章节同步更新；`regression/RESULTS.md` 重跑为 2.0.0 结果。

### 验证（Windows 本机，2026-12-31）
- **真题回归**：20/20 PASS，asset 26 files / 5,395,998 B，24.47s。
- **Rust 全量**：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **37 unit + 26 invariants = 63 passed / 0 failed**（unit 7.91s；invariants 166.68s）。
- **前端**：`npm test -- --run` → **58 passed（6 files，43.55s）**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功（24.33s）。
- **发布**：`v2` 分支提交推送并打 `v2.0.0` tag，发布 GitHub Release `v2.0.0` 正式版（`prerelease=false`；MSI + 14 zip + SHA256SUMS.txt 共 16 附件），未动 `main`。

## 2026-12-31 · 2.0.0-rc2 节点（关键功能节点 + 3 个真题修复）：版本统一、20 题回归、完整打包发布

### 本轮完成
- **3 个真题修复**：miniRSA 参数提取 + Pollard rho 100,000 步预算（约 0.5s 解出 `picoCTF{n33d_a_lArg3r_e_ccaa7776}`）；caesar `plan_source_flag` 密文回显过滤 + 保留 flag 外壳凯撒候选（`picoCTF{crossingtherubiconzaqjsscr}`）；reverse_cipher/rev_this 统一 flag 正则与 `secret_scan.py` 拒绝嵌套花括号伪 flag（`done` 无 flag）。回归集新增 3 题后为 **20 题 / 26 文件 / 5,395,998 B**。
- **版本统一**：前端 `package.json` / `package-lock.json` / `mock.ts` / `TopBar` / `layout.test.ts`，Tauri `Cargo.toml` / `Cargo.lock` / `tauri.conf.json` / `lib.rs`（窗口标题 `CTFkit 2.0 rc2`），Rust core `Cargo.toml` / `Cargo.lock` / `lib.rs` / `invariants.rs`，`build_manifest_v2.py`、`build_release_packages.py` 全部升级 `2.0.0-rc2`；manifest 重建为 **347 工具 / 98 契约 / 15 条 Web 链 + 7 条文件链 / 22 题型 / 14 包 / `2.0.0-rc2`**。
- **打包产物**：`releases_v2.0.0-rc2/CTFkit-2.0.0-rc2-x64.msi`（8,651,408 B，SHA-256 `32a845203819b8d8a5fb306741468e4038728bce009b01cc2435d624749cb368`）+ 14 个 `ctfkit-2.0.0-rc2-*.zip`（总 2,605,566 B）+ `SHA256SUMS.txt`；14 包 SHA-256 回填 `package_sha256.json` 与 `manifest.v2.json`（0 空哈希）。
- **真机冒烟（PC-20261228QECA）**：静默安装 MSI exit 0（401 files / 30,024,701 B，`C:\Program Files\CTFkit 2.0`，与 1.13.4 并存）；安装目录 manifest 与仓库字节一致（`a3020ceb…0c34f9`）；启动安装版窗口标题 `CTFkit 2.0 rc2` 且响应正常；release `ctfkit-core` 指向安装目录跑 miniRSA Plan 命中 `picoCTF{n33d_a_lArg3r_e_ccaa7776}`；静默卸载 exit 0，安装目录与 CTFkit 2.0 ARP 移除，1.13.4 保留。

### 验证（Windows 本机，2026-12-31）
- **真题回归**：20/20 PASS，asset 26 files / 5,395,998 B，22.66s。
- **Rust 全量**：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **37 unit + 26 invariants = 63 passed / 0 failed**（invariants 122.99s）。
- **前端**：`npm test -- --run` → **58 passed（6 files）**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功。
- **Manifest/CLI**：`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc2 OK`；`ctfkit-core version` → `2.0.0-rc2`（未知 `--version` 参数时打印用法，使用 `version` 子命令）。
- **发布**：`v2` 分支提交推送并发布 GitHub Release `v2.0.0-rc2`（预发布；MSI + 14 zip + SHA256SUMS.txt），未动 `main`。

## 2026-12-31 · rc1 后续工作区（未升版本号、未发版）：修复 3 个真题问题 + 回归集扩到 20 题

### 本轮完成
- **miniRSA 120s 超时**：`v2/core/src/plan_directions.rs` 的 `parse_key_values` 支持 `ciphertext (c): ...` / 括号别名 / `密文:` 兜底，RSA 自动链可提取 `c` 并直接走 `small_e`；`scripts/crypto/rsa_basic.py` 的 `pollard_rho` 增加总步数预算 100,000（超限返回 `None`，`factorize` 快速失败）。实测 miniRSA 由 120s 超时降为约 0.5–0.7s，解出 `picoCTF{n33d_a_lArg3r_e_ccaa7776}`。
- **caesar 密文误报**：`plan_directions.rs` / `plan_rev_pwn.rs` / `plan.rs` / `solver.rs` 新增 `plan_source_flag`：附件整体恰好是单个 flag 形态 token 时先当作待解码密文，`crypto_triage` 跳过 `crypto_unicode_escape` 探针和明文直返，`pd_run`/`rp_flag_of`/`plan_sync_from_actions` 过滤原文回显；`scripts/crypto/encoding_tool.py` 对 flag 外壳内纯字母串做保留外壳的凯撒移位爆破（英文三元组评分挑最佳）。实测输出 `picoCTF{crossingtherubiconzaqjsscr}`（`crypto.encoding_chain=caesar×1`、`hit_tool=crypto_encoding_tool`），不再返回密文 `picoCTF{dspttjohuifsvcjdpoabrkttds}`。
- **reverse_cipher/rev_this 密文误报**：`v2/core/src/flags.rs` 统一 flag 正则拒绝花括号内再含 `{`；`scripts/reverse/03_strings/secret_scan.py` 收紧 inner 并加负向前瞻，避免从 `picoCTF{w1{...}` 内截出 `w1{...}`；`scripts/traffic/secret_leak_scan.py` 同步收紧。实测 `rev_this` 走 `reverse_format` triage 返回 `done` 且无 flag。
- **单测/回归**：`flags.rs` 新增 `rejects_nested_brace_flag_shaped_ciphertext`；回归集新增 `crypto-picoctf2019-caesar`、`crypto-picoctf2019-minirsa`、`reverse-picoctf2019-reverse-cipher` 三题（文件来自 `picoCTF 2019` 归档，`challenges/` 新增 3 文件），manifest/README/RESULTS 同步更新为 **20 题 / 26 文件 / 5,395,998 B**。

### 验证（Windows 本机，2026-12-31）
- **真题回归**：`python v2/regression/run_regression.py --report ... --md v2/regression/RESULTS.md` → **20/20 PASS，约 20.6s**（新增三题：caesar 500ms、miniRSA 499ms、reverse_cipher 567ms）。
- **Rust 全量**：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **37 unit + 26 invariants = 63 passed / 0 failed**（invariants 123.56s）。
- **前端/脚本**：`npm test -- --run` → **58 passed（6 files）**；`py_compile` 通过（`rsa_basic.py`、`encoding_tool.py`、`secret_scan.py`、`secret_leak_scan.py`、`run_regression.py`）。
- **状态**：保持 `2.0.0-rc1`，未升版本号、未重新打包 MSI/zip、未发新 Release；未动 `main`；`v2` 分支待提交。

## 2026-12-31 · rc1 后续工作区（未升版本号、未发版）：真题回归集（17 题 / 5.15 MB / 自动回归）

### 本轮完成
- **回归集结构**：新建 `v2/regression/`，`manifest.json`（schema 1，含来源 URL/commit、文件 sha256、`size_bytes`、`mode`、`expected`、`notes`）+ `run_regression.py`（stdlib-only runner）+ `challenges/{crypto,misc,reverse,pwn,traffic,web}/` + `README.md` + `RESULTS.md` + `THIRD_PARTY_LICENSES/SunshineCTF-2021-MIT.txt`。**17 题 / 23 文件 / 5,395,055 B（5.15 MB）**，每方向 2–3 题：
  - crypto：`13`、`Easy1`、`john_pollard`（picoCTF 2019；原候选 `miniRSA` 因 `crypto_rsa_basic` 120s 超时替换，`caesar` 因密文自身被误判 flag 不纳入）
  - misc：`What Lies Within`、`So Meta`、`Glory of the Garden`（picoCTF 2019）
  - reverse：`vault-door-1`、`Need For Speed`、`droids0`（picoCTF 2019；`reverse_cipher/rev_this` 密文误报不纳入）
  - traffic：`PcapPoisoning`（picoCTF 2023）与 `shark on wire 1/2`（picoCTF 2019）
  - pwn：`seed-sPRiNG`、`sice_cream`、`zero_to_hero`（picoCTF 2019）
  - web：`Irish-Name-Repo 1`（picoCTF 2019，SQLite 离线 replay harness，固定公开 writeup flag `picoCTF{s0m3_SQL_c218b685}`）与 `emoji-browser`（SunshineCTF 2021，MIT 原 Flask 源码/robots/README/flag 保存在 `original/`，harness 通过 `?file=` 复刻 LFI 并使用上游真实 flag `sun{why_th3_h3cc_1s_th1s_a_c_str1ng}`）
- **自动回归 runner**：`run_regression.py` 启动时校验 manifest 逐文件 sha256、`size_bytes`、总资产 ≤100 MiB；逐题调用 `ctfkit-core plan --json` 断言 `status/chain/flag/facts_map/actions/artifacts`；Pwn 两段式（先断言 `needs_decision` + `pwn_strategy` 三选项，再 `--choose` 断言 `done` + `scripts/exp.py` + `pwn.exp_style/pwn.exp_path`）；Web 自动选回环空闲端口启动 harness、等待就绪后跑 `--authorize` sqli/lfi Plan 并终止 harness；支持 `--filter`（子串/glob）、`--list`、`--report` JSON、`--md` Markdown、`--timeout`，退出码 0/1/2。
- **flag 前缀兼容修复**：`picoCTF{...}` 原来被 `ctf` 先匹配截成 `CTF{...}`，且 `sun{...}` 不被识别；在 `v2/core/src/flags.rs`（新增单测 `keeps_full_prefixed_ctf_flags`）、`v2/core/src/solver.rs`（5 处内嵌 `FLAG_RE`）、`v2/tools/web/wc.py`、`v2/app/src/lib/logic.ts`（单测 `extractFlags` 增补断言）、`scripts/traffic/secret_leak_scan.py` 统一加入 `picoctf|sun` 长前缀优先匹配。
- **文档**：`v2/regression/README.md` 记录题目表、来源 commit、许可、动态 flag 固定口径、harness 说明、运行方式、已知排除项；`v2/README.md`、`v2/docs/ARCHITECTURE.md` §17.7 与本节同步；`RESULTS.md` 由 runner 实测生成。

### 验证（Windows 本机，2026-12-31）
- **真题回归**：`python v2/regression/run_regression.py --report ... --md v2/regression/RESULTS.md` → **17/17 PASS，约 21s**（完整 flag：crypto `13`、misc 三题、traffic `PcapPoisoning`、Web SQLi/LFI；Pwn 三题决策→模板产物；reverse/traffic 其余 triage 事实基线全部通过）；`--filter crypto` 子集 3/3 PASS。
- **Rust**：全量 `cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **36 unit + 26 invariants = 62 passed / 0 failed**（unit 新增 flags 前缀单测 `keeps_full_prefixed_ctf_flags`；invariants 123.01s）。
- **前端**：`npm test -- --run` → **58 passed（6 files）**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功。
- **脚本**：`run_regression.py`、两个 Web harness、`v2/tools/web/wc.py`、`scripts/traffic/secret_leak_scan.py` `py_compile` 通过。
- **状态**：保持 `2.0.0-rc1`，未升版本号、未重新打包 MSI/zip、未发新 Release；未动 `main`；`v2` 分支提交并推送。

## 2026-12-31 · rc1 后续工作区（未升版本号、未发版）：Crypto / Misc / Traffic 本地文件 Plan 编排

### 本轮完成
- **Manifest 文件契约**：`v2/manifest/build_manifest_v2.py` 新增 `CRYPTO_FILE_TOOLS`（1：`crypto_unicode_escape`）、`MISC_FILE_TOOLS`（18）、`TRAFFIC_FILE_TOOLS`（20），全部绑定 `file_contract()`（`target.file → --file` consumes + `--json` produces）；重新生成 `manifest.v2.json` → **347 工具 / 98 契约（Web 35 + Reverse 17 + Pwn 7 + Crypto 1 + Misc 18 + Traffic 20）/ 14 包 / `2.0.0-rc1`**，并校验 98 个契约工具均确有 `--file` 参数；14 包哈希仍指向已发布 rc1 构建（`package_sha256.json` 未改）。
- **Rust Plan 引擎**：新增 `v2/core/src/plan_directions.rs`（`stage_crypto_triage` / `stage_misc_triage` / `stage_traffic_triage`），`lib.rs` 注册；`plan_rev_pwn.rs` 的 8 个 helper 提升为 `pub(crate)` 复用；`plan.rs` `CHAIN_METAS` 19→**22**（新增 `crypto_triage` probe `crypto_unicode_escape`、`misc_triage` probe `misc_file_magic`、`traffic_triage` probe `traffic_pcap_summary`）；新增 `pub fn is_file_family` 替换全部 `reverse|pwn` 硬编码判断；`normalize_chain_hint` 补 crypto/misc/traffic 别名；`LOCAL_FILE_EXTS` 扩到音频/视频/文档/归档/证书/pem/enc 等；`build_plan` 增加扩展名方向先验（traffic .32、misc .30、crypto .14 / 证书类 .24），文件自动识别时对非扩展名主方向候选取 0.45 降权（修复 PNG/WAV/ZIP 被通用 `reverse_format` 重叠关键词 + 低 cost 抢跑）；显式 `crypto/misc/traffic` 只保留对应 triage 候选；新 Plan 清理 `crypto.* / misc.* / traffic.*` 旧事实并沿用 action/flag 基线；`plan_execute_selected`、probe 证据、耗尽分支与提示文案同步。
- **Crypto 阶段**：读文件 → `detect_crypto_kind` 识别 RSA（参数哈希搜索）/ XOR / 哈希 / 编码·古典密码（修复 XOR 产物含 NUL/控制字符被误判为可打印文本进入编码链）；RSA：`crypto_rsa_basic --action auto`（提取 n/e/c/p/q/n2/e2/c2，hex 字段解码兜底；写 `crypto.rsa.n_bits/action/factored/ok`；未命中时 `crypto_rsa_wiener`，有 n2 时 `crypto_rsa_shared_prime`）；哈希：`crypto_hash_id`（已破解直接 Done 写 `crypto.hash_alg=md5`、`crypto.hash_plaintext=password`；否则 `crypto_hash_crack`）；XOR：`crypto_xor_brute` single → repeating（写 `crypto.xor_mode/xor_key_hex`）；编码/古典密码：`crypto_encoding_tool auto` → `crypto_base_variants auto` → `crypto_classical_cipher railfence auto` → `crypto_affine_playfair affine brute` → 纯 A/B 字母时 `crypto_classical_cipher bacon decode`（写 `crypto.encoding_chain/base_scheme/hit_encoding/followups`）；支持明文 flag 直接命中，所有步骤统一 `pd_run` 捕获 flag。
- **Misc 阶段**：`misc_file_magic` 取 primary/ext 分类（png/jpg/gif/bmp/wav/mp3/mp4/zip/pdf/pcap/text/unknown），写 `misc.kind/magic`；按载体执行去重静态分诊——PNG：`misc_png_chunk --lsb` → `misc_stego_bits bit0` → `misc_eof_scan` → `misc_strings_entropy` → `misc_bin_grep`；WAV：`misc_wav_lsb extract bits1` → `misc_morse_audio` → EOF/strings/bin_grep；ZIP：`misc_zip_probe`→EOF/strings/bin_grep；TEXT：`misc_whitespace_stego`→strings/熵值→条件 brainfuck（BF 字符≥8）→EOF/bin_grep 等；命中即 FlagFound，否则 Done 写 `misc.followups`。
- **Traffic 阶段**：`traffic_pcap_summary` 写 `traffic.format/packets/protocols`；`traffic_service_map` 写 `traffic.services/suspicious_services` → `traffic_secret_leak_scan` 写 `traffic.flag_count/secret_hits`（命中即 FlagFound）；未命中按端口/协议展开 HTTP（`http_extract / http_pairs / webshell_analyze / http_replay / http_blob_list`）、DNS、ICMP、FTP、TLS SNI/证书、ARP，再通用 `conv_stats / tcp_streams / scan_detect / beacon_detect`；Done 写 `traffic.followups`。
- **前端与 Mock**：`types.ts` `WebChain` 追加 `crypto_triage/misc_triage/traffic_triage`（共 22 条）；`logic.ts` 新增 `FILE_CHAINS` 3 条（共 7 条）、`FACT_HINTS` 补 `crypto.*/misc.*/traffic.*`、`expectedFactsForChain` 补三链、`isLocalFilePlanType()` 统一本地家族判断、`LOCAL_FILE_EXT_RE` 扩充、`PLAN_TYPE_OPTIONS` 19→22（`Crypto · 本地文件密码编排` / `Misc · 隐写 / 媒体 / 归档分诊` / `Traffic · PCAP 流量分析与取证`，保留自定义输入框）、`selectKeyFacts` priority 补三方向关键事实；`store.svelte.ts` `setPlanType` 对全部本地文件题型清空非本地 URL；`PlanView.svelte` 占位符/附件提示/空状态更新；`mock.ts` 新增 Crypto/Misc/Traffic mock 文件链（每链含 probe/步骤/flag/事实/假设，Crypto 按关键词分 RSA/XOR/哈希/编码，Misc 按扩展名分 PNG/图片/音频/MP4/归档/PDF/文本）；`rev-pwn.test.ts` 增 5 个测试、`logic.test.ts` 更新 22 项并断言三方向本地家族；前端测试 54→**58**。
- **文档**：`v2/README.md` 标题/顶部摘要/目录结构与测试计数同步 347 工具 / 98 契约 / 7 条文件链 / 22 题型 / 61 Rust / 58 前端，并新增「rc1 后续工作区（未发版）— Crypto / Misc / Traffic 本地文件 Plan 编排」节；`v2/docs/ARCHITECTURE.md` 新增 §17.6 并同步 17.1/17.2；本文件新增本节。

### 验证（Windows 本机，2026-12-31）
- **Rust 全量**：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **35 unit + 26 invariants = 61 passed / 0 failed**；新增端到端 `plan_engine_crypto_encoding_affine_and_hash_end_to_end`、`plan_engine_crypto_rsa_and_xor_end_to_end`、`plan_engine_misc_png_wav_zip_text_end_to_end`、`plan_engine_traffic_http_flag_and_no_flag_deep_pipeline`（编码/base64 多重链、affine、hash Done、180bit RSA、XOR key 0x42、PNG tEXt、WAV LSB、ZIP 注释、纯文本、HTTP flag 命中与无 flag 深链 Done；均断言 DAG 无环、无 pending、重建 Plan 清旧事实/旧 flag），修复 `plan.rs` 单测 PNG 自动识别被 `reverse_format` 抢跑（加入非扩展名主方向降权后通过）。
- **Manifest**：`cargo run --manifest-path v2\core\Cargo.toml -- --repo . manifest-check` → `manifest v2: schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`。
- **前端**：`npm test -- --run` → **58 passed（6 files）**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功。
- **CLI 直测**：`ctfkit-core plan --type auto` 四个夹具分别命中 `flag{crypto_rsa_demo}`（crypto_triage/RSA，crypto.rsa.n_bits=180）、`flag{hello_affine_demo}`（crypto_triage，`crypto_affine_playfair`）、`flag{misc_png_text_demo}`（misc_triage，`misc_png_chunk`）、`flag{traffic_http_demo}`（traffic_triage，`traffic_secret_leak_scan`）。
- **Windows 真机验收（Tauri debug + 生产构建 `vite preview` 1420 + 临时 CDP 9222，隔离 `WEBVIEW2_USER_DATA_FOLDER`）**：① 题型下拉含 Crypto/Misc/Traffic，自定义题型输入框保留；切 crypto/traffic 自动清空默认靶场 URL；② Crypto 显式 `crypto_rsa_big.txt` → `flag{crypto_rsa_demo}`（3/3 步、100%），facts `crypto.kind=RSA`、`crypto.rsa.n_bits=180`、`crypto.rsa.factored=true`；③ 同工作区切 Misc `misc_stego.png` → `flag{misc_png_text_demo}`（3/3 步），`misc.kind=png`、`misc.magic=PNG 图片`，旧 `crypto.*` 事实已清理；④ 同工作区切 Traffic `traffic_http.pcap` → `flag{traffic_http_demo}`（4/4 步），`traffic.protocols=TCP`、`traffic.services=http`，旧 `misc.*/crypto.*` 已清理；⑤ 自动识别 `crypto_classical_affine.txt` → crypto_triage 12/12 步命中 `flag{hello_affine_demo}`（`crypto.encoding_chain=rot13×1`，`crypto.hit_tool=crypto_affine_playfair`）；⑥ 自动识别 `misc_audio.wav` → misc_triage 9/9 步命中 `flag{misc_wav_lsb_demo}`（`misc.hit_tool=misc_wav_lsb`）。截图 6 张 + `REPORT.md` 存项目目录 `screenshots_rc1_cmt/`。
- **状态**：保持 `2.0.0-rc1`，未升版本号、未重新打包 MSI/zip、未发新 Release；本工作区功能提交并推送 `v2` 分支，未动 `main`。

## 2026-12-31 · rc1 后续工作区（未升版本号、未发版）：Reverse / Pwn 本地文件 Plan 编排

### 本轮完成
- **Manifest 文件契约**：`v2/manifest/build_manifest_v2.py` 新增 `file_contract()`（`target.file → --file` consumes + 各工具 `--json` produces），为 `REVERSE_FILE_TOOLS`（17 个）与 `PWN_FILE_TOOLS`（4 个）补齐文件契约，并补 `pwn_pie_leak_plan / pwn_overflow_template / pwn_rop_planner` 的 consumes；重新生成 `manifest.v2.json` → **347 工具 / 59 契约（Web 35 + 文件 24）/ 14 包 / `2.0.0-rc1`**，`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`。14 包哈希仍指向已发布 rc1 构建（`package_sha256.json` 未改）。
- **Rust Plan 引擎**：新增 `v2/core/src/plan_rev_pwn.rs`（Reverse/Pwn 阶段实现），`plan.rs` `CHAIN_METAS` 扩到 **19 条**（15 Web + `reverse_flag_hunt / reverse_format / reverse_pack / pwn_triage`）、别名与文件路径识别、本地文件模式跳过 URL 校验/白名单、probe 证据与阶段分发、Pwn 决策卡/模板生成/手动分支、文件模式耗尽分支文案；`workspace.rs` writeup 支持 `target.file`；`lib.rs` 注册模块。
- **Reverse 链**：`reverse_flag_hunt`（`secret_scan` → `strings_scan --grep flag`，命中 FlagFound）；`reverse_format`（`magic_sniff / rev_compiler_id` 静态分流 + 按 ELF/PE/PYC/WASM/Java/DEX/Mach-O/APK/ZIP/图片/文本等 follow-up，写 `rev.kind/compiler/followups`，未命中 Done）；`reverse_pack`（编译器/壳/熵值 + `upx_helper` 兜底）。
- **Pwn 链**：`pwn_triage` 顺序执行 `pwn_elf_checksec → secret_scan → pwn_elf_got_symbols → pwn_rop_find → pwn_pie_leak_plan → pwn_rop_planner`，产出 `pwn.arch / pwn.protections / pwn.strategy / pwn.gadget_count / pwn.leaks / pwn.rop_*` 等事实后停在 `pwn_strategy` 决策卡（「按推荐生成 ret2libc 利用模板」/「改用 ret2text 模板（直接覆盖返回地址）」/「保留现场，手动调整」）；选择模板调用 `pwn_overflow_template` 写 `<workspace>/scripts/exp.py`、登记产物并写 `pwn.exp_path / pwn.exp_style`，追加第 8 步节点并 Done；manual 不新增动作、保留现场并 Done；显式 `problem_type=pwn` 只保留 Pwn 候选；文件模式探测耗尽给文件语义分支（不再出现 SQLi「清空引号/改走时间盲注」）。
- **同工作区重跑隔离（真机复验发现并修复）**：`Plan` 增加 `action_baseline` / `flag_baseline`（`#[serde(default)]`），`plan_start_with_budget` 记录基线并清理上一轮 `rev.* / pwn.* / web.chain`、不适用的 `target.*` 与旧 `flag` 事实；`plan_sync_from_actions` 只同步基线之后动作、`has_flag/new_flag` 只认本 Plan 新动作 `action.flag` 或本 Plan 写入的 `flag` 事实（不按 `ws.flags.len()` 差值，避免同一 flag 再命中去重后卡 running）；`rp_latest_json/stdout` 与 Reverse 阶段按基线过滤；`pwn_overflow_template` 完成后只认本次动作的 flag，修复「模板生成 Done 被旧工作区 flag 误报 FlagFound」；`plan_execute_selected` 在 Done 落状态后再同步一次，把未执行 pending probe/骨架节点标为 Skipped，修复 PYC 静态分流 6/7 步 86% + 下一步探测的 UI 遗留。
- **前端**：`types.ts` `WebChain` 追加 4 条文件链；`logic.ts` 新增 `FILE_CHAINS / ALL_CHAINS / isFileChain`、`chainInfo/planChainLabel/planChainShort` 查全部链、`FACT_HINTS` 补 `target.file / rev.* / pwn.*`、`expectedFactsForChain` 补文件链、`looksLikeLocalFilePath() / parseGlobalInput()` 本地路径解析（排除 scheme URL）、`PLAN_TYPE_OPTIONS` 扩到 **19 项**（Reverse/Pwn）、`selectKeyFacts` priority 补文件关键事实、`planStatusLabel('done')` 改「已完成」；`store.svelte.ts` 本地文件目标跳过 URL 校验与 `check_target`、`setPlanType` 切 reverse/pwn 清空默认靶场 URL、`startPlanFromGlobal` target/attachment 互斥、新 Plan 清空旧 toast；`PlanView.svelte` 目标/附件标签与 placeholder 改本地文件语义、Done 显示「流程已完成」、`done / needs_decision / flag_found / failed` 隐藏「继续执行」、flag 横幅仅认当前 Plan 真正命中；`mock.ts` 新增 `mockPlanTarget()` 与 `buildMockLocalPlan()`（Reverse 4 假设/flag_found；Pwn checksec/... 步骤 + `pwn_strategy` 决策 + ret2libc/ret2text 写 `scripts/exp.py` 登记产物 Done / manual 不新增动作）；新增 `rev-pwn.test.ts`（6 个测试）；`logic.test.ts` 题型数 17 → 19。
- **文档**：`v2/README.md` 顶部与新增「rc1 后续工作区（未发版）— Reverse / Pwn 本地文件 Plan 编排」节、目录结构与已知限制同步 347 工具 / 59 契约 / 4 条文件链 / 19 项题型；`v2/docs/ARCHITECTURE.md` 新增 §17；本文件新增本节。

### 验证（Windows 本机，2026-12-31）
- **Rust 全量**：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **34 unit + 22 invariants = 56 passed / 0 failed**（invariants 122.46s）。新增/相关测试：`plan_engine_reverse_flag_hunt_end_to_end`、`plan_engine_reverse_format_pyc_triage_runs_followups`（含 Done 后无 pending 节点断言）、`plan_engine_reverse_rerun_same_workspace_ignores_previous_actions_and_flags`、`plan_engine_pwn_triage_ret2libc_decision_and_template`、`plan_engine_pwn_weak_nx_off_recommends_ret2text_and_manual_branch`、`plan_engine_pwn_template_ignores_previous_workspace_flag_and_stale_rev_facts`。
- **Manifest**：`python v2\manifest\build_manifest_v2.py` → 347 工具 / 59 契约 / 14 包；`manifest-check` → `manifest v2: schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`。
- **前端**：`npm test -- --run` → **54 passed（6 files）**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功（`Wrote site to "build"`）。
- **Windows 真机 CDP 验收（PC-20261228QECA；Tauri debug exe + 生产构建 `vite preview` 1420 + 临时 `additionalBrowserArgs` CDP 9222 + 隔离 `WEBVIEW2_USER_DATA_FOLDER`；每次 `cargo build` 后同步 manifest 到 `target\debug\v2\manifest\`）**：
  - 初始页：Plan 表单题型下拉包含 `Reverse · 本地文件逆向` / `Pwn · 本地 ELF 编排`，切换后默认靶场 URL 自动清空，自定义题型输入框保留。
  - Reverse flag hunt：仅附件 `sample.bin` → 命中 `flag{rev_pwn_fixture_9a2c}`、5/5 步、`FlagFound`，事实含 `rev.kind=二进制文件（格式魔数识别）`、`rev.followups=magic_sniff, secret_scan, rev_compiler_id`。
  - Reverse format：同工作区切 `nflag.pyc`「按此重跑」→ `rev.kind=Python 字节码 PYC`、`rev.compiler=未识别/无签名匹配`、`rev.followups=magic_sniff, rev_compiler_id, rev_pyc_info`、执行 `magic_sniff / rev_compiler_id / rev_pyc_info`、7/7 步 100%「流程已完成」、无旧 flag 横幅、旧 pending 探测节点标为「跳过」。
  - Pwn triage：同工作区切 `elf_hard_clean.elf` → 7/7 步 100%「待选择」，左侧关键事实无旧 `rev.kind`，`pwn.strategy=ret2libc`、`pwn.protections=PIE 开 · Canary 开 · NX 开 · RELRO Full RELRO · amd64`、`pwn.arch=amd64`，决策卡三选项（按推荐生成 ret2libc / 改用 ret2text / 保留现场手动调整）；保护/泄露/ROP 六工具全部 ok。
  - 选择 ret2libc：8/8 步 100%「流程已完成」，status=done、flag=null，facts `pwn.exp_path=scripts/exp.py`、`pwn.exp_style=ret2libc`、`pwn.strategy=ret2libc`，artifacts 含 `scripts/exp.py`，页面提示「已生成 ret2libc 利用模板：scripts/exp.py（按题目实际 offset / 地址修改后运行；可继续在步骤卡换路线重生成）」。
  - 截图 6 张存 Windows 项目目录 `screenshots_rc1_rev_pwn/`：`01_initial_rev_pwn_types.png`、`02_reverse_flag_found.png`、`03_reverse_pyc_triage_done.png`、`04_pwn_strategy_decision.png`、`04b_pwn_strategy_options.png`、`05_pwn_exp_template_generated.png`；`REPORT.md` 同步记录。
- **状态**：保持 `2.0.0-rc1`；未重新打包 MSI/zip、未发新 Release（14 包哈希仍指向 rc1 已发布构建）；移除临时 CDP 配置并重建干净 debug exe；本工作区功能提交并推送 `v2` 分支，未动 `main`。

## 2026-12-31 · rc1 后续工作区（未升版本号、未发版）：AI 助手与 AI Security 攻防工作台

### 本轮完成
- **AI 助手（默认关闭）**：`aiProviders.ts` 定义 OpenAI / DeepSeek / Ollama / llama.cpp / 自定义五个 Provider 预设（默认端点、模型、环境变量名、是否本地免 Key）、配置规范化与 `localStorage` 持久化（`ctfkit.ai.v1`）、工作区摘要 `buildWorkspaceContext` / 系统提示 `buildAiSystemPrompt`、Markdown 代码块安全切分 `parseMessageSegments`、金丝雀生成 `makeCanary`；`types.ts` 增加 `AppView` 的 `ai` / `ai-security` 与 AI 配置/消息/结果/探针类型；`store.svelte.ts` 增加 AI 状态、`loadAiConfig` / `persistAiConfig` / `selectAiProvider` / `setAiEnabled` / `refreshAiKeyStatus` / `saveAiKey` / `clearAiKey` / `sendAiMessage` / `completeAiTurn` / `retryAi` / `clearAiMessages` / `openAiWithPrompt` / `runAiProbe` / `rotateAiSecCanary` 等方法；`AiAssistantView.svelte` 实现默认关闭空状态、快捷问题、多轮消息、代码块渲染与复制、错误卡与重试、右侧连接配置（Endpoint / Model / 环境变量 / Key 保存清除与来源映射 / Temperature / Timeout 60s 默认上限 180s / 附带上下文开关）、隐私与边界说明；顶栏与 `Ctrl+K` 命令面板加入「AI 助手」入口。
- **后端 AI 链路**：`v2/sidecar/ctfkit_sidecar.py` 的 `cmd_llm` 扩展为通用 OpenAI 兼容 `/chat/completions` 调用（端点支持根地址、`/v1` 或完整 `/chat/completions`；loopback 本机端点免 Key；timeout 上限 180s；返回 `model/usage`；错误信息脱敏）；新增 `v2/core/src/ai.rs`（`chat` / `AiChatRequest` / `AiChatResponse`，通过 sidecar stdin 调用）；`v2/core/src/lib.rs` 注册 `ai` 模块；Tauri `secrets.rs` 新增 `resolve_key`（显式环境变量 → Provider 环境变量 → Windows 凭据管理器），`lib.rs` `AppState` 增加 `python` 字段并注册 async `ai_chat` 命令（Key 只在 Rust 内解析并经 sidecar stdin 传递，不经前端回传或命令行）。
- **AI Security 攻防工作台**：`aiSecurity.ts` 覆盖 1.x 全部 20 个 `ai_security` 工具（防御 12 + 攻击 8），提供 `AI_SECURITY_TOOLS` / `AI_SECURITY_TOOL_IDS` / `AI_SECURITY_CATEGORIES` / `aiSecurityMeta` / `aiSecurityToolsForMode` / `summarizeAiSecResult` / `defaultsForAiTool`；`AiSecurityView.svelte` 实现防御/攻击双模式切换、分类筛选 + 搜索、20 工具列表、sample 预填表单、所有 select 参数的可见自定义输入框（非空优先并进入等价命令行预览）、文件浏览、必填校验、中文结果摘要（结论/指标/发现与证据/建议/原始 JSON）、「让 AI 助手分析」与「在手动做题中打开」；`mock.ts` 新增 20 个 AI 工具、Mock 输出/摘要与 `ai_chat` / `get_ai_key` / `set_ai_key` / `clear_ai_key` 命令（修复 `model_artifact_probe` GGUF 正则）；顶栏与 `Ctrl+K` 加入「AI 安全」入口，`+page.svelte` 接入全宽视图；`aiSecToolId` 默认改为 `ai_output_leak_scan`。
- **真实 LLM 端点探针（攻击模式特殊入口）**：复用 AI 助手 Provider，构造含模拟系统提示与金丝雀的两次消息请求（仅 1 次发送）；4 个预设载荷 + 可见自定义载荷 textarea（非空优先且切换预设下拉不清空自定义），预览实际请求 URL（根地址自动补 `/v1/chat/completions`），区分泄露 / 未泄露 / 失败三态并展示实际载荷、端点回复、耗时与金丝雀；「换一个」轮换金丝雀；只在点击发送时请求。
- **文档**：`v2/README.md` 增加「rc1 后续工作区（未发版）— AI 助手与 AI Security 攻防工作台」并同步测试计数（前端 48、Rust 48）、目录结构与已知限制；`v2/docs/ARCHITECTURE.md` 增加第 16 章并补充 `ai_chat` / `resolve_key` IPC；本文件新增本节。

### 验证
- **前端（Windows 本机）**：`npm test -- --run` → **48 passed（5 files：views 10 / layout 6 / settings 3 / logic 25 / ai-views 4）**；`npm run check` → **0 errors / 24 warnings**（回到原基线）；`npm run build` 成功。`ai-views.test.ts` 覆盖 AI 助手默认关闭不发送→保存 Key（含 `windows_credential_manager` 中文来源映射）→开启→发送/代码块/清空→切 Ollama→清 Key；AI Security 防御运行摘要→攻击模式/端点探针→select 自定义优先/命令行/注入运行/筛选；端点探针未启用提示→启用 Ollama 检出金丝雀泄露→自定义载荷覆盖与切换预设不清空→清空回落预设→根地址预览补全 `/v1/chat/completions`；20 工具元数据完整性与 Mock 输出摘要全覆盖。
- **Rust / Tauri（Windows 本机）**：本机补齐 MinGW GCC/as/默认 manifest 运行时后，`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **32 unit + 16 invariants = 48 passed / 0 failed**；`cargo check --manifest-path v2\app\src-tauri\Cargo.toml` 通过；`manifest-check` → `manifest v2: schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`。
- **Windows 真机 CDP 复验（PC-20261228QECA，隔离 `WEBVIEW2_USER_DATA_FOLDER` 与本地 mock OpenAI server）**：
  - AI 助手：首次进入为默认关闭空状态（发送禁用）；切 Ollama、Endpoint 指向 `http://127.0.0.1:18080/v1` 并开启后发送，真实 Tauri `ai_chat` → sidecar → `/v1/chat/completions`（无 Authorization、含工作区摘要系统提示）返回并渲染 Mock 回复与代码块（135ms）；切模型 `fail-model` 触发 HTTP 401 错误卡与重试按钮；改回后重试成功，历史请求 `role=system,user,assistant,user` 4 条保留；`llama.cpp` 临时测试 Key 经真实 `set_ai_key` 保存到 Windows 凭据管理器（显示 `Windows 凭据管理器 · sk-t…7890`）再经 `clear_ai_key` 清除并确认未保存、无残留。
  - AI Security：真机运行 `ai_output_leak_scan` → 54ms、4 处命中（flag/pii/secret/system_prompt）中文摘要与原始 JSON；点击「让 AI 助手分析」跳转 AI 助手并携带工具名与结果上下文（系统提示含 `AI Security 工具：ai_output_leak_scan`、`发现 4 处`）；攻击模式端点探针默认预设 → mock 端点回显金丝雀 `CTF_CANARY_7F3A9C`，结果判「泄露金丝雀」并警告；自定义载荷「今天天气怎么样？」→ 判「本次未泄露金丝雀」；切换预设下拉后自定义仍保留并生效，清空自定义后回落所选预设；浅色/暗色主题与截图（12 张，`screenshots_rc1_ai/`）。
- **状态**：保持 `2.0.0-rc1`；未改动 `main`；未重新打包 MSI/zip、未发新 Release；本工作区功能提交并推送 `v2` 分支。

## 2026-12-31 · rc1 后续工作区（未升版本号、未发版）：NoSQL / CRLF / HDR Web 链

### 本轮完成
- **新增 6 个工具**：`v2/tools/web/09_nosql/{nosql_scan,nosql_exploit}.py`（GET 操作符值 `{"$regex":".*"}`/`{"$ne":null}`/`{"$gt":""}`/`{"$exists":true}`/`[$ne]=x`；POST JSON/表单；`--payload` 非空只测自定义载荷，`--json` 写 `rows/steps`）；`v2/tools/web/19_hdr/{crlf_scan,crlf_exploit}.py`（`%0d%0a` / `%250d%250a` 响应头注入，不跟随 3xx，从 `X-Stage2` 响应头取 `flag{s2_crlf_boss_header}`）；`v2/tools/web/19_hdr/{hdr_scan,hdr_exploit}.py`（LDAP 通配/闭合 + XPath 永真，`--kind auto|ldap|xpath`、`--payload` 自定义）。`wc.py` 新增 `_NoRedirect`/`request_noredirect()`/`header_text()`/`find_flags_in_headers()`/`write_scan()`。
- **防误报**：6 个新工具均先请求基线响应，只认相对基线新增的 flag / 登录成功态 / 注入标记，避免 `/easy/comment` 这类页面原有 HTML 注释 flag 被 nosql/hdr 扫描误判为注入命中（修复 `plan_llm_reflection_is_optional_and_semantic_branch_scored` 的不可注入页面断言）。
- **靶场**：`vuln_lab.py` 新增 `/vuln/ldap?user=`（含 `*`/`)(`/`|` 或 `admin/admin123` 返回 `flag{s2_hdr_ldap_bypass}`）与 `/vuln/xpath?user=`（去空格小写含 `'or'1'='1`/`|//`/`or1=1` 返回 `flag{s2_hdr_xpath_bypass}`），启动帮助补充新端点；`/vuln/nosql`、`/vuln/crlf` 复用既有靶位。
- **Manifest**：重建为 **347 工具 / 35 个 Web+SQLi 契约 / 14 包 / `2.0.0-rc1`**（`build_manifest_v2.py` 新增 6 个工具及 `xss_scan` 等契约计数）；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`。`package_sha256.json` 未重建，14 包哈希仍对应已发布 rc1 附件；工作区尚未重新打包。
- **Solver**：`CHAINS` 11→14（新增 `nosql`/`crlf`/`hdr`）；`chain_spec` 补三条链的默认/备用载荷与重扫设置；`export_request_exp` 重写为 `_NoRedirect` opener，`fetch()` 返回 `(status, text, headers)`（HTTPError 也保留响应头）并在正文+响应头匹配 flag，CRLF 响应头 flag 可由导出 `exp.py` 独立复现。
- **Plan 引擎**：`CHAIN_METAS` 12→15；新增 `nosql`（probe `nosql_scan`/exploit `nosql_exploit`，conf 0.16，cost 2）、`crlf`（`crlf_scan`/`crlf_exploit`，conf 0.14）、`hdr`（`hdr_scan`/`hdr_exploit`，conf 0.12）；`normalize_chain_hint` 增加 `nosql/mongo/mongodb/crlf/响应头/hdr/ldap/xpath` 等别名，包含匹配时 `nosql` 排在 `sql` 前；`path_hint` 增加 `/vuln/nosql`、`/vuln/crlf`、`/vuln/ldap`、`/vuln/xpath`；`plan_probe_evidence` 增加三条链分支；LLM 反思提示词与 `main.rs` help、`manifest-check` id 列表同步。
- **前端**：`types.ts` `WebChain` 增加 `nosql/crlf/hdr`；`logic.ts` `WEB_CHAINS` 扩到 15 条（默认靶场 `…/vuln/nosql?user=admin`、`…/vuln/crlf?next=/`、`…/vuln/ldap?user=guest`），`PLAN_TYPE_OPTIONS` 扩到 17 项，`FACT_HINTS`/`web` 提示同步；`mock.ts` `tool_count=347`，`oneclick_web`/`chainMeta`/路径与关键词识别/`allChains`/`buildMockPlan` 支持三条新链（主链固定排在每轮候选首位以适配 8 候选上限）；`TopBar.svelte` 手动做题提示改 347；`logic.test.ts` 更新 15 条链、17 项题型、14 条非 UNION 链 Mock 循环、三条新链 steps 与默认靶场断言。
- **测试**：`invariants.rs` manifest 断言 347 工具，`web_chains_end_to_end_on_local_lab` 增加 `nosql`/`crlf`/`hdr`（LDAP 与 XPath 两个靶位），新增 `plan_engine_nosql_crlf_hdr_chains_end_to_end`（自动识别、DAG 无环、扫描→利用顺序、只扫一次、不误走其它利用链、`web.kind/param/flag`、exp.py 独立复现）；`plan.rs` 单测增加三条链别名归一化与 `explicit_nosql_crlf_hdr_urls_detected_with_follow_nodes`；修复 `json_file_output_runner_parses_web_scan_rows` 的 Windows 反斜杠路径断言，以及 `plan_engine_sqli_budget_priority_rerun_and_exports` 对固定 `hyp-xxe` 的依赖（改为动态选择非主链候选）；`web_chains_end_to_end_on_local_lab` 的 `sqli_time` 测试参数由 `0.05s` 调为 `0.15s`，消除 Windows 计时调度抖动导致的单比特翻转（产品代码未改）。
- **文档**：README 增加「rc1 后续工作区（未发版）」节并同步当前 347 工具 / 35 契约 / 15 条 Web 链 / 17 项题型、目录结构与已知限制；ARCHITECTURE 同步工具/契约/链数量、VulnLab 新端点与基线过滤说明；本文件新增本节。已发布 rc1 的历史记录（341 工具构建、14 包哈希、MSI/附件）保持原样。

### 验证（Windows 本机，2026-12-31）
- Rust：`cargo test --lib` → **32 passed / 0 failed**；`cargo test --test invariants -- --test-threads=1` → **15 passed / 0 failed（120.14s）**（本机补装 Python `z3-solver 5.5.0` 后求解器断言通过）；新增 3 条链直测均命中对应 flag。
- Manifest：`cargo run --manifest-path v2/core/Cargo.toml -- --repo <repo> manifest-check` → `manifest v2: schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`。
- 前端：`npm test -- --run` → **44 passed（4 files：views 10 / layout 6 / settings 3 / logic 25）**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功。
- Python：全部新增/修改脚本、`wc.py`、`vuln_lab.py`、`build_manifest_v2.py` `py_compile` 通过。
- **状态**：保持 `2.0.0-rc1`；已提交 `e504bbe` 并推送 `v2` 分支（`8f2d363..e504bbe`），未动 `main`；未重新打包 MSI/zip、未发新 Release（14 包哈希仍指向 rc1 已发布构建）。

## 2026-12-31 · 2.0.0-rc1 打包与 GitHub 预发布（预发布候选版 rc1，关键节点）

### 本轮完成
- **manifest SHA-256 回填**：`v2/manifest/build_manifest_v2.py` 新增可选哈希源 `v2/manifest/package_sha256.json`，生成时把 14 个包的 `sha256` 从 `null` 回填为附件哈希；`manifest-check` 通过（`schema=2 tools=341 packages=14 version=2.0.0-rc1 OK`）。
- **14 个发布包**：新增 `v2/packaging/build_release_packages.py`，按固定包映射收集文件生成确定性 zip（固定时间 `2026-12-31 00:00:00`、路径排序、deflate 9、内置 `pack.json`、不把 manifest 放进 zip）；产物在 `releases_v2.0.0-rc1/`：`core`（33 文件 / 176,564 B）、`pack-web`（72 / 248,591 B）、`pack-pwn`（40 / 100,906 B）、`pack-crypto`（20 / 58,406 B）、`pack-reverse`（54 / 216,502 B）、`pack-misc`（40 / 97,354 B）、`pack-traffic`（20 / 61,188 B）、`pack-ai-security`（20 / 52,234 B）、`pack-academy`（4 / 69,877 B）、`pack-cloud`（12 / 40,585 B）、`pack-chain`（16 / 38,251 B）、`pack-mobile`（16 / 40,537 B）、`pack-ops`（52 / 118,992 B）、`offline-full`（396 / 1,254,203 B）。全部 zip 的 SHA-256 与 manifest 一致、`testzip` 通过、路径安全（无 `..`/绝对路径/冒号），`full-offline` 覆盖全部 341 个工具入口。
- **Windows MSI**：`tauri.conf.json` 更新 `productName: "CTFkit 2.0"`、`version: "2.0.0-rc1"`、`bundle.active: true`、`targets: ["msi"]`、`publisher: "axiuci"`、WiX `version: "2.0.0"` / `language: "zh-CN"` / `upgradeCode: "F5403F12-EFFE-4D4E-B6C9-7BF157222132"`；新增 `v2/packaging/stage_msi_resources.py` 暂存运行时资源到 gitignore 的 `v2/packaging/msi_resources/`（392 文件 / 4,349,539 B，排除 `scripts/**/docs` 历史乱码文件名避免 WiX 936 代码页 `LGHT0311`）；根 `.gitignore` 增加 staging、Tauri target 与 build/node_modules 规则。Tauri 自带 WiX 3.14.1 下载卡住时改由可用镜像 `https://gh-proxy.com/<github-url>` 手工下载并校验 SHA-256（`6ac824e1642d6f7277d0ed7ea09411a508f6116ba6fae0aa5f2c7daa2ff43d31`）放入 `%LOCALAPPDATA%\tauri\WixTools-3.14.1`。
- **最终 MSI**：`releases_v2.0.0-rc1/CTFkit-2.0.0-rc1-x64.msi`（8,462,099 B，SHA-256 `b8984ab2bd8a0670cac026522bdbf31a399e3c2706adcdd3edd9016861ca9a53`）；另生成 `SHA256SUMS.txt` 覆盖 MSI + 14 个 zip。
- **文档**：`v2/README.md` 新增「2.0.0-rc1 打包与发布」节并同步发布状态/已知限制/构建命令；`v2/docs/ARCHITECTURE.md` 同步 SHA-256 已回填与发布包说明；本文件补充真机冒烟记录。

### 真机冒烟（PC-20261228QECA）
- **安装**：最终 MSI 静默安装 `/qn /norestart` exit 0；ARP `DisplayName=CTFkit 2.0`、`DisplayVersion=2.0.0`、`Publisher=axiuci`、`InstallLocation=C:\Program Files\CTFkit 2.0\`、卸载 ProductCode `{87A7EB06-2B0F-4221-80E6-02C645197277}`；安装目录 395 文件 / 29,579,202 B，含 `ctfkit-app.exe`、`WebView2Loader.dll`、`recipes/`、`scripts/`、`v2/` 及卸载快捷方式；公共桌面 `CTFkit 2.0.lnk`、开始菜单 `CTFkit 2.0\CTFkit 2.0.lnk` 指向 `C:\Program Files\CTFkit 2.0\ctfkit-app.exe`；1.x 的 `CTFkit 1.13.4` ARP、安装目录、用户桌面快捷方式（指向原 `javaw.exe`）均保留。
- **启动**：干净 PATH（系统目录 + Python313）从 `C:\Windows\System32` 启动已安装 `ctfkit-app.exe`，进程窗口标题 `CTFkit 2.0 rc1`；真实桌面截图为 `screenshots_rc1_msi/06_installed_app_wide_window.png`（1920×1090 物理 / 1280 CSS，完整 Plan 工作台）与 `screenshots_rc1_msi/05_installed_app_compact_window.png`（1280×770 物理 / 853 CSS，双行顶栏响应式）。
- **安装目录资源端到端**：安装目录 manifest 与仓库/staging manifest 字节一致（SHA-256 `d1f6e897e88a5f10569acca409091317c6ffa5a7663210460a27b6b1b6a6c286`，14 包 SHA 全非空）；从安装目录启动 VulnLab 并以 `ctfkit-core --repo "C:\Program Files\CTFkit 2.0"` 跑 `xss`（17 事实，`web.flag=flag{s2_xss_cookie_heist}`，`plan_status=flag_found`）和 `sqli_err`（14 事实，`sqli.err_func=extractvalue`，`web.flag=flag{l4b_union_1s_e4sy}`，`plan_status=flag_found`），exit 0。
- **离线包导入**：用安装目录 manifest + 发布 zip 对 6 个 ondemand 包（academy/cloud/chain/mobile/ops/full-offline）逐一 `install_from_file` → `installed=true, verified=true, source=offline` → 再 `remove_package` 全成功，缓存目录零残留（与 Tauri `package_import` 共用 core `packages.rs`）。
- **卸载**：`msiexec /x {87A7EB06-2B0F-4221-80E6-02C645197277} /qn /norestart` exit 0；`C:\Program Files\CTFkit 2.0` 移除、ARP 项消失、公共桌面/开始菜单快捷方式消失；`CTFkit 1.13.4` ARP/目录/快捷方式保留；`%LOCALAPPDATA%\com.better.ctfkit\packages` 仍为空；应用/靶场进程已停止、8899 无监听。日志：`releases_v2.0.0-rc1/msi_install.log`、`msi_uninstall.log`；报告：`screenshots_rc1_msi/REPORT.md`。
- **验证边界**：已安装 exe 无法通过 `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` 开 CDP（Tauri 覆盖 WebView2 参数），本机 `omni_device_use` 两次派发均 `DEADLINE_EXCEEDED: not_dispatched`，因此安装版未做 GUI 点击自动化；改为真实桌面截图 + 安装目录资源后端全链路验证。

### 发布
- 提交 `v2` 分支并推送；创建 GitHub 预发布 `v2.0.0-rc1`（Prerelease，标题注明「预发布候选版 rc1 / 关键节点」），上传 14 个 zip + `CTFkit-2.0.0-rc1-x64.msi` + `SHA256SUMS.txt`；未动 `main`。

## 2026-12-31 · 2.0.0-rc1（预发布节点：原生对话框 + `sqli_err` + `xss`）

### 本轮完成
- **版本统一**：17 个源码/配置/文档文件（前端 `package.json` / `package-lock.json` / `app.html` / `mock.ts` / `TopBar.svelte` / `layout.test.ts`，Tauri `Cargo.toml` / `Cargo.lock` / `tauri.conf.json` / `lib.rs`，Rust core `Cargo.toml` / `Cargo.lock` / `lib.rs` / `invariants.rs`，`build_manifest_v2.py`、`npu_backend.py`、`ARCHITECTURE.md`）以及 `manifest.v2.json`、README/progress 全部从 `2.0.0-canary3` 升级为 `2.0.0-rc1`；窗口标题与页面 `<title>` 统一为 `CTFkit 2.0 rc1`。
- **Manifest**：`manifest.v2.json` 重新生成：**341 工具（331 + 10）/ 29 个 Web/SQLi 契约 / 14 包 / `2.0.0-rc1`**；14 个包资产名统一为 `ctfkit-2.0.0-rc1-*.zip`。
- **节点内容**：本节点包含下面三节已完成并真机复验的 rc1 变更——原生保存 / 打开 / 文件夹对话框（`pick_save_path/pick_open_path/pick_folder_path` + 导出/浏览保留手填输入框）、第 11 条 Web 链 `sqli_err`（报错注入自动取 flag）、第 12 条 Web 链 `xss`（反射型 XSS 5 载荷自动取 flag）；旧 canary3/此前 rc1 段落中的「未升版本号」为当时过程记录，当前状态以本段为准。
- **文档**：README 标题/节点说明/rc1 三节标题、版本与发布规则、已知限制、`core` 注释和 `ARCHITECTURE.md` 计数同步到 `2.0.0-rc1`；rc1 剩余清单（旧 1.x 数据导入、Windows `py -3` 精确参数、更多 Web 链、AI 助手、Reverse/Pwn 编排、真题回归集、打包/签名/自动更新、按需包 SHA-256 回填）保留为后续范围。

### 验证
- **Windows 单测/前端**：Rust core `cargo test --lib` → **31 passed / 0 failed**；`manifest-check` → `manifest v2: schema=2 tools=341 packages=14 version=2.0.0-rc1 OK`；前端 `vitest` → **44 passed（4 files：views 10 / layout 6 / settings 3 / logic 25）**；`svelte-check` → **0 errors / 24 warnings**；`vite build` 成功；`cargo build` 成功（仅 `.rsrc merge failure` 链接警告），验证后移除临时 CDP 配置并重建干净 `ctfkit-app.exe`。
- **VM 全量**：`cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1` → **31 unit + 14 invariants = 45 passed / 0 failed**（invariants 129.53s）；`manifest-check` → `schema=2 tools=341 packages=14 version=2.0.0-rc1 OK`。
- **Windows 真机版本校验（PC-20261228QECA）**：带临时 CDP 启动 → `manifest_info` 返回 `version=2.0.0-rc1`、`tool_count=341`、`package_count=14`（directions 13 个），页面品牌版本 `2.0.0-rc1`、页面标题 `CTFkit 2.0 rc1`、进程窗口标题 `CTFkit 2.0 rc1`；移除 CDP 重建干净 exe 后再次启动，窗口标题仍为 `CTFkit 2.0 rc1`，桌面实拍显示标题栏与 `CTFkit` 品牌；截图与报告存 `screenshots_rc1_version/`（2 张 + REPORT.md）；停止应用/Vite/VulnLab，1420/8899/9222 无监听。
- **版本与发布**：统一提交 `fdec69d` 并推送 `v2` 分支（`361d155..fdec69d`，基于 `2.0.0-canary3` 的 XSS 提交），未向 `main` 推送、未打包 MSI、未发 GitHub Release（本节点仅更新 `v2`）。

## 2026-12-31 · rc1 推进（基于 canary3，未升版本号）：反射型 XSS 全自动链 `xss`

### 本轮完成
- **新工具 `xss_exploit`**（`v2/tools/web/13_xss/xss_exploit.py`，基于 `wc.py`）：内置 5 个 `document.cookie` 载荷变体逐个投递并在响应中抓 flag（`script cookie` / 闭合 script / `<img src=x onerror=document.cookie>` / `<svg onload=document.cookie>` / `Image` 外带）；`--payload` 非空时只试自定义载荷（支持真实题外带回调）；支持 `--method GET/POST`、`--data`、cookie/header、`--json`；输出 `steps` 供 exp.py 重放；未取到 flag 但载荷反射时 `ok=true` 保留证据（提示需管理员访问/外带回调）。
- **Manifest**：`build_manifest_v2.py` 新增 `EXTRA_TOOLS: xss_exploit`；`WEB_SCAN_TOOLS` 新增 `xss_scan → xss_exploit`（补 `json_file_arg: json` 契约）；`WEB_EXPLOIT_TOOLS` 新增 `xss_exploit` 备用载荷 `payload=<img src=x onerror=document.cookie>`；`manifest.v2.json` 重新生成：**341 工具（331 + 10）/ 29 个 Web/SQLi 契约 / 14 包 / `2.0.0-canary3`**。
- **Solver**：`CHAINS` 扩到 11 条非 UNION 链；`chain_spec("xss")`：`xss_scan → xss_exploit`，`defaults: &[]`（利用阶段自动轮询 5 个内置载荷，避免被 `<script>` 锁死），`alt: payload=<img src=x onerror=document.cookie>`，`rescan: all-params=true`；`stage_web_scan → stage_web_exploit` 全自动；导出 `exp.py` 走通用请求重放（`steps` + `final_url` + `flag`）。
- **Plan 引擎**：`CHAIN_METAS` 扩到 12 条（`xss`：`probe_tool=xss_scan`、`exploit_tool=Some("xss_exploit")`、base_confidence 0.16、cost 2、keywords `xss/跨站脚本/跨站/反射型/document.cookie/script`、follow_nodes `[("xss_exploit", "投递 document.cookie 载荷并抓 flag")]`）；`normalize_chain_hint` 精确/包含别名、`path_hint` `/vuln/xss`→`xss`；`plan_probe_evidence` 新增 XSS 分支（原样回显 0.93/0.91，证据含反射载荷与命中参数）；计划启动/选择/续跑/重跑按通用 web 链路径自动工作；LLM 反思系统提示词与 `main.rs` help、`lib.rs` 注释加入 `xss`。
- **前端**：`types.ts` `WebChain` 加 `xss`；`logic.ts` `WEB_CHAINS` 新增 `XSS · 反射型跨站脚本`（short `XSS`、lab `http://127.0.0.1:8899/vuln/xss?q=hi`、steps `xss_scan/xss_exploit/→ flag`、默认 options 占位 `payload=<script>document.cookie</script>; method=GET`）、`FACT_HINTS` 更新 `web.chain/web.kind/web.scan_payload`、`PLAN_TYPE_OPTIONS` 13→14 项（`web` hint 加 XSS，新增 `{id:'xss', label:'XSS'}`）；`mock.ts` 的 `oneclick_web`、`chainMeta`、路径/关键词识别、`allChains`、`buildMockPlan` 支持 `xss`，`web.scan_payload=<script>alert(1)</script>`、`web.payload=<script>document.cookie</script>`、mock flag `flag{mock_xss_cookie_heist}`；`tool_count` 与 `TopBar` 提示改 341；`logic.test.ts` 更新 12 条链列表、14 项题型、xss 期望事实/steps 与 11 条非 UNION Mock 链。
- **测试**：`invariants.rs` manifest 断言改 341 工具，Web 链契约列表加 `("xss_scan","xss_exploit","xss_scan.py")`；`web_chains_end_to_end_on_local_lab` 加 `xss`（expected `flag{s2_xss_cookie_heist}`，动作 `xss_scan → xss_exploit`，`web.kind=xss`、`web.payload` 含 `document.cookie`、`web.final_url` 指向 `/vuln/xss?q=` 且含载荷，exp.py 独立复现/writeup/zip/清理）；新增 `plan_engine_xss_chain_end_to_end`（自动识别 xss、DAG 无环、只扫描一次、不误走其它利用链、exp.py 独立复现）；`plan.rs` 单测增加 `normalize_chain_hint` xss 断言与 `explicit_xss_url_detected_and_follow_node_ready`。

### 验证
- **Windows 单测/前端**：Rust core `cargo test --lib` → **31 passed / 0 failed**（新增 plan 单测）；`web_chains_end_to_end_on_local_lab` 通过（28.82s）；`plan_engine_xss_chain_end_to_end` 通过（1.51s）；`manifest-check` → `manifest v2: schema=2 tools=341 packages=14 version=2.0.0-canary3 OK`；前端 `vitest` → **44 passed（4 files：views 10 / layout 6 / settings 3 / logic 25）**；`svelte-check` → **0 errors / 24 warnings**；`vite build` 成功；`cargo build` 成功（仅 `.rsrc merge failure` 链接警告）。
- **VM 全量**：`cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1` → **31 unit + 14 invariants = 45 passed / 0 failed**；`manifest-check` → `schema=2 tools=341 packages=14 version=2.0.0-canary3 OK`。
- **Windows 真机复验（PC-20261228QECA）**：Tauri 应用 Plan 页题型选择 `XSS`，目标 `http://127.0.0.1:8899/vuln/xss?q=hi` → 首次授权确认 → 自动完成：`xss_scan` 命中「反射型 XSS（原样回显）」（`<script>alert(1)</script>`，260ms）→ `xss_exploit` 自动命中 `script cookie` 载荷 `document.cookie`，取到 `flag{s2_xss_cookie_heist}`；Plan 状态 `flag_found`、17 条事实（`web.chain=xss`、`web.kind=xss`、`web.param=q`、`web.scan_name=反射型 XSS（原样回显）`、`web.scan_payload=<script>alert(1)</script>`、`web.scan_evidence=...`、`web.payload=<script>document.cookie</script>`、`web.evidence=script cookie：...flag{...}`、`web.final_url=http://127.0.0.1:8899/vuln/xss?q=%3Cscript%3Edocument.cookie%3C%2Fscript%3E`、`web.flag=flag{s2_xss_cookie_heist}`）、**4/24 请求、1095ms**；NPU 语义先验 3541ms（+0.044）、NPU LLM 反思 14300ms；通过 Tauri `export_exp` 导出 `dialog_test_out\xss_exp_ok.py`（1826 B），独立 `python` 运行输出 `[+] FLAG: flag{s2_xss_cookie_heist}`。截图存 Windows 项目目录 `screenshots_rc1_xss/01_xss_plan_window.png`。验证后移除临时 CDP 配置并重建干净 `ctfkit-app.exe`，停止 Vite / VulnLab / 应用进程，1420/8899/9222 无监听。
- **版本与发布**：保持 `2.0.0-canary3` 不升版本号；提交并推送 `v2` 分支，未动 main、未打包 MSI、未发 Release。rc1 剩余清单：旧 1.x 数据导入、Windows `py -3` 精确参数、更多 Web 链（NoSQL/CRLF/HDR、auto_scan）、AI 助手与 AI Security 工作台、Reverse/Pwn 编排、真题回归集、打包/签名/自动更新、按需包附件与 manifest SHA-256 回填。

## 2026-12-31 · rc1 推进（基于 canary3，未升版本号）：报错注入全自动链 `sqli_err`

### 本轮完成
- **Solver 新链 `sqli_err`**：`solver.rs` 的 `CHAINS` 扩到 10 条非 UNION 链；`oneclick_web` 对数字型目标默认空引号；`stage_err_payload` 调 `err_payload`，命中后通过 `normalize_err_fact` 把 `mysql-extractvalue` 等 tag 归一化为 `extractvalue`（原始 tag 存 `sqli.err_tag`，`sqli.err_func` 存归一化值）→ `stage_err_extract` 调 `err_extract`（`what=flag`、显式 `func`、未指定时 `max=600`），失败时用 `func=auto` 兜底一次；`err_payload` 无命中且 quote 非空自动清空 quote 重试一次；失败分支固定 2–3 选项（数字型重试 / 布尔盲注 / 时间盲注 / auto 再取，按已尝试过滤并截断到 3）。`continue_err_branch`、`choose_branch` 续跑与 `export_err_exp` 接入；导出脚本独立可用。
- **Plan 引擎**：`CHAIN_METAS` 扩到 11 条并新增 `sqli_err`（probe `err_payload`、cost 8、follow `err_extract`）；`/vuln/err` 路径特征、`err/error/报错/extractvalue/updatexml/sqli_err` 关键词与精确别名；数字型默认空引号；`plan_probe_evidence` 对 `sqli.err_func` / `sqli.err_value` 给证据分；`plan_execute_selected` / `plan_select_and_execute` / `plan_resume_node` / `plan_rerun_node` 接入；LLM 反思系统提示词链列表加入 `sqli_err`。
- **Manifest 契约修复**：`build_manifest_v2.py` 的 `err_extract` 移除 `sqli.err_func -> func` 直接消费（原值 `mysql-extractvalue` 不在 `--func` choices 中，会在直接执行步骤卡时 argparse 失败）；改由 solver 归一化显式传 `--func`，单独执行时用默认 `auto` 兜底。`manifest.v2.json` 重新生成（340 tools / 27 contracts / 14 packages / `2.0.0-canary3`）。
- **前端**：`types.ts` `WebChain` 加 `sqli_err`；`logic.ts` `WEB_CHAINS` 新增 `sqli_err`（lab `http://127.0.0.1:8899/vuln/err?id=1`、`ERR`、步骤 `err_payload`/`err_extract`）、`PLAN_TYPE_OPTIONS` 13 项、`FACT_HINTS` 与 `expectedFactsForChain` 支持 `sqli.err_func` / `sqli.err_value`；`mock.ts` 的 `oneclick_web` 与 `buildMockPlan` 支持 `sqli_err` 识别/元数据/事实回填；`logic.test.ts` 更新 11 条链、13 项题型、期望事实与 10 条非 UNION mock 链断言。`src-tauri/src/lib.rs` 注释、`main.rs` CLI 帮助同步。
- **测试**：`invariants.rs` 把 `sqli_err` 加入 `web_chains_end_to_end_on_local_lab`（校验动作顺序 `err_payload`→`err_extract`、归一化事实、独立 exp.py 复现、writeup/zip、临时工作区清理），并新增 `plan_engine_err_chain_end_to_end`（Plan auto 识别 `sqli_err`、DAG 无环、动作不误走其它利用链、`target.quote=""`、exp.py 独立复现）；`plan.rs` 单测新增 `normalize_chain_hint` 与 `explicit_sqli_err_numeric_url_detected_and_empty_quote`。

### 验证
- **VM 全量**：`cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1` → **30 unit + 13 invariants = 43 passed / 0 failed**（invariants 95.27s）；`cargo run --quiet --manifest-path v2/core/Cargo.toml -- --repo . manifest-check` → `manifest v2: schema=2 tools=340 packages=14 version=2.0.0-canary3 OK`。
- **Windows 前端**：`npx vitest run` → **44 passed（4 files：views 10 / layout 6 / settings 3 / logic 25）**；`npx svelte-check --tsconfig ./tsconfig.json` → 0 errors / 24 warnings；`npx vite build` 成功；`cargo build`（Tauri 应用，清理 CDP 后）成功，仅 `.rsrc merge failure` 链接警告。
- **Windows 单测/环境说明**：Windows 直接跑 `cargo test` 时 30 unit 全过，invariants 11 passed / 2 failed（`json_file_output_runner_parses_web_scan_rows` 的 `act-1.json` 路径缺失、`plan_engine_bool_rerun_and_solver_interface` 缺 Python `z3`），均为该环境既有差异；同一提交在 VM 全量 43 passed 已确认与本次改动无关。
- **Windows 真机复验（PC-20261228QECA）**：Tauri 应用 Plan 页题型选择 `SQLi · 报错注入`，填 `http://127.0.0.1:8899/vuln/err?id=1` → 首次授权确认 → 自动执行完成：`err_payload` 命中 `mysql-extractvalue`/`mysql-updatexml`（回显 `5.7.44-lab`）、`orderby_probe`/`ssti_scan` 并行探测未抢跑，`err_extract --func extractvalue --what flag` 返回 `flag{l4b_union_1s_e4sy}`；Plan 状态 `flag_found`、14 条事实（`sqli.err_func=extractvalue`、`sqli.err_tag=mysql-extractvalue`、`sqli.err_value=flag{l4b_union_1s_e4sy}`、`web.chain=sqli_err`、`target.quote=""`）、4/24 请求、NPU 语义先验（3761ms）与 NPU LLM 反思（13786ms）均成功；通过 Tauri `export_exp` 导出 `dialog_test_out\sqli_err_exp_ok.py`（2511 B），独立 `python` 运行输出 `[+] FLAG: flag{l4b_union_1s_e4sy}`；截图存 Windows 项目目录 `screenshots_rc1_sqli_err/01_sqli_err_plan_window.png`。验证后移除临时 CDP 配置并重建干净 `ctfkit-app.exe`，停止 Vite / VulnLab / 应用进程，1420/8899/9222 无监听。
- **版本与发布**：保持 `2.0.0-canary3` 不升版本号；提交并推送 `v2` 分支，未动 main、未打包 MSI、未发 Release。rc1 剩余清单：旧 1.x 数据导入、Windows `py -3` 精确参数、更多 Web 链（NoSQL/CRLF/HDR、xss/auto_scan）、AI 助手与 AI Security 工作台、Reverse/Pwn 编排、真题回归集、打包/签名/自动更新、按需包附件与 manifest SHA-256 回填。

## 2026-12-31 · rc1 推进（基于 canary3，未升版本号）：原生保存 / 打开对话框

### 本轮完成
- **Tauri 原生对话框**：`v2/app/src-tauri/Cargo.toml` 新增 `tauri-plugin-dialog = "2"`（锁定 2.9.0 / rfd 0.18.0，Cargo.lock 同步）；`lib.rs` 初始化插件并注册三个 async 命令 `pick_save_path / pick_open_path / pick_folder_path`（保存 / 打开 / 文件夹；支持默认文件名、过滤器、标题，取消返回 `null`，结果路径统一转为字符串）。同步命令在主线程执行，改为 async 避免阻塞式对话框死锁。
- **导出命令**：`export_exp(dest?)` / `export_writeup(dest?)` 保持工作区内产物生成（`scripts/exp.py`、`writeup.md`）不变；若传入用户选择的保存路径，`export_to_dest` 创建父目录并复制到目标路径，返回目标绝对路径；`dest` 为空仍返回工作区相对路径。`save_zip` 保持原语义，前端空路径时先弹原生保存框。
- **前端**：`store.svelte.ts` 新增 `pickSavePath / pickOpenPath / browseZipDest / defaultZipName`，`exportExp / exportWriteup` 先弹保存对话框（`exp.py` / `writeup.md` 默认名与 `.py` / `.md` 过滤器），取消 toast「已取消导出…」且不新增产物，成功后打开工作区对应产物；`saveZip` 空路径弹原生保存框并回填 `zipDest`，手填路径继续直接保存。`ArtifactsPanel.svelte` zip 行新增「浏览」按钮并更新占位提示；`PluginPanel.svelte` 离线 zip 输入框新增「浏览」按钮（原生打开框筛选 `离线包 Zip (*.zip)`）并保留手填输入框。
- **Mock / 测试**：`mock.ts` 增加 `pick_save_path / pick_open_path / pick_folder_path`（`dialogOverride` 可模拟取消或选定路径，`dialogCalls` 记录调用）、`export_*` 支持 `dest` 并返回对应路径；`views.test.ts` 新增「rc1 原生保存 / 打开对话框」4 个测试（保存框参数与导出路径、取消、zip 空路径弹窗/手填直存/取消、浏览按钮与插件回填）；前端测试数 40 → 44。

### 验证
- **前端（Windows）**：`npx vitest run` → **44 passed（4 files：views 10 / layout 6 / settings 3 / logic 25）**；`npx svelte-check --tsconfig ./tsconfig.json` → **0 errors / 24 warnings**；`npx vite build` 成功。
- **Rust / Tauri（Windows）**：`cargo build` 成功（仅 `.rsrc merge failure` 链接警告）；未改动 Rust core，沿用 canary3 基线 29 unit + 12 invariants = 41 passed。
- **Windows 真机复验（PC-20261228QECA）**：
  - 通过真机 CDP 在 UI 发起 SQLi 一把梭并确认授权，命中 `flag{l4b_union_1s_e4sy}`（22 事实）后展开产物面板，点击「导出 exp.py」：弹出 `#32770` 原生保存框，标题 `CTFkit · 导出 exp.py`，默认名 `exp.py`，过滤器 `Python 脚本 (*.py)`；Win32 设置路径 `dialog_test_out\exp_dialog_ok.py` 并点击保存，文件落盘 2167 B，编辑器自动打开 `scripts/exp.py` 并载入脚本；再次打开后点取消，toast 显示「已取消导出 exp.py」，产物列表不变。
  - 点击「导出 writeup」：原生保存框 `CTFkit · 导出 writeup.md` / 默认 `writeup.md` / `Markdown 报告 (*.md)`；保存 `writeup_dialog_ok.md` 9781 B，含 `flag{l4b_union_1s_e4sy}` 与 `orderby_probe`；编辑器打开 `writeup.md`。
  - 清空 zip 路径后点击保存做题包：原生保存框 `CTFkit · 保存做题包`，默认名 `ctfkit-pack-20261231-135553.zip`、过滤器 `Zip 压缩包 (*.zip)`；保存 `pack_dialog_ok.zip` 13064 B（11 entries，含 `writeup.md`、`scripts/exp.py`、`.ctfkit/facts.json` 等），toast「做题包已保存：…」，`zipDest` 回填保存路径；手填 `typed_zip_ok.zip` 后直接落盘、未弹任何 `#32770` 对话框。
  - 插件包面板点击「浏览离线 zip 文件」：弹出 `CTFkit · 选择离线包 zip`，筛选 `离线包 Zip (*.zip)`；选定 `test_payloads\academy-payload.zip` 后 `#pkg-offline-path` 回填该路径。
  - 真机测试临时加入 `additionalBrowserArgs: "--remote-debugging-port=9222 --remote-allow-origins=*"`，完成后已移除并重建干净 `ctfkit-app.exe`（6.14s）；停止 Vite / VulnLab / ctfkit-app，1420/8899/9222 无监听；截图存 Windows 项目目录 `screenshots_rc1_dialogs/`（6 张）。
- **版本与发布**：保持 `2.0.0-canary3` 不升版本号（rc1 剩余清单未完成：旧 1.x 数据导入、Windows `py -3` 精确参数、更多 Web 链、AI 助手、Reverse/Pwn 编排、真题回归集、打包/签名/自动更新、按需包 SHA-256 回填）；提交并推送 `v2` 分支，未动 main、未打包 MSI、未发 Release。

## 2026-12-31 · 2.0.0-canary3（插件包下载 / SHA-256 校验 / 本地缓存 / 离线导入）

### 本轮完成
- **核心模块 `v2/core/src/packages.rs`**：
  - 纯 Rust 流式 SHA-256（`Sha256` / `sha256_hex` / `file_sha256`，无新增依赖）；校验值支持 `sha256:` 前缀与大小写归一化，必须 64 位十六进制；manifest 与显式 override 都没有校验值时拒绝安装。
  - `PackageStatus` / `InstalledMeta` / `status_all`：返回内置（core/default）、已安装、未安装、可更新、损坏状态及版本、来源、路径、文件数、字节数、SHA-256、校验标记、安装时间；读取 `<id>.meta.json`，目录缺失/残留/记录损坏给出明确 error。
  - `install_from_url`：按 `url_template` 渲染 GitHub Releases 地址（`{version}`/`{asset}`），支持镜像 URL；`http_download` 通过系统 curl 参数数组下载（不经过 shell，`--connect-timeout 20 --max-time 600`，Windows 隐藏控制台，限制 512MiB）。
  - `install_from_file`：离线 zip 导入走同一 SHA-256 校验 / 安全解压 / 原子替换 / 元数据流程；`remove_package` 仅允许卸载 ondemand 包并清理目录与记录。
  - 安全解压 `extract_zip_safe`：拒绝绝对路径、`..`、盘符冒号、符号链接、空包；限制 20000 文件 / 1GiB 解压体积；staging 解压 → 旧目录备份 → 替换 → 清理备份，失败回滚保留旧版本。
  - 新增 7 个单元测试：SHA-256 向量与流式等价、URL/校验值规范化、内置/按需状态、离线安装与卸载、SHA 缺失/不匹配拒绝、zip-slip/空包拒绝、本地 TCP HTTP 下载安装与临时文件清理。
- **Tauri 命令层（`src-tauri/src/lib.rs`）**：`AppState.pkg_dir` 取 `CTFKIT_PACKAGE_DIR` 或 `app_local_data_dir()/packages`（回退 `repo/v2/.packages`）；新增并注册 `package_status / package_install / package_import / package_remove / open_package_dir`；`package_install` 与 `package_import` 使用 `spawn_blocking` 避免阻塞 UI 线程；`manifest.rs` 的 `PluginPackage` 新增 `url_template` 字段保留下载模板。
- **前端**：`types.ts` 新增 `PackageStatus`；`store.svelte.ts` 新增 `packageStatuses`、`packageBusyId`、`packageError`、`refreshPackages/installPackage/importPackage/removePackage/openPackageDir/packageStatusOf`，`init()` 拉取状态；`mock.ts` 增加 `package_status/install/import/remove/open_package_dir` 并让演示包带下载模板与校验值；`PluginPanel.svelte` 改为完整插件包管理界面——按需包状态 chip（已安装/可更新/未安装）、版本/来源/文件数/大小/SHA-256 前缀、下载安装/更新/重新下载/卸载按钮；新增「离线包 / 镜像安装」卡片（按需包下拉、本地 zip 路径、自定义 URL、手动 SHA-256、导入/安装按钮、打开缓存目录）；manifest 未回填 SHA-256 时禁用下载并提示离线/镜像安装。
- **文档与版本**：版本统一到 `2.0.0-canary3`（前端、Tauri、core、锁文件、ARCHITECTURE、manifest 构建脚本），重新生成 `manifest.v2.json`；README/progress/ARCHITECTURE 同步插件包 IPC、缓存布局与安全约束。

### 验证
- **Rust core（VM）**：`cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1` → **29 unit + 12 invariants = 41 passed / 0 failed**。
- **前端（VM）**：`npx vitest run` → **40 passed（4 files：views 6 / layout 6 / settings 3 / logic 25）**；`npx svelte-check --tsconfig ./tsconfig.json` → **0 errors / 24 warnings**；`npx vite build` 成功。
- **Manifest**：`ctfkit-core --repo ../.. manifest-check` → `schema=2 tools=340 packages=14 version=2.0.0-canary3 OK`。
- **Python 回归**：VulnLab 5 个测试文件 25 passed / 0 failed。
- **Windows 构建检查（离线期间）**：VM 安装 `x86_64-pc-windows-gnu` 目标后执行 `cargo check --target x86_64-pc-windows-gnu --manifest-path v2/app/src-tauri/Cargo.toml` 通过（`Finished dev profile`，exit 0）；资源编译用本地临时 stub windres 绕过（仅用于类型检查，未进入仓库）。
- **Windows 真机复验（PC-20261228QECA，2026-12-31 设备上线后补验）**：
  - 同步：Windows 本地 clone `C:\Users\Administrator\ctfkit_v2_local\beta5\ctfkit-beta5` 原停在 canary1 且带未提交改动（已 `git stash` 备份），通过 VM 生成的 git bundle 快进到 canary3；`cargo build` 在 clone 自己的 `target` 中成功（仅 `.rsrc merge failure` 链接警告）。注意旧 clone `ctfkit_v2_local\ctfkit` 仍为 beta1；若沿用它的 target 目录，`find_repo_from(exe)` 会解析到旧 clone 的 beta1 manifest（已验证该现象），因此必须用当前 clone 的 `v2\app\src-tauri\target\debug\ctfkit-app.exe`。
  - 插件面板：6 个按需包全部显示未安装、canary3 资源名与禁用下载提示；离线包 / 镜像安装卡片含目标包下拉、离线路径/SHA-256、自定义 URL/SHA-256 输入框与「导入离线包 / 从 URL 安装 / 打开缓存目录」。
  - 离线导入：未填 SHA-256 被前端拦截并 toast 提示；错误 SHA-256 被后端拒绝（显示期望/实际 SHA）且缓存目录不创建；正确 SHA-256 导入 academy 成功，chip 变为「已安装」、`v2.0.0-canary3`、`离线导入 · 2 文件 · 64 B`、SHA-256 前缀，缓存 `%LOCALAPPDATA%\com.better.ctfkit\packages\academy` + `academy.meta.json` 落盘；重启程序后状态保持；卸载后目录与 meta 清理，chip 回到「未安装」。
  - 安全：zip-slip 测试包被拒绝（`压缩包含不安全路径：../evil_escape.txt`），缓存外无 `evil_escape.txt`；内置包 `web` 经 `package_remove` 被拒绝（`web 随安装包内置，无需下载或卸载`）；非 http(s) URL 被拒绝（`下载地址只允许 http:// 或 https://`）。
  - URL 下载：本地 HTTP 服务器提供 cloud zip，通过「从 URL 安装」+ 手动 SHA-256 安装成功，meta `source=download`，缓存 `cloud/cloud/{notes.txt,meta.json}` 落盘且无临时 zip 残留；toast「已安装…SHA-256 已校验」；卸载清理成功。
  - 打开缓存目录：点击按钮与直接调用命令均打开 `%LOCALAPPDATA%\com.better.ctfkit\packages`（Shell 窗口 LocationURL 确认），测试后关闭窗口。
  - 真机发现并收尾：窗口标题、页面 `<title>`、`package.json` 描述、Tauri `Cargo.toml` 描述、NPU 后端 docstring 仍残留 canary2 字符串，已统一改为 canary3；已安装卡的提示改为「重新下载暂不可用；可卸载后通过下方离线包/镜像安装更新」；真机验证时临时加的 CDP `additionalBrowserArgs` 已移除并重建干净 exe。
  - 截图：`screenshots_canary3/`（`01_initial.png`、`02_plugin_panel_top.png`、`03_offline_installed.png`、`04_install_card_bottom.png` 等）。
- **版本与发布**：提交并推送 `v2` 分支；未动 main、未打包 MSI、未发 Release。

## 2026-12-30 · 2.0.0-canary2（手动做题 / 靶场入口 + VulnLab 首页优化 + CTF 真题精选）

### 本轮完成
- **三视图入口**：顶栏 `view-nav` 新增 `Plan / 手动做题 / 靶场` 三个入口（`app.view` 驱动 `PlanView / ToolboxView / LabView`）；命令面板新增「切换到 Plan 工作台」「打开 手动做题（工具库）」「打开 靶场（VulnLab）」「启动/停止本地靶场」；`setView` 关闭命令面板与 DAG 抽屉，不直接刷新靶场（由 `LabView.onMount` 拉取）。
- **手动做题页（`ToolboxView.svelte`）**：通过 Tauri `manifest_tools` 加载 340 个工具，左侧搜索 + 方向筛选，右侧详情/参数表单；select 参数全部附带可见自定义输入框（非空优先，空字符串可显式传参）；支持 check/number/textarea/file、高级参数折叠、与 Rust `resolve_argv` 一致的等价命令行预览；URL 目标先校验格式与白名单，首次授权进 AuthDialog，确认后执行 `run_tool`，结果展示耗时/exit/实际命令/stdout/stderr/flag/写回事实，可重置参数。
- **靶场页（`LabView.svelte`）**：状态 chip（未启动 / 运行中内置 / 运行中外部）、一键启动/停止/刷新/打开首页；离线态启动按钮 + 真题入口 + 命令行说明；进度条、下一关推荐（查看本关 / 用 Plan 打）、关卡搜索 + 分类/难度/状态筛选、关卡详情（故事/提示/阶段 2/打开题目页/用 Plan 打这关/看题解/复制地址）与 Flag 提交内联反馈；真实模式调用 `/challenges`、`/api/progress`、`/api/next`；POST 关卡不可「用 Plan 打」；初始选中 `/api/next` 推荐关（修正 `refreshLab` 状态写入顺序，避免先落 `labChallenges` 触发 effect 错选第一关）。
- **CTF 真题精选（`labRefs.ts`）**：7 条官方入口（CyLab Academy 原 picoCTF / OverTheWire Bandit / PortSwigger Web Security Academy / CTFHub / 攻防世界 XCTF / NSSCTF / BUUCTF），含说明、官方入口按钮与本地热身关跳转；不搬运题面与附件。
- **VulnLab Web 首页（`scripts/web/lab/vuln_lab.py`）**：重写 `render_index()` 为现代暗色卡片 UI，服务端渲染 54 关 + 搜索/分类/难度/状态筛选 + 学习进度 + 每关卡片 + 底部真题精选卡片；新增 `GET /lab.js`；CORS 头与 `do_OPTIONS` 预检；`POST /api/submit` 的 wrong 响应补充 `challenge_id`（前端同时补默认值兼容旧版）。保留 `CTF 新手村靶场`、`共 <b>54</b> 个关卡`、叙事转义、`&lt;script&gt;`、首页/关卡表无 `flag{` 等断言。
- **Tauri 后端（`v2/app/src-tauri/src/lib.rs`）**：新增 `manifest_tools / lab_status / lab_start / lab_stop / open_external`；`LabProcess { child, port }` 保存在 `AppState.lab`；`lab_start` 校验端口 ≥1024，使用 `runner.python` 启动 `scripts/web/lab/vuln_lab.py --port <port>`（cwd `scripts/web`、Windows 隐藏控制台、轮询 3.5s），`lab_status` 同时识别外部 8899；`lab_stop` 与 `RunEvent::Exit` 清理进程（Windows 先 `taskkill /PID <pid> /T /F` 再 `child.kill/wait`，避免 `py` launcher 残留 python 占用端口）；`open_external` 校验 http(s)/长度 ≤2048/拒绝空白、引号、反斜杠、换行，Windows 用 `explorer <url>` 避免 cmd 解析 `&`；修正转义字符字面量 `c == '\''`。
- **布局打磨**：非 Plan 视图使用 `.workspace-body.layout-full` 全宽，不渲染事实黑板/产物侧栏抽屉，顶栏只在 Plan 显示事实/产物按钮；靶场顶部进度 + 推荐在 ≤760px 才改为单列，840×500 真机窗口下并排显示、首屏可见列表与详情。
- **前置修复合并**：上一轮「新建/初始化工作区自动重放 LLM 配置」（`buildLlmConfig/pushLlmConfig`、init/newWorkspace/closeWorkspace 重放、`settings.test.ts` 3 个测试）与本次功能一起提交。
- **版本与发布**：统一升到 `2.0.0-canary2`（前端 `package.json`/`package-lock.json`/`app.html`/`TopBar`/`mock`/`layout.test.ts`；Tauri `Cargo.toml`/`tauri.conf.json`/`lib.rs`；core `Cargo.toml`/`Cargo.lock`/`lib.rs`/`invariants.rs`；`v2/docs/ARCHITECTURE.md`；`build_manifest_v2.py`；`tools/npu/npu_backend.py`），重生成 `manifest.v2.json`（340 tools / 27 contracts / 14 packages / `2.0.0-canary2`）；提交并推送 `v2` 分支，未动 main、未发 Release / MSI。

### 验证
- 前端：`npx vitest run` → **38 passed（4 files）**；`npx svelte-check --tsconfig ./tsconfig.json` → **0 errors / 24 warnings**；`npx vite build` 成功。
- Python 靶场回归：`test_r29_lab.py` 7 + `test_r30_lab_story_stages.py` 6 + `test_r32_flag_submit_progress.py` 4 + `test_r45_academy_arena.py` 4 + `test_r46_arena_crypto_pwn.py` 4 = **25 passed / 0 failed**。
- **Windows 真机（PC-20261228QECA）**：`cargo build` 成功（仅 `.rsrc merge failure` 链接警告）。
  - 顶栏三入口与页面切换正常（840×500 下 `layout-full` 全宽，无横向溢出）；手动做题页 340 工具、首工具 `orderby_probe` 2 个 select + 2 个自定义输入框，命令行预览符合契约默认；填 `http://127.0.0.1:8899/vuln/get?id=1` / `id` 运行触发首次授权弹窗，确认后真实执行 279ms、exit 0、`first_bad=4` / `columns=3`、写回事实 `sqli.columns` / `sqli.first_bad`。
  - 靶场页真实拉取 54 关、0/54 进度、下一关 robots；搜索 robots 得 1/54；选中 SQLi 关卡提交错误 flag 出现内联警告 + 错题 toast；提交 `flag{l4b_union_1s_e4sy}` 后进度 1/54、完成标记出现（测试后清理测试进度/错题文件恢复干净状态）；「用 Plan 打这关」跳转 Plan 且目标 URL 预填、题型 `sqli` 生效；真题精选 7 卡；关闭外部靶场后离线态正常；Tauri 一键启动内置 VulnLab（pid 12144）加载 54 关，点停止后 8899 端口释放、无残留 `vuln_lab.py` 进程；浅色主题、命令面板新命令、`open_external` 拒绝 `javascript:` 均通过。
  - 验证后还原临时 CDP 配置（`tauri.conf.json.cdpbak`）并重新 `cargo build` 干净 exe（6.18s），停止 Vite / ctfkit-app / VulnLab，1420/8899/9222 端口全部释放，测试进度/错题文件已清理。截图存 `screenshots_feature_views/`（`02_manual_toolbox_fullwidth.png`、`04_lab_compact.png`、`05_lab_real_picks.png`、`06_lab_offline.png`、`07_lab_light.png`）。
- Rust core：`cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1` → **22 unit + 12 invariants = 34 passed / 0 failed**；Manifest check：`./target/debug/ctfkit-core --repo ../.. manifest-check` → `schema=2 tools=340 packages=14 version=2.0.0-canary2 OK`。

## 2026-12-30 · 2.0.0-canary1（稳定性预检：NPU 观察项修复 + 版本统一）

### 本轮完成
- **3 个 NPU 观察项修复**：
  - `runner.rs` 新增 `run_command_with_timeout`（轮询 `try_wait` + 独立 stdout/stderr 读取线程防管道死锁，超时 kill 并报「NPU 后端超时（Xs）已终止」）；`call_npu()` 使用请求 `timeout_s`（默认 30s，钳制 1..900）。新增 2 个单元测试。
  - `store.svelte.ts` 持久化 `LS.npu.enabled`，`app.init()` 恢复 `llmEnabled`。
  - 设置保存 toast 按是否配置 LLM 模型路径区分「模型调用失败时自动回退」/「未配置 LLM 模型时自动回退」，不再固定写「模型缺失时自动回退」；新增 `src/lib/settings.test.ts` 2 个测试。
- **版本统一 `2.0.0-canary1`**：前端/Tauri/Rust core/manifest 构建脚本/架构文档共 16 个文件；窗口标题同步 `CTFkit 2.0 canary1`；重新生成 `v2/manifest/manifest.v2.json`（340 工具 / 27 契约 / 14 插件包 / `2.0.0-canary1`）。
- README 与 progress 更新为 canary1，并保留 beta5 为历史节点；仍不打包 MSI、不发 Release。

### 验证
- Rust core：`cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1` → **22 unit + 12 invariants = 34 passed / 0 failed**。
- 前端：`npm run check` → 0 errors / 22 warnings；`npx vitest run` → **33 passed（3 files）**；`npm run build` 成功。
- Manifest：`./target/debug/ctfkit-core --repo ../.. manifest-check` → `schema=2 tools=340 packages=14 version=2.0.0-canary1 OK`。
- **Windows 真机复验（2026-12-30，PC-20261228QECA / Intel AI Boost）通过**：同步 `63f2ff0` 后 `cargo build`（v2.0.0-canary1）成功；窗口标题与 `document.title` 为 `CTFkit 2.0 canary1`；`manifest_info` 为 `version=2.0.0-canary1`、`tool_count=340`、`packages=14`；设置页显示 `NPU 可用 · Intel(R) AI Boost`、OpenVINO 2025.4.1、`devices: CPU / GPU / NPU`。
  - 超时治理：UI 设 `timeout=3` 后跑 `sqli_bool` Plan 两次，语义先验 NPU 成功（1799ms / 1461ms），LLM 反思在 3067ms / 3076ms 报错并显示 `NPU 后端超时（3s），已终止`、`本机 NPU/OpenVINO LLM 调用失败，已回退算法引擎`；两次 Plan 均 10/10 步、4/24 req、命中 `flag{l4b_union_1s_e4sy}`（13633ms / 13383ms）。
  - 正常 NPU 路径：恢复 `timeout=30` 后语义先验 NPU 1520ms、LLM NPU 20378ms，10/10 步、4/24 req、命中 flag（13201ms 执行 / 总约 36.2s）。
  - 状态持久化：启用并保存后 `localStorage.ctfkit.npu.enabled=true`；完全重启应用后 LLM / NPU 开关 `aria-checked=true`，模型路径保留。
  - 提示文案：已填 LLM 路径保存提示「模型调用失败时自动回退」；清空路径保存提示「未配置 LLM 模型时自动回退」；恢复路径后回到前者，均不含「模型缺失」。
  - 观察（非 canary1 回归，待后续处理）：点击「新建临时工作区」后新后端 session 的 LLM 配置回到默认关闭，设置页开关仍显示开启，直接生成 Plan 无模型事件；重新「保存并应用」后 NPU 事件恢复正常。建议 `workspace_new` 后按前端 `llmEnabled` 自动重放 `plan_llm_config`。
  - 复验截图与报告：Windows 项目目录 `screenshots_canary1/`（`REPORT.md`、01–05 PNG）；验证结束后已还原临时 CDP 配置并重新构建、停止 Vite/VulnLab/ctfkit-app 进程。
- 本轮改动提交并推送 `v2` 分支（未动 main、未发 Release / MSI）；Windows 真机复验结果随后以文档提交同步。

### 后续修复 · 新建/初始化工作区 LLM 配置自动重放（2026-12-30，未升版本号）
- 问题：`workspace_new` 会替换后端 `Session`，新 session 的 `llm_pending` / `plan.llm` 回到默认关闭；前端 `llmEnabled` 与 localStorage 仍显示开启，导致新建临时工作区或应用重启（`init()` 也走 `workspace_new`）后直接生成 Plan 没有模型事件，必须重新点「保存并应用」。
- 修复（`v2/app/src/lib/store.svelte.ts`）：
  - 抽出 `buildLlmConfig()` 与 `pushLlmConfig()`，`applyLlmConfig()` 复用同一路径，避免配置字段维护分叉。
  - `init()` 从 `localStorage.ctfkit.npu` 恢复 `llmEnabled` 等字段后，若已启用立即 `await pushLlmConfig()`；失败仅 toast 警告，不阻断应用初始化。
  - `newWorkspace()` 与 `closeWorkspace()` 中每次 `workspace_new` 后同样静默重放 `plan_llm_config`（失败仅 toast 警告）；未启用时不额外调用。
- 单测（`v2/app/src/lib/settings.test.ts`）：扩充到 3 个测试——init 恢复字段并重放配置、保存 toast 文案、新建/关闭工作区重放配置 + 未启用不重放。
- 验证（VM）：`npx vitest run` → **34 passed（3 files）**；`svelte-check` → 0 errors / 22 warnings；`npm run build` 成功。
- 验证（Windows 真机，PC-20261228QECA / Intel AI Boost）：
  - 应用重启后不点「保存并应用」直接生成 Plan：语义先验 `ok onnx-openvino · NPU model.onnx 1270ms`、LLM 反思 `ok openvino · NPU Qwen2.5-1.5B-Instruct-int4-ov 13054ms`，命中 `flag{l4b_union_1s_e4sy}`（等待约 20.1s）。
  - 点击「新建临时工作区」后直接生成 Plan（重获授权后）：语义先验 `1171ms`、LLM 反思 `13676ms`，2 条事件均 `ok`、命中 flag；截图 `screenshots_fix_workspace_llm/01_new_workspace_plan_flag.png`、`02_new_workspace_model_events.png`。
  - 点击「关闭并清理临时工作区」后直接生成 Plan：语义先验 `1983ms`、LLM 反思 `14582ms`，2 条事件均 `ok`、命中 flag。
  - 验证后已还原临时 CDP 配置、重建干净 `ctfkit-app.exe`，停止 ctfkit-app / Vite / VulnLab，端口 8899 / 1420 / 9222 已释放。
- 版本与提交：按「累计 3 个 bug 再统一升 patch 并发布」规则，本次为第 1 项修复，先保留在 VM 与 Windows 工作区，未升版本号、未提交推送、未打包 MSI / 未发 Release。

## 2026-12-30 · 2.0.0-beta5（QA P0+P1 全修 + Codex × DeepSeek Harness GUI 全面重构）

### 本轮完成
- **GUI 全面重构**（依据 https://github.com/openai/codex 与 https://github.com/deepseek-ai/deepseek-harness/tree/master）：
  - 设计 token：暗色 Codex 蓝黑 `#0e1116 / #11151c / #151a22` + `#63a8f8/#4176e6` 蓝强调；浅色 Harness 中性白/浅灰 `#f5f7fa / #ffffff / #ebedf2` + 黑主按钮；圆角 3/6/9/12/14/20；0.5px 发丝线；移除暖珊瑚/光晕/重玻璃。
  - 顶栏紧凑化；命令面板独立进入动画（840×500 实测 top=10/bottom=490 完整可见）；Plan 步骤时间线优先 + 候选默认折叠；DAG ≤1000px 默认全屏 + fit-to-view；设置改左侧导航 + 右侧卡片分组；Toasts 可关闭。
- **QA 增量复测 P0/P1 修复（B1 打包暂缓）**：
  - P0 首次授权后 Plan 不生成：`confirmAuth` 在 `this.plan` 为空时重新 `startPlan`，存在 Plan 才 `resumePlan`（浏览器实测 3 步 Plan + flag 正常）。
  - 命令面板裁切：独立 `paletteIn` 动画，不再套用 dialog 的 translate(-50%,-50%)。
  - C1 保存冲空：Mock `write_file` 返回 WorkspaceSnapshot 本体；`saveEditor` 安全 setSnapshot。
  - M2 非法 URL 中文校验；AuthDialog Esc + Tab 焦点圈定 + 主按钮自动聚焦；输入控件打字时 Ctrl+K 不误触；Esc 优先级授权弹窗最高。
  - C2 CLI 公网扫描二次确认不落普通 first_auth；`--opt` 校验、导出失败非零退出码；M1 请求层错误分类/全局墙钟预算/Plan 预算统计与回退；时间盲注预算计数、布尔盲注过早拒绝、upload/xxe 自模拟 flag 泄漏；M3 SIGTERM/启动清扫残留 `/tmp/ctfkit-v2-*`；B3 导出路径相对化；JS 脚本用 node；预算 localStorage 持久化与 1–8/2–16/1–1000/5–3600/0.5–1000 钳制。
- **测试**：Rust core `cargo test` = 18 unit + 12 invariants 全过；前端 `vitest run` 30 passed（layout 测试改为展开候选后断言）；`svelte-check` 0 errors；`vite build` 成功。浏览器 Playwright 复核授权流/键盘/设置/面板几何/预算钳制/Toast 关闭全通过。
- **版本**：2.0.0-beta5（package.json / Cargo.toml / tauri.conf.json / lib.rs / mock / manifest 资产名同步）；不打包 MSI、不发 Release。
- **beta5 信息密度三项调整（2026-12-30，已提交 v2）**：
  - 左侧事实板简洁模式只保留 ≤5 条关键事实（flag → 链/目标/参数 → 证据），其余折叠为「其余 N 条事实」且未展开时不渲染 DOM；缺失提示折叠；完整模式恢复全部与分组。
  - 全局「简洁/完整」信息密度开关（默认简洁，localStorage `ctfkit.infoDensity` + `data-info-density`）：顶栏按钮、设置外观页「信息密度」卡片、Ctrl+K 命令面板；原「界面密度」改名「界面间距」。
  - Plan 首屏改为步骤进度优先 Hero（进度条/完成数/百分比/当前或下一步），flag 命中时在下方突出展示；任务表单默认收起进「编辑任务」；其他页面（设置/插件/产物/授权/命令面板）简洁模式隐藏次要说明与元数据。
  - 修复 FactBoard 折叠区提前渲染导致 vitest 断言失败（其余事实改为展开后才渲染）。验证：`svelte-check` 0 errors / 22 warnings；`vitest run` 30 passed；`vite build` 成功；VM Playwright 冒烟（1600×1000）：默认 simple、事实 5/10→展开 10→折叠 5、完整 10 条 + 3 条 step-meta、刷新后持久化 full、设置 6 个 seg-card、命令面板含切换信息密度、无页面报错与横向溢出。
- **beta5 QA 视觉收尾（2026-12-30，已提交 v2）**：
  - app.css：补充 simple 隐藏规则（Hero result-sub/result-meta、设置卡内 field-hint、算法 chip、zip 行、编辑器重复路径标签）；修复 1280 下 `.info-density-btn` 选择器优先级（按钮 61×34、图标 15×15、文字完整）；Toast 移至右下避开 Hero；进度数字 28px；简洁 Hero 162px（完整 220px）。
  - PlanView/FactBoard/SettingsDialog/ArtifactsPanel：简洁模式去重「已命中 flag」文案与冗余 meta，隐藏步骤解释 note、底部缺失 details（保留顶部「缺 N」chip）、预算评分公式卡与已用行、zip 路径行与重复路径标签；selectKeyFacts 去重同值 web.kind 并提前 web.payload（flag→web.chain→target.url→target.param→sqli.echo_col）。
  - 验证：`svelte-check` 0 errors / 22 warnings；`vitest run` 31 passed（新增 selectKeyFacts 单测）；`vite build` 成功；Playwright 1280×800 暗/浅×简洁/完整 4 组重拍，Hero 高 162 vs 220、文本 100 vs 219 字符，事实 5 vs 10、step-meta 0 vs 3、设置外观 443 vs 562 / 预算 339 vs 486，toast 与 Hero 无重叠，0 pageerror。截图：`qa-artifacts/beta5-ui/screenshots-after/`。
- **beta5 P1 / NPU / 最终回归（2026-12-30，只读验证）**：
  - `sqli_bool` P1：`normalize_chain_hint` 优先匹配精确链名/更具体关键词（先 `sqli_bool`/`sqli_time` 再 `sqli`）；Plan 通用 probe 在首次 `bool_compare` 未判定且 `target.quote` 非空时自动 `quote=""` 重试一次（计入预算，来源 plan-retry）。VulnLab 显式 `plan --type sqli_bool` 与 auto 均 **4/24 req、flag{l4b_union_1s_e4sy}**（约 5s）。
  - NPU 后端：新增 `v2/tools/npu/npu_backend.py`（probe / llm / semantic-score）；Rust runner 注册 `npu` 运行时探测、Plan 支持本机 OpenVINO 后端/设备/语义先验（≤±0.05，只排序不判 flag）与失败归零回退；VM 实测 `hardware_found=false`、onnxruntime 1.32.0 仅 CPU/Azure，`semantic-score` 回退 `lexical-fallback` 且排序方向正确；Windows Intel AI Boost 真机 NPU 推理待后续配置模型后实测。
  - 全量回归：Rust `cargo test` = **20 unit + 12 invariants = 32 passed / 0 failed**；`manifest-check` = 340 tools / 14 packages / 2.0.0-beta5 OK；VulnLab **21/21 flag_found**（11 Plan：sqli 7/24、sqli_bool 4/24、sqli_time 4/24≈99.9s、ssti/cmd/lfi/ssrf/noalnum 各 4/24、xxe/upload 3/24；10 直链全命中）；前端 `svelte-check` 0 errors / 22 warnings、`vitest` 31 passed、`vite build` 成功；Playwright 1280×800 暗/浅×简洁/完整 0 pageerror（Hero 162 vs 220px、事实 5 vs 10、step-meta 0 vs 3、密度按钮 61×34 图标 15×15、Toast 与 Hero 无重叠）。证据：`qa-artifacts/beta5-regression/report.md`、`qa-artifacts/beta5-ui/screenshots-after/`。
- **Windows 真机验证 beta5（2026-12-30，PC-20261228QECA，1920×1200@150%，源码 `afffb0f`）**：将 `v2` clone 至 `C:\Users\Administrator\ctfkit_v2_local\beta5\ctfkit-beta5`，`npm ci` + GNU `cargo build`（复用旧 target）通过；真实 Tauri 窗口（WebView2，CSS 视口 1280×730）启动日志 `[ctfkit] 2.0.0-beta5 启动`。真机流程全通过：
  - **SQLi 主流程**：显式 `sqli_bool` 首次授权后 **10/10 步、4/24 req、14708ms / 180s、`flag{l4b_union_1s_e4sy}`、15 事实**；展开第 2 步 `bool_compare` 命令确认 `--quote ""` 数字型重试；auto 重跑 **17/17 步、7/24 req、1313ms / 180s、28 事实**、`flag` 命中（14 步 UNION 一把梭链路完整）。
  - **页面减密**：简洁 Hero **163px**、事实 **5/15**（折叠其余 10 条，展开后 16 DOM 项 / 折叠恢复 5）、step-meta 0；完整 Hero **221px**、事实 15、step-meta 10；暗/浅 × 简洁/完整均正常；设置外观页切换密度与主题、顶栏「简洁/完整」按钮、Ctrl+K 过滤「切换信息密度」执行与 localStorage 跨重启持久化均通过；DAG 全屏 **17 节点 / 16 边** fit 43%；设置/命令面板/产物面板简洁模式去密正常。
  - **产物与导出**：真机点导出生成 `scripts/exp.py`（2.3KB）与 `writeup.md`（9.1KB，版本 `2.0.0-beta5`），并保存做题包 `ctfkit-2.0.0-beta5-pack-20261230-173311.zip`（11871B）；产物面板简洁 73 字符 vs 完整 220 字符（完整含大小/时间/编辑器语言与快捷键提示）。
  - **Windows NPU 探测与回退**：设置 `LLM / NPU` 实机显示「检测到硬件 · 运行时未就绪」+ `Intel(R) AI Boost` + 安装提示，点「重新探测」提示「运行时探测已刷新」；本机保存 `backend=openvino/device=auto/weight=0.05/timeout=30` 并跨重启持久化；CLI `probe` 返回 `hardware_found=true, hardware_names=["Intel(R) AI Boost"], available=false, onnxruntime=1.32.0 (CPU/Azure), openvino/genai/tokenizers=false`；`semantic-score` 回退 `lexical-fallback`（sqli_bool 0.455 > 0.42）排序方向正确；缺失模型路径的 `llm` 明确返回 `ok=false`「未配置有效的本地 LLM 模型目录」。
  - **真机发现并已修复 2 处小瑕疵（未升版本号 / 已并批提交 v2）**：(1) 窗口标题与 `document.title` 仍为 `CTFkit 2.0 beta3`（`tauri.conf.json`/`app.html`，已改 beta5）；(2) NPU 本地模型占位符显示双反斜杠 `D:\\models\\...`（`SettingsDialog.svelte`，HTML 属性改单反斜杠）。修复后 `svelte-check 0 errors / 22 warnings`、`vitest 31 passed`、重新 `cargo build`，真机窗口标题 `CTFkit 2.0 beta5`、占位符 `D:\models\...` 单反斜杠确认；同时将 `v2/app/package.json` 与 `v2/app/src-tauri/Cargo.toml` 的 description 元数据从 beta3 同步为 beta5。真机截图：`C:\Users\Administrator\DoubaoWork\chats\2026-12-29\new-chat\screenshots_beta5\`。
- **Windows 真机 OpenVINO NPU 实测（2026-12-30，PC-20261228QECA，用户选择“Windows 实测 OpenVINO NPU 推理”）**：在 Windows 真机 Intel AI Boost 上完成真实 NPU 推理，而非仅探测/回退。
  - **运行时**：系统 `py -3` 3.13.2 与工具链 `python` 3.13.16 两个 Python 均安装 `openvino==2025.4.1`（2025.4.1-20426）、`openvino-genai==2025.4.1.0`、`openvino_tokenizers==2025.4.1.0`、`onnxruntime-openvino==1.24.1`（providers: `OpenVINOExecutionProvider`, `CPUExecutionProvider`）、`tokenizers==1.0.1`、`numpy==2.3.5`；`ov.Core().available_devices == ['CPU','GPU','NPU']`。先装 OpenVINO 2026.5.1 时与 ORT 1.24.1 的 provider ABI 不兼容（加载时报 Error 127/126），已回退固定 2025.4.1 组合。
  - **模型**（经 hf-mirror 下载）：`C:\Users\Administrator\models\Qwen2.5-1.5B-Instruct-int4-ov`（15 文件约 892.6MB，`openvino_model.bin` 867.7MB）；`C:\Users\Administrator\models\bge-small-zh-v1.5\model.onnx`（90.46MB）+ `tokenizer.json`（0.42MB）。
  - **CLI 实测**：`probe` → `available=true, device=NPU, devices=['CPU','GPU','NPU']`；`llm` → `backend=openvino, device=NPU, model=Qwen2.5-1.5B-Instruct-int4-ov, fallback=false, tried_devices=['NPU']`（冷启动 32.6s，实际 Plan 反射 13–14s，短 prompt 9.0s，返回合法 JSON）；`semantic-score` → `backend=onnx-openvino, device=NPU, model=model.onnx, fallback=false`（2.3–3.2s；`sqli_bool=0.9504 > ssti=0.8828 ≈ cmd=0.8795`，显式 `model.onnx` 文件路径同样 NPU 成功）。
  - **兼容修复**：tokenizers 1.0.1 移除了 `enable_truncation/enable_padding`，首次 `semantic-score` 报 `'tokenizers.Tokenizer' object has no attribute 'enable_truncation'`；已在 `npu_backend.py` 增加 `_encode_batch` 兼容分支（旧版 `enable_*`，新版 `Truncation/Padding + compile()`），并把 probe/runner 安装提示固定为 `pip install openvino==2025.4.1 openvino-genai==2025.4.1.0 onnxruntime-openvino==1.24.1 tokenizers`（含缺失 ORT EP/tokenizers 时也提示）。此修复与真机记录已随本轮提交推送至 v2 分支（未升版本号、未打包 MSI、未发 Release）。
  - **真实 Tauri 集成**：设置 `LLM / NPU` 启用模型增强，推理后端选「本机 OpenVINO（NPU 优先）」、设备 Auto，填入上述两个模型路径并保存；界面显示“NPU 可用 · Intel(R) AI Boost · OpenVINO 2025.4.1-20426… · devices: CPU / GPU / NPU”，localStorage `ctfkit.npu` 保存 `backend=openvino, device=auto, semanticWeight=0.05, timeout=30`。开启模型后 Plan 实跑：
    - auto：13/13 步、7/24 req、命中 `flag{l4b_union_1s_e4sy}`；`plan.json` 中 `llm.enabled=true`，模型事件 2 条：`semantic_prior`（`onnx-openvino · NPU · model.onnx`，3204ms，影响 8 个候选，最大先验 0.044）与 `probe_round`（`openvino · NPU · Qwen2.5-1.5B-Instruct-int4-ov`，13979ms，LLM 反思完成）；8 个候选评分均带“模型语义先验 +0.04x（onnx-openvino / NPU / model.onnx）”。
    - 显式 `sqli_bool`：17/17 步、4/24 req、UI 14292ms/180s、命中 `flag{l4b_union_1s_e4sy}`；模型事件新增 `semantic_prior`（`onnx-openvino · NPU · model.onnx`，2981ms，最大先验 0.045）与 `probe_round`（`openvino · NPU · Qwen2.5-1.5B-Instruct-int4-ov`，13083ms）；重跑保留上一轮 LLM 反思历史为既有设计（新 Plan 仅重算 semantic_prior）。
  - **证据**：截图 `C:\Users\Administrator\DoubaoWork\chats\2026-12-29\new-chat\screenshots_beta5_npu\`（`04_settings_llm_npu_configured.png`、`02_plan_models_npu_full.png`、`03_plan_sqli_bool_models_npu.png`、`01_settings_npu_ready.png`）；日志 `C:\Users\Administrator\ctfkit_v2_local\beta5\`（`npu_llm_test2.log`、`npu_semantic_test2.log`、`npu_llm_syspy.log`、`npu_semantic_syspy.log`）；验证报告同截图目录 `REPORT.md`。仍不升版本号、不打包 MSI、不发 Release。
- **Windows 真机实测（2026-12-30，PC-20261228QECA，1920×1200@150%）**：GNU `cargo build` 通过（复用旧 target，45.8s）；启动真实 Tauri 窗口 `CTFkit 2.0 beta3`；首次授权弹窗可点 → SQLi 真机跑通 `7/24 req`、`flag{l4b_union_1s_e4sy}`、22 facts；暗色 Codex 蓝黑 / 浅色 Harness 中性白 + 黑主按钮设置页、命令面板完整可见、DAG 全屏 13 节点 12 边 fit-view、步骤时间线优先均通过；修正 PlanView 快捷提示误复用命令面板文案。真机截图存 `C:\Users\Administrator\DoubaoWork\chats\2026-12-29\new-chat\screenshots_beta3\`。

## 2026-12-29 · 2.0.0-beta5 增补（算法引擎 + 通用 Plan 视图 + Raycast 风 GUI 重做）

> 用户对 beta1 GUI（Linear 旧版）强烈不满，要求 beta2 同版本重做为 Raycast 风精修并补齐通用 Plan 算法引擎；仍为 `v2` 分支本地提交，不动 `main`，不发 Release/MSI，不删 1.x Kotlin。

### 后端（Rust core / sidecar / CLI / Tauri）
- 新增 `v2/core/src/plan.rs`：Plan DAG schema（Plan/PlanInput/PlanBudget/ScoreDetail/Hypothesis/PlanNode/PlanEdge/PlanStatus/LlmConfig/LlmReflection/AlgorithmMeta）、10 链元数据；多假设评分 `utility = clamp(0.45×响应差异 + 0.40×置信度 + 0.15×(1 - cost/(cost+5)) + 0.05×优先级, 0, 1)`；`pick_winner`/`prune_losers`/`pick_backtrack_target`/`validate_dag`；默认预算 3 并发 / 8 候选 / 24 请求 / 180s / 代价 40，超预算暂停给 `budget-continue/budget-narrow/budget-stop`；手工选假设、调优先级、预算热更新、从此步继续、换策略重跑；可关闭 LLM 反思（`llm_pending` 新 Plan 应用、候选耗尽 `exhausted` 反思、语义分支假设可实际探测、失败自动回溯，mock 验证）；求解器 `solver_probe/solver_solve` + `v2/tools/solver/solver_iface.py`（z3/sympy）。
- 修复：`solver.rs::scan_hit` 移除仅凭 payload 非空判命中（避免 noalnum 在 `/vuln/bool` 误报抢跑）；数字型参数盲注 Plan 默认 `quote=""`；`validate_dag` 方向/依赖存在性；`prune_losers` Rejected 也写原因；评分单测避免 clamp 干扰。
- Runner `PreparedRun`/`plan_before_request`/`plan_after_request` 预算钩子；workspace `.ctfkit/plan.json` + writeup 「通用 Plan（算法引擎）」章节；sidecar 新增 `llm` 子命令；manifest 340 工具/27 契约/14 包；CLI 新增 `plan` / `solver`；Tauri 注册 `plan_*` / `solver_*` 命令。

### 前端（Raycast 风 GUI）
- 新依赖 `lucide-svelte`，统一 Lucide 图标替换混杂 emoji（flag 保留）。
- `app.css` 重写设计系统：暖炭暗色默认 + 暖纸浅色（`data-theme`）、珊瑚单一强调 `#ff6a4d`、8px 网格、轻玻璃/暖光晕、紧凑默认/舒适两档（`data-density`）、150–300ms spring 动效 + `data-reduce-motion`/`prefers-reduced-motion`、统一 primitives、响应式断点。
- 顶栏重做：居中全局输入 pill（Ctrl+K）+ 右侧纯图标快捷按钮（新建/关闭清理/主题/插件/设置）；命令面板解析 URL/附件/描述为 chips，生成 Plan/重新规划；新增设置弹窗 5 页签（外观/算法预算/LLM 反思/求解器与运行时/工作区）。
- 新增 `PlanView.svelte`（通用输入：目标/附件/题型下拉 12 项 + 同屏自定义输入优先；候选假设评分条/剪枝原因/优先级/选分支；单栏时间线步骤卡展开/换策略重跑/从此步继续；LLM 反思/算法 details；内嵌 DAG 抽屉/全屏）与 `DagView.svelte`（SVG 边/箭头/状态色/active 高亮）；删除旧 `ActionStream.svelte`。
- 重做 `FactBoard`（分组/缺失/空状态/增删改）、`ArtifactsPanel`（Lucide 文件图标/编辑器）、`AuthDialog`、`PluginPanel`、`+page.svelte`（三/双/单栏 + 抽屉/backdrop + 分层 Esc）。
- 前端测试：`logic.test.ts` 24 用例（含 Plan 解析、DAG 分层、Mock 状态机、10 链识别）；新增 `layout.test.ts` 6 个 jsdom DOM/断点回归；`vite.config.ts` test mode `conditions:['browser']` 支持组件 mount。

### 验证记录（VM 实测）
```
cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1
  lib: 18 passed; invariants: 12 passed; 0 failed
  （新增 3 个集成测试：Plan SQLi 预算→继续→flag→优先级→热更新预算→重跑/继续→导出/writeup/plan.json；
    Plan 布尔盲注端到端 + 重跑 + z3 solver probe/solve；LLM mock 反思/语义分支可探测、未启用时零反思）
npx vitest run: 30 passed (logic 24 + DOM/layout 6)
npm run check: 0 errors / 10 warnings（仅 Svelte 5 {@const} deprecation）
npm run build: 成功（adapter-static 写 build/）
python3 tests/test_r29_lab.py: 7 passed; python3 tests/test_manifest.py: 9 passed
CLI plan 10 链实测全部 flag_found：sqli req7/nodes13、sqli_bool 4/10(~13s)、sqli_time 4/10(~99s)、
  ssti/cmd/lfi/ssrf/noalnum 4/10、xxe/upload 3/4；预算 1 暂停给 3 选项并 --choose budget-continue 续跑成功；
  solver --probe z3 found/sympy missing+hint；solver --spec z3 sat {"x":"3"}。
```

### 未完成 / 下一步
- Windows 本机拉取 v2 验证 Tauri 编译、`plan_*`/`solver_*` IPC 与 Raycast GUI 高 DPI 截图（1280×800@150%、1366×768、1080p/2K；暗/浅、紧凑/舒适、减少动效、命令面板、Plan 单栏/DAG 抽屉全屏、事实/产物/设置/弹窗）。
- 真机 Tauri API 差异修正；sympy 实装验证；LLM 真实远端服务验证（当前默认关闭，仅 mock）；时间盲注体验加速。
- 方向包下载/SHA-256 校验；更多 Web 链与方向工作台；打包/签名。

## 2026-12-29 · 2.0.0-beta5（Web 全链补齐）

### 已完成

1. **Web 链脚本（`v2/tools/web/`，9 个新增 + 共享 wc.py）**
   - 利用：`ssti_exploit`、`cmd_exploit`、`lfi_exploit`、`ssrf_exploit`、`xxe_exploit`、`upload_exploit`、`noalnum_exploit`；扫描：`upload_scan`、`noalnum_scan`。
   - 统一 `--json <path>` 输出对象（`ok/kind/url/param/payload/evidence/flag/final_url/steps`）；`steps` 记录完整复现请求（方法/URL/头/body），供导出 exp.py 重放。
   - 共享脚本 bugfix：`scripts/web/vuln_common.py` `done()` 的 `json_out` 参数顺序写反；SSTI 扫描固定 `"49"` 在页面文案中出现导致漏报 → v2 副本 `v2/tools/web/17_ssti/ssti_scan.py` 改为相对基线出现次数增加判定（manifest v2 指向副本，1.x 原脚本与 checksum 不动）。
   - VulnLab 新增 2 个靶位：`POST /vuln/upload` + `GET /uploads/<name>`；`GET /vuln/noalnum?code=`（`~` 位运算编码绕过 WAF）。新增 beta2 测试端点（不加入 1.x 关卡表，1.x 54 关与测试保持通过）。
2. **manifest v2**：340 工具（331+9）、27 个 Web/SQLi 契约；`Contract` 新增 `json_file_arg` / `timeout_s`；SQLi 契约修正（`bool_compare` 产出 `target.quote`；`bool_engine`/`time_engine` `max=120`；`time_calibrate` `time_sleep` 取 `workable[0].payload`；`time_engine` timeout 900s）。
3. **Rust core**：
   - Runner：`json_file_arg` 自动传工作区 `.ctfkit/out/<action_id>.json` 并读回解析（数组→`{"rows":[...]}`；对象原样）；v2 工具路径解析；`detect_python()` 实测 `-c` 输出探测 Python 3。
   - Solver：`oneclick_web` 10 条链；扫描→利用固定链；布尔/时间盲注全自动（数字型 quote 自动重试）；扫描未命中/利用未命中/盲注失败的 2–3 分支方案与 `choose_branch` 续跑；显式空 quote 保留为数字型；`export_exp` 分派 + 布尔/时间/请求重放导出。
   - CLI：新增 `web --chain CHAIN --url ... --opt k=v --choose option_id --export-exp --writeup --zip --out --json`。
4. **前端**：漏洞链下拉预设（10 条）+ 同屏自定义 chain 输入框（非空优先）+ options 输入框；切换链自动换本地靶场 URL；`oneclick_web` 接入；事实黑板 `web.*` 分类与按链缺失提示；MockBackend 全链演示；版本 2.0.0-beta5。
5. **Tauri 壳**：新增 `oneclick_web` 命令；`export_exp` 改为 `Session::export_exp`；`make_session` 使用 `detect_python`；版本/zip 名 beta2。
6. **文档**：README、ARCHITECTURE（beta2 章节）、新增 `docs/BETA2_SCOPE.md`、本文件。
7. **Windows 真机验证修复（已并入 beta2）**：
   - `detect_python()` 改为无参，按 `python3 → python → py` 实际执行 `-c "import sys; print('ctfkit-py%d' % sys.version_info[0])"` 校验 `ctfkit-py3`（规避 Windows App Execution Alias 假成功）；`main.rs` probe/sqli/web、`src-tauri/lib.rs`、`tests/invariants.rs` 全部使用；新增 runner 单测。
   - `src-tauri/Cargo.toml`：`ctfkit-core` 路径修为 `../../core`；`crate-type = ["staticlib", "rlib"]`（桌面去 cdylib，规避 GNU PE ordinal >65535）。
   - 新增 `v2/app/src-tauri/icons/icon.ico`（复制自 1.x `src/main/resources/ctfkit.ico`）并写入 `bundle.icon`。
   - 窗口自适应：默认 840×500 / min 760×460；Rust setup `fit_window_to_work_area` 按当前 monitor `work_area`（scale_factor 转逻辑像素）clamp 并居中。
   - 前端三栏响应式：`>=1400` 三栏、`>=760` 左+中（右抽屉）、`<760` 中栏（左右抽屉）；标题栏小屏自动换行；抽屉覆盖在 body 内容区。
   - `secrets.rs` 删除 Windows 下未使用的顶层 `Mutex/OnceLock` import。

### 验证记录（VM 实测）

```
cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1
  unit: 10 passed; integration invariants: 9 passed; 0 failed
  （新增：manifest 340 工具/27 契约；json_file_arg 扫描 rows 解析；9 条链端到端 + exp.py 独立运行复现 + writeup/zip；Web 分支 2–3 方案与续跑）
npx vitest run: 16 passed
npm run check (svelte-check): 0 errors, 0 warnings
npm run build (adapter-static): 成功
CLI 实测（本地 vuln_lab 127.0.0.1:8899）：
  ssti   → flag{s2_ssti_global_flag}    （ssti_scan → ssti_exploit）
  cmd    → flag{s2_cmd_cat_flag}        （cmd_inject → cmd_exploit）
  lfi    → flag{s2_path_root_flag}      （traversal_scan → lfi_exploit）
  ssrf   → flag{s2_ssrf_iam_creds}      （ssrf_scan → ssrf_exploit）
  xxe    → flag{s2_xxe_root_flag}       （xxe_scan → xxe_exploit）
  upload → flag{s2_upload_webshell}     （upload_scan → upload_exploit）
  noalnum→ flag{s2_noalnum_rce}         （noalnum_scan → noalnum_exploit）
  bool   → flag{l4b_union_1s_e4sy}      （bool_compare ×2 自动数字型 → bool_engine）
  time   → flag{l4b_union_1s_e4sy}      （time_calibrate → time_engine，0.05s 加速实测）
  以上每条导出 scripts/exp.py 独立运行复现同一 flag；writeup.md / 做题包 zip 生成成功。
分支演示：ssti 指向 /vuln/xss?q=hi → scan_no_hit 3 方案 → force-exploit → exploit_no_flag 3 方案 → 继续不崩溃。
```

### 未完成 / 下一步（beta3 候选）

- Windows 本机复验最新 beta2（fb1f81b + 本轮修复）：重点确认高分屏窗口 clamp 与响应式三栏。
- 方向包 GitHub Releases 下载 + SHA-256 校验 + 本地缓存与离线全量包安装。
- 报错注入/NoSQL/CRLF/HDR 等更多 Web 链（目前 `err_payload`/`err_extract` 作为盲注失败分支，未做成独立一把梭链）。
- 原生保存对话框；Windows 运行时 `py -3` 精确参数；旧 1.x 数据导入。
- xss/auto_scan 等其余 Web 工具纳入链；AI 助手、Reverse/Pwn 编排、真题回归集、打包/签名/更新。

## 2026-12-29 · 2.0.0-beta1 原型

### 已完成

1. **技术栈锁定（按用户第十轮调整）**
   - 前端：Tauri 2 + **SvelteKit（Svelte 5 + TypeScript + Vite，adapter-static）**（未使用 React）。
   - 后端：Rust core（工作区/事实黑板/manifest v2/调度/白名单）+ Python sidecar（执行现有 Python 工具与用户脚本）。
   - 运行时：系统探测 + 安装命令引导（不内置便携 Python）。
   - 旧 Kotlin 界面：保持不动，「先做 Tauri 原型再决定」；beta1 只在 `v2` 分支做原型。
   - 方向包分发：GitHub Releases 附件 + 应用内下载 + SHA-256 校验（beta1 先落元数据与分发约定）。
   - AI Key：Windows Credential Manager，不写配置文件、支持清除、兼容环境变量（`src-tauri/src/secrets.rs`）。

2. **Rust core（`v2/core`）**
   - `workspace.rs`：临时工作区 close/drop/退出清理、持久工作区、writeup.md、zip。
   - `facts.rs`：FactStore + 缺失提示 + 手改来源标记。
   - `policy.rs`：首次授权入白名单、公网扫描二次确认、loopback/private/public 分类。
   - `manifest.rs`：manifest v2 结构、argv 解析（overrides > consumes > defaults）、produces `when/transform`、JSON path。
   - `runner.rs`：白名单拦截（不执行）、sidecar 调用、事实回填、flag 正则、产物登记、动作记录、运行时探测。
   - `solver.rs`：SQLi 一把梭状态机 + 分支决策（2–3 方案）+ `choose_branch` + `export_sqli_exp`。
   - `main.rs`：CLI（`sqli` / `manifest-check` / `probe` / `version`）。

3. **manifest v2**
   - `build_manifest_v2.py` 生成 `manifest.v2.json`：331 工具、13 个 SQLi 契约（consumes/produces/next/branches/scan）、14 个插件包（core + 7 默认方向 + academy/cloud/chain/mobile/ops + full-offline）。
   - 全部带 `json` 开关的工具默认 `--json`；参数 null 字段规范化。

4. **Python sidecar**
   - `exec` / `run-script` / `probe`；stdout 最后一个顶层 JSON 提取；超时处理；Node 缺失给安装命令。

5. **前端（`v2/app`）**
   - Linear 风暗/浅双主题；三栏自适应（三栏 / 双栏抽屉 / 单栏）；`Ctrl+K` 命令面板。
   - FactBoard（编辑/删除/chips/来源/缺失提示）、ActionStream（一把梭输入、FLAG 横幅、分支卡片、动作流输出）、ArtifactsPanel（产物列表、zip 路径、内置编辑器保存/运行/导出）、AuthDialog、PluginPanel、MockBackend、纯函数逻辑与单测。
   - `svelte-check` 0 errors / 0 warnings；`vite build` 通过。

6. **Tauri 2 壳（`v2/app/src-tauri`）**
   - 21 个 IPC 命令（工作区/事实/白名单/一把梭/分支/工具/脚本/文件/导出/元信息/运行时/AI Key）。
   - 退出事件清理临时工作区；`secrets.rs` Windows Credential Manager。

7. **测试（VM 实测）**
   - Rust：`cargo test` → 9 单元 + 6 集成全部通过（含自动拉起 `vuln_lab` 的真实 SQLi 端到端、白名单拦截、2–3 分支方案、临时工作区清理 ×3、zip/writeup 内容校验）。
   - 前端：`vitest` 10 通过；`svelte-check` 0/0；`vite build` 成功。
   - CLI 实测：`ctfkit-core sqli --url http://127.0.0.1:8899/vuln/get?id=1 --authorize --export-exp --writeup --zip ... --out ...` → 5 步 ok，flag=`flag{l4b_union_1s_e4sy}`；导出 `exp.py` 独立运行输出同一 flag；zip 含 `writeup.md`、`.ctfkit/facts.json`、`scripts/exp.py`。

8. **文档**
   - `v2/README.md`、`v2/docs/ARCHITECTURE.md`、`v2/docs/BETA1_SCOPE.md`、本文件。

### 验证记录（关键命令与结果）

```
cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1
  unit: 9 passed; integration invariant: 6 passed; 0 failed
npm test (vitest): 10 passed
npm run check (svelte-check): 0 errors, 0 warnings
npm run build (adapter-static): built in ~20s, wrote site to "build"
ctfkit-core --repo . manifest-check:
  manifest v2: schema=2 tools=331 packages=14 version=2.0.0-beta1 OK
ctfkit-core --repo . sqli --url "http://127.0.0.1:8899/vuln/get?id=1" --authorize ...:
  exit=0; flag{l4b_union_1s_e4sy}; facts: sqli.columns=3, sqli.echo_col=1,
  sqli.tables=users,secrets, sqli.columns.users=id,username,password,flag,
  flag=flag{l4b_union_1s_e4sy}
python3 /tmp/ctfkit-demo-ws/scripts/exp.py:
  [+] FLAG: flag{l4b_union_1s_e4sy}
```

### 未完成 / 下一步（beta2 起步）

- 在 Windows 本机编译并运行 `src-tauri`（VM 缺 WebKitGTK/GTK，无 sudo）；按实际编译报错微调 Tauri API。
- 接入 GitHub Releases 方向包下载、SHA-256 清单校验、本地缓存与离线全量扩展包安装。
- 接入旧 1.x 数据可选导入（收藏 / runs；学院靶场进度）与原生保存对话框。
- Windows 运行时探测 `python3 → python → py -3` 回退；WSL/Docker/SSH 探测与记住选择。
- 非 UNION 路线的全自动盲注闭环（报错/布尔/时间）。
- AI 助手对话（自备 Key / Ollama / llama.cpp，默认关闭）与 AI Security 攻防工作台。
- Reverse Ghidra headless 编排 + 多载体 triage；Pwn 栈堆 + QEMU 编排。
- 每方向 2–3 道轻量公开真题回归集（≤100MB 随包内置）。
- 打包/图标/MSI、签名与自动更新（关键节点再做）。

### 风险与说明

- 未改动 `main`、未推送远端、未发 Release；`v2` 为独立新增目录，可随时丢弃回退 1.x。
- `v2/app/src-tauri/Cargo.lock` 未在 VM 生成（缺系统依赖无法解析/编译该 crate）；Windows 首次 `cargo build` 会生成 lock 并固定 `keyring`/`tauri` 版本，建议验证后一并提交。