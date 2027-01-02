# CTFkit 2.0 — `v2` 分支（2.1.0：363 工具 / 115 契约 / 14 包 / 30 题真题回归）

> 本目录（`v2/`）是 CTFkit 2.0 的**原型**，位于独立分支 `v2`。
> `main` 分支保持 1.14.x 稳定版完全不动；1.x 的 Kotlin Compose/Miuix 界面、脚本库、历史均未删除、未修改，随时可回退。
> 按用户确认：旧 Kotlin 界面采用「先做 Tauri 原型再决定」——等原型验收后再决定是否彻底切换。
> 上一节点为 **2.0.0-canary3**：在 canary2（手动做题 / 靶场入口 + VulnLab 首页优化 + CTF 真题精选）基础上，接入方向包 / 离线全量包的 GitHub Releases 下载、SHA-256 校验、本地缓存、离线 zip 导入与卸载。详见下方「canary3 本次变更」。
> **本次更新为 2.0.0-rc1 预发布节点（2026-12-31）**：① 接入 `tauri-plugin-dialog` 原生保存 / 打开 / 文件夹对话框，`exp.py` / `writeup.md` / 做题包 zip 导出与插件离线 zip 选择改为系统原生对话框，同时保留可手动输入的路径输入框；② 新增第 11 条 Web 链 `sqli_err`（报错注入全自动：`err_payload` 探测 `extractvalue/updatexml/...` 回显 + `err_extract` 分段取 flag，支持数字型空引号自动重试、失败改走布尔/时间盲注、独立 `exp.py` 导出）；③ 新增第 12 条 Web 链 `xss`（反射型 XSS 全自动：`xss_scan` 探测原样回显 → `xss_exploit` 自动尝试 5 种 `document.cookie` 载荷并抓 flag，支持自定义 payload 与独立 `exp.py` 导出）；④ **rc1 打包并发布预发布**：Windows MSI（`CTFkit 2.0`）+ 14 个方向/离线包已构建，manifest 全部回填 SHA-256，完成安装/启动/已安装资源 Plan/离线导入/卸载真机冒烟并发布 `v2.0.0-rc1` GitHub Release。版本号统一到 `2.0.0-rc1`、manifest 为 **341 工具 / 29 契约 / 14 包**；仍在 `v2` 分支，**未动 main**。详见下方「2.0.0-rc1 打包与发布」与「2.0.0-rc1」各节。历史过程段落中的“未打包 MSI、未发 Release”为当时记录，最终状态以打包与发布一节为准。
> **本次更新为 2.0.0-rc2 预发布节点（2026-12-31）**：在 rc1 后续工作区基础上，① 修复 3 个真题问题：miniRSA 参数提取 + Pollard rho 步数预算（约 0.5s 解出 `picoCTF{n33d_a_lArg3r_e_ccaa7776}`）、caesar 密文误判（保留 `picoCTF{...}` 外壳做凯撒候选，解出 `picoCTF{crossingtherubiconzaqjsscr}`）、reverse_cipher/rev_this 嵌套花括号密文误判（不再当 flag）；② 6 方向真题回归集扩到 **20 题 / 26 文件 / 5,395,998 B**，自动回归 **20/20 PASS**；③ 统一版本到 `2.0.0-rc2`（manifest **347 工具 / 98 契约 / 15 条 Web 链 + 7 条本地文件链 / 22 题型 / 14 包**），重新打包 Windows MSI `CTFkit-2.0.0-rc2-x64.msi`（8,651,408 B，SHA-256 `32a845203819b8d8a5fb306741468e4038728bce009b01cc2435d624749cb368`）+ 14 个 `ctfkit-2.0.0-rc2-*.zip` + `SHA256SUMS.txt`，回填 14 包 SHA-256，完成静默安装 / 启动窗口标题 / 安装目录 manifest 与 Plan / 静默卸载冒烟并发布 `v2.0.0-rc2` GitHub 预发布（未动 main）。此前「rc1 后续工作区（未发版）」各节（NoSQL/CRLF/HDR、AI 助手 / AI Security、本地文件 Plan 编排与真题回归集）现随 rc2 一并发布，历史段落中的“未发版”为当时记录。

> **本次更新为 2.0.0 正式版（2026-12-31）**：以 `2.0.0-rc2` 为基线收口首个 2.0 正式版：① 版本统一为 `2.0.0`（窗口标题与页面标题统一为 `CTFkit 2.0`，清理 rc2 后缀与 `app.html` 旧 rc1 标题）；② manifest 重建为 **347 工具 / 98 契约 / 15 条 Web 链 + 7 条本地文件链 / 22 题型 / 14 包 / `2.0.0`**，14 包 SHA-256 全部回填；③ 打包 Windows MSI `CTFkit-2.0.0-x64.msi`（8,647,312 B，SHA-256 `8032f512e435acfec85d90b7463bc43c5835a281615c3b2317d5f7b11446ffc6`）+ 14 个 `ctfkit-2.0.0-*.zip`（总 2,605,511 B）+ `SHA256SUMS.txt`；④ 全量验证（真题回归 20/20、Rust 63、前端 58、`svelte-check` 0 errors、`vite build`、`manifest-check`）与安装/界面入口/安装目录资源/卸载真机验收通过，发布 GitHub Release `v2.0.0` 正式版（非 prerelease；MSI + 14 zip + SHA256SUMS.txt），未动 `main`。

> **本次更新为 2.1.0 正式版（minor，2027-01-02）**：以 `2.1.0-rc2` 为基线收口 2.1.0 正式版，不新增工具/功能，仍 **363 工具 / 115 契约 / 14 包 / 57 scan=true**：
> - **版本收口**：Cargo/npm/Tauri、core VERSION、manifest 生成器、Mock/TopBar 兜底与测试全部由 `2.1.0-rc2` 统一为 `2.1.0`（窗口标题保持 `CTFkit 2.0`）；正式版在未保存更新通道偏好时默认「仅正式版」，预发布版本仍默认含预发布；已保存的用户通道设置保持不变。
> - **Manifest 与 14 包**：`manifest.v2.json` **363 工具 / 115 契约 / 14 包 / `2.1.0`**，1,110,450 B，SHA-256 `502740f1cd4a78c010e10478d461a3a6843083352f194ef4c928b810fcc5154e`；14 个 `ctfkit-2.1.0-*.zip` 总 2,792,818 B（离线全量 1,363,253 B，core 176,724 B），SHA-256 全部回填且与 `releases_v2.1.0` 0 不匹配。
> - **Windows 安装包**：`releases_v2.1.0/CTFkit-2.1.0-x64.msi`（9,047,756 B，SHA-256 `24f7fb8c5893d09aa7888493f225eecea156b5485b05847396333f463e37c2c2`）+ 14 zip + `SHA256SUMS.txt`（15 行）。
> - **全量验证（2027-01-02）**：Python **41 passed / 0 failed**；Rust **51 lib + 1 CLI + 33 invariants = 85 passed / 0 failed**（invariants 225.32s）；前端 **78 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；Tauri `cargo check` 通过；30 题真题回归 **30/30 PASS（42.52s，36 文件 / 5,576,613 B）**；`ctfkit-core version` → `2.1.0`；`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0 OK`。
> - **Windows 真机验收**：静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{1271A424-99B5-42A7-97EA-0C814D811FAA}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0`（26,380,368 B，SHA-256 `1d6225bac5d71867935d517a765c69ff9054be776055bc942346c29ae77a3b15`）；安装目录 manifest 与仓库一致，363/363 工具 checksum 匹配（0 missing / 0 mismatch），57 scan=true、14 包 SHA 全回填；安装版脚本验收 29 项全过（`unicode_extract` 各编码/代理对/边界、`capstone_dump` 未知架构/边界/坏文件/stub、`kernel_triage` / `kernel_qemu_launch` / `kernel_exp_template`）；GUI 实拍首页、设置「环境与更新」（当前 v2.1.0 / 最新 v2.1.0-rc2（发布前最新预发布）/ 已是最新）、手动做题 363 工具、命令面板；静默卸载 exit 0，保留 `CTFkit 1.13.4`；发布 `v2.1.0` GitHub 正式版（minor，16 附件，`prerelease=false`），并同步 `main` 根 README 展示为 2.1.0（`main` 代码保持 1.14 不动）。详见下方「2.1.0 正式版」。

> **上一节点：2.1.0-rc2 候选版预发布（rc / patch：rc1 后深度巡检修复收口，2027-01-01）**：不新增工具，仍 **363 工具 / 115 契约 / 14 包**；对 rc1 后发现的脚本边界、manifest 校验和/扫描契约、目标授权覆盖、非 Python 条目展示与长选项传值问题统一收口：
> - **脚本边界**：`unicode_extract` 修复 UTF-16 代理对 4 字节消费保持相位，修复 emoji/非 BMP 后中文丢失；`-n` 缺值打印用法，非法/0/负值 exit 2。`capstone_dump` 对 `--rva/--off/-n` 缺值/非法/负值、坏文件/截断 ELF/PE 与缺失文件给出友好报错 exit 2，不再抛 Traceback。
> - **Manifest 校验与扫描契约**：`build_manifest_v2.py` 按当前 entry 重算全部 363 工具 SHA-256（0 missing / 0 mismatch）；主动扫描/注入/发包工具补 `scan=true`，并纳入 `auto_batch_targets`/`auto_pipeline`/`auto_recipe_run`（scan=true 共 **57**）。
> - **目标授权覆盖**：Rust `policy_urls_for` 除 `url` 外覆盖 `urls`（多行/分号/方法前缀）、`base`、`paths` 绝对 URL、`raw_replay --file`（Burp Host）、`auto_port_probe --host`、`auto_watch_run/loop --file`（watchlist JSON）、`auto_batch_targets`（targets + args 模板）、`auto_pipeline --steps`、`auto_recipe_run --vars`；新增 Tauri 命令 `manual_policy_urls` 复用同一解析，前端手动运行逐目标预检，多目标按 host 依次弹框，确认后重新完整预检。
> - **非 Python 条目与前端体验**：4 个模板/速查条（`.js/.md/.rs/.html`）执行期被 Rust `NotExecutable` 拒绝，前端 `isExecutableToolEntry` 拦截并显示「不可运行」，隐藏表单/运行按钮；手动结果按当前工具过滤，切换工具不残留；长选项值以 `-` 开头统一用 `--key=value`（如 `--args=--url {target}`、`--comment="-- -"`），修复 argparse 误判新选项。
> - **验证与发布**：Python 全套 **41 passed / 0 failed**（`test_rc1_audit.py` 7 + 内核 14 + Reverse 12 + Pwn 堆 7 + 时间预览 1）；Rust **51 lib + 1 CLI + 33 invariants = 85 passed / 0 failed**（invariants 182.89s）；前端 **78 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；30 题真题回归 **30/30 PASS（35.20s）**；`manifest.v2.json` **363 工具 / 115 契约 / 14 包 / `2.1.0-rc2`**，1,110,510 B，SHA-256 `7fdff7ab7f4646707b3ddf2b80714cf29e67fd98576d0be1a1a29a8d6c83a26f`，14 包 SHA-256 全回填且与发布目录 0 不匹配（总 2,792,873 B，离线全量 1,363,257 B，core 176,728 B）；Windows MSI `CTFkit-2.1.0-rc2-x64.msi`（9,047,756 B，SHA-256 `0933fe6d96ae0a79e76708ee75ff723e23b713cd80309a6b93fa7c3525a2245a`）+ 14 zip + `SHA256SUMS.txt`（15 行）。Windows 真机静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{86364995-B7EF-48B3-B23D-0F1212E24217}`），exe FileVersion/ProductVersion `2.1.0-rc2`（26,383,597 B），安装目录 manifest/脚本哈希与仓库一致（363/363 工具 checksum 匹配）；安装版 GUI 实拍首页、命令面板「当前 2.1.0-rc2 · 最新 2.1.0-rc1」、非 Python 工具「不可运行」提示、`auto_batch_targets` 命令行 `--args="--comment \"-- -\" --url {target}"` 预览、点击运行弹新目标授权框并确认写白名单；静默卸载 exit 0 并保留 `CTFkit 1.13.4`；发布 `v2.1.0-rc2` GitHub 预发布（rc/patch，16 附件，`prerelease=true`），未动 `main`。详见下方「2.1.0-rc2 候选版预发布」与「2.1.0-rc1 后续深度巡检修复」。

> **上一节点：2.1.0-rc1 候选版预发布（rc，2027-01-01）**：功能冻结，对 beta5 做 rc1 前系统巡检并修复 5 个真实问题（仍 363 工具 / 115 契约 / 14 包）：
> - **`unicode_extract` 编码修复**：① `both/gbk/utf16le` 等别名归一（`both/all/空 → GBK + UTF-16LE`，`utf16/utf16le/utf-16 → utf-16-le`，`utf16be → utf-16-be`，其他自定义编码透传）；② 修复 `scan()` 逐字节解码导致 GBK 多字节中文永远抽不出的真实 bug，改为按多字节实际长度消费（ASCII 1 字节、GBK/UTF-8 多字节按解码长度）；③ manifest 的 `enc` select 改为 `both/gbk/utf16le` 三个有效预设并允许自定义输入（如 `gb18030`）。
> - **`capstone_dump` 架构校验**：`--arch` 缺值或未知架构（如 `riscv64`）打印用法/明确报错 exit 2，不再静默回退 x64；manifest `arch` select 补全 `arm/thumb/mips` 共 6 个预设并允许自定义输入。
> - **遗留单短横线参数修复**：1.x 遗留参数 key（`-n`/`-o`/`-s`/`-C`/`-b`/`-c`/`-e`/`-r`/`-j`/`-t`，8 个工具共 15 项）在 Rust `resolve_argv`、前端预览/参数标签/check 文案、Mock 命令拼接中统一保持单短横线，不再拼成 `---n`。
> - **契约/前端一致性**：移除 `flag_hunt` 契约中无对应参数的 `target.base` consume；`flag_hunt` 误报缺 `target.base` 消除；构建期新增所有 select 必须 `allowCustom=true` 且 options 非空的断言、契约 consumes.arg 必须存在于 args 的断言；修复 `ToolboxView` / `AiSecurityView` 数字输入框绑定为 number 时调用 `.trim()` 崩溃的问题（`String(...).trim()`）；`mock.ts` 补 `unicode_extract`/`capstone_dump` 演示定义。
> - **验证与发布**：Python 新增 `v2/tests/test_rc1_audit.py` 3 项，全套 **37 passed**（内核 14 + Reverse 12 + Pwn 堆 7 + 时间预览 1 + rc1 审计 3）；Rust **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**（invariants 215.28s）；前端 **75 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；30 题真题回归 **30/30 PASS（40.58s）**；manifest **363 工具 / 115 契约 / 14 包 / `2.1.0-rc1`**（1,107,844 B，SHA-256 `53413e3b8d971ff6727309fa40d4b7374f5a28da5b6b82ccce72b7e33a888e5f`）；Windows MSI `CTFkit-2.1.0-rc1-x64.msi`（9,027,276 B，SHA-256 `bc3d4a17201a424897330cc335aece7fd106762a04be122dba3345bc5df59b1a`）+ 14 zip（总 2,791,629 B，离线全量 1,362,635 B，SHA-256 与 manifest 0 不匹配）+ `SHA256SUMS.txt`（15 行）；真机安装/卸载、安装版 GUI 修复项实拍与运行（`unicode_extract -n 4 --enc gb18030` 命令预览与执行成功）、内核 Plan 5/5 步 30 事实通过，并发布 `v2.1.0-rc1` GitHub 预发布（rc，16 附件，`prerelease=true`），未动 `main`。详见下方「2.1.0-rc1 候选版预发布」。

> **上一节点：2.1.0-beta5 次版本预发布（minor，2027-01-01）**：内核 QEMU 的利用路线与 exp 模板增强（不新增工具数，仍 363 工具 / 115 契约 / 14 包）：
> - **路线评估**：`kernel_exp_template` 从固定 4 路线改为 5 路线评分（`modprobe_path` / `core_pattern` / `cred_overwrite` / `commit_creds` / `ret2usr`），新增 `--vuln`（unknown/arb-write/stack-overflow/uaf/double-free/oob-*/null-deref 及自定义），按架构 + 保护开关（KASLR/SMEP/SMAP/KPTI/STATIC_USERMODEHELPER）+ 漏洞类型输出每条路线 `feasible`（yes/unknown/no）/`score`/`reasons`/`blockers`，自动选择评分最高且未阻塞的路线；显式 `--route` 仍生成并提示与自动推荐的差异；arm64 不再误选 ret2usr。
> - **exp.c / notes.md 增强**：统一符号与 gadget 宏占位、`write_text` / `try_read_flags`（扫描常见 flag 路径）/ `get_shell` 公共脚手架、`cred_overwrite_todo` 新路线、modprobe/core 触发脚本汇总常见 flag 路径到 `/tmp/flag`；notes 增加 5 路线对比表（状态 / 评分 / 阻塞项 / ✅自动推荐）、必需符号清单与真实工具引用（`kernel_triage` / `kernel_rootfs_scan` / `kernel_protect_check` / `kernel_exploit_plan` / `kernel_elf_sections` / `kernel_gadget_scan` / `kernel_chain_plan` / `kernel_btf_dump` / `kernel_qemu_launch`）；JSON 兼容旧字段并新增 `auto_route` / `recommended` / `route_reason` / `candidates` / `arch_normalized` / `vuln` / `required_symbols` / `warnings`。
> - **Plan / manifest / 前端**：Rust `stage_kernel_qemu` 传 `vuln`（`kernel.vuln`，缺省 unknown）并把 `kernel.route_reason` 写入事实；manifest 的 `route` 预设增 `cred_overwrite`、`arch` 预设增 `arm64`、新增 `vuln` 自定义 select 参数（下拉 + 可见文字输入框），契约消费 `kernel.vuln` / 产出 `kernel.route_reason`；前端 hint / expectedFacts / mock 同步 5 路线与 route_reason。
> - **顺带修复**：`time_engine.py` 并发进度条对未完成位置用占位符 `·`，当完整 flag 雏形（如 `flag{...·}`）出现时会被 Rust 的 flag 正则误识别为最终 flag；现进度预览屏蔽花括号（全角 `｛｝`），仅最终结果行输出完整 flag，新增回归测试 `test_beta4_time_preview.py`。
> - **验证与发布**：Python `test_beta4_kernel_tools.py` 12 → **14 passed** + beta3 12 + 7 + 时间预览 1 = **34 passed**；Rust **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**；前端 **74 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；30 题真题回归 **30/30 PASS**；manifest **363 工具 / 115 契约 / 14 包 / `2.1.0-beta5`**（SHA-256 `fbc38c374af6b51413d9cd86671a17331cac35b23e273a43664c86eef2a1901c`）；Windows MSI `CTFkit-2.1.0-beta5-x64.msi`（9,023,180 B，SHA-256 `e489faef1a334becbc2d35eedeee7a50b753494c6ec5108e573f65c19a36d737`）+ 14 zip（总 2,790,872 B，SHA-256 与 manifest 0 不匹配）+ `SHA256SUMS.txt`（15 行）；真机安装/Plan（arm64 Image + rootfs.ext4 + `kaslr=off` → 5/5 步完成、**30 事实（含 `kernel.route_reason`）**、725ms，exp.c/notes.md 路线评分与对比）/脚本直接验证（UAF→cred_overwrite 97、栈溢出→commit_creds 92、静态 UMH→core_pattern 95、arm64 显式 ret2usr 被阻塞）/卸载通过并发布 `v2.1.0-beta5` GitHub 预发布（次版本 minor，16 附件，`prerelease=true`），未动 `main`。详见下方「2.1.0-beta5 次版本预发布」。

> **上一节点：2.1.0-beta4.1 补丁版预发布（patch，2027-01-01）**：按「累计修满 3 个 bug 统一升 patch」对 beta4 自动巡检发现的 7 个内核 QEMU / Plan 问题统一修复并发布：
> - **架构映射**：`kernel_common.py` 的 `qemu_binary_name` 改为通用映射（`amd64/x86_64/x64→qemu-system-x86_64`、`i386/x86/i686→qemu-system-i386`、`arm64/aarch64→qemu-system-aarch64`、其它合法架构如 `riscv64→qemu-system-riscv64`，Windows 自动加 `.exe`）；`kernel_qemu_env` 归一化别名、自定义架构也探测并写入 `binaries[arch]`、未安装提示使用实际 QEMU 名；`kernel_qemu_launch` 为 `riscv64/riscv32` 追加 `-machine virt`（显式 `--cpu` 时追加 `-cpu`）。
> - **cpio 绝对路径拒绝**：`safe_rel_path` 拒绝开头 `/`、`\` 及 Windows 盘符路径（如 `C:/evil`），不再静默去根解包，`kernel_rootfs_scan --out` 计入 `skipped_unsafe`。
> - **`kaslr=off` 解析**：`kernel_triage._apply_cmdline` 改显式集合（`nokaslr/kaslr=0/kaslr=off/kaslr=false/kaslr=no`→false；`kaslr/kaslr=on/kaslr=1/kaslr=true/kaslr=yes`→true），cmdline 正确覆盖 config。
> - **嵌套目录与脚本相对路径**：`kernel_qemu_launch._discover_files` 对目录递归收集（最多 4 层 / 300 文件，跳过 `.git/.ctfkit/node_modules/__pycache__`），与 `kernel_triage` 递归识别对齐；脚本中相对 `-kernel`/`-initrd` 优先相对脚本所在目录解析再回退题目根；输出 JSON 补 `script`。
> - **GDB 路径引号**：`kernel.gdb` 的 `symbol-file` 使用正斜杠并加双引号（转义内部引号），含空格路径不再被拆分。
> - **`--run` 失败状态**：panic / 非零退出 / 未检测到 boot / 超时未 boot 设置 `ok=false`、exit 1 与准确 `error`/hints；保留 timeout+boot 正常、exit 0+boot 正常语义。
> - **Rust Plan ext rootfs 与 arm64**：`plan_rev_pwn.rs::stage_kernel_qemu` 对 `ext_image` 跳过 cpio `kernel_rootfs_scan` 并在 Done 消息说明由 `-drive` 挂载；`kernel_exp_template` 传 triage 真实 arch（空才回退 `amd64`），arm64 Image 的 `exp.c` banner 为 `arch=arm64`。
> - **验证与发布**：Python `test_beta4_kernel_tools.py` **12 passed**（原 6 + 新增 6 回归）+ beta3 12 + 7 = **31 passed**；Rust **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**（新增 `plan_engine_kernel_qemu_ext_rootfs_and_arm64_end_to_end`）；前端 **74 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；30 题真题回归 **30/30 PASS（73.97s）**；manifest **363 工具 / 115 契约 / 14 包 / `2.1.0-beta4.1`**（SHA-256 `229164c5e23c32e4a244a1ad3301bbf4328cf2e041c88d43da17f4e5a80da46c`）；Windows MSI `CTFkit-2.1.0-beta4.1-x64.msi`（9,014,988 B，SHA-256 `3008a1aa52f6b7eb3e9895eccb263fd30dbdedb5155004ba48597abe23ca62c9`）+ 14 zip（总 2,778,410 B）+ `SHA256SUMS.txt`（15 行）；真机安装/Plan（arm64 Image + rootfs.ext4 + `kaslr=off` → 5/5 步完成、29 事实）/脚本直接验证/卸载通过并发布 `v2.1.0-beta4.1` GitHub 预发布（补丁版 patch，16 附件，`prerelease=true`），未动 `main`。详见下方「2.1.0-beta4.1 补丁版预发布」。

> **上一节点：2.1.0-beta4 次版本预发布（minor，2027-01-01）**：2.1.0 四包计划 D 的收尾包 **内核 QEMU 编排 + 整合** 完成：
> - **内核 QEMU 5 工具**（`v2/tools/kernel/33_kernel_qemu/`）：`kernel_triage` 内核题静态分诊（识别目录/单文件中的 bzImage / ARM64 Image / vmlinux、rootfs cpio/ext、.ko 模块、config、启动脚本；解析 config 与 `run.sh -append` 保护开关 KASLR/SMEP/SMAP/KPTI/Canary/UMH 等）；`kernel_rootfs_scan` 解析 gzip/bzip2/xz cpio rootfs（init 脚本、SUID、可疑文件、flag，`--out` 安全解包并拒绝路径穿越/不创建符号链接）；`kernel_qemu_env` 探测本机 `qemu-system-x86_64/i386/aarch64` 与 KVM 加速建议；`kernel_qemu_launch` 自动拼装 QEMU 命令并生成 `run.sh` / `run.ps1` / `launch.json` / `kernel.gdb`（默认 dry-run，`--protections full|off|no-kaslr/no-smep/no-smap/no-kpti/debug`，`--run` 才启动并检测 boot/panic/flag，未安装 QEMU 时仅生成脚本并提示）；`kernel_exp_template` 按保护与关键词自动选择 `modprobe_path / core_pattern / commit_creds / ret2usr` 路线，生成可编译 `exp.c`、`Makefile`、`notes.md`。
> - **Plan 引擎**：链元 24 → **25**，新增 `kernel_qemu`（`kernel_triage` 探测 → `kernel_rootfs_scan` → `kernel_qemu_env` → `kernel_qemu_launch` → `kernel_exp_template`），支持本地题目目录或单文件（`is_dir` 放行内核链）；中英文别名（`kernel_qemu/kernel/内核/内核题/内核提权/qemu/bzImage/vmlinux/initramfs/rootfs/vmlinuz`），`.ko/.cpio/.vmlinuz/.ext4` 纳入本地文件扩展与 `pwn` 家族加权；rootfs 内 flag 直接 `FlagFound`，否则 `Done` 并写出 `scripts/qemu/run.sh`、`scripts/kernel_exp/exp.c` 等产物。
> - **前端**：第 10 条本地文件链 `kernel_qemu`（题型选项 24 → **25**，`KERNEL` 短名、期望事实、本地文件识别扩展），`mock.ts` 增加内核 Mock Plan（5 步工具链、生成 `scripts/qemu/run.sh` 与 `scripts/kernel_exp/exp.c` 产物，状态 `done`）；`rev-pwn.test.ts`/`logic.test.ts` 同步计数并新增内核测试。
> - **验证与打包**：Python `test_beta4_kernel_tools.py` **6 passed**（beta3 回归 19 仍全过，共 25）；Rust 全量 **51 lib + 1 CLI + 31 invariants = 83 passed / 0 failed**（新增内核 QEMU 端到端：目录夹具 → 5 工具执行 → 生成脚本与 `exp.c`，以及 rootfs 带 flag 命中 `FlagFound`）；前端 **74 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；30 题真题回归 **30/30 PASS（59.19s）**；manifest **363 工具 / 115 契约 / 14 包 / `2.1.0-beta4`**（SHA-256 `87a1b1b38724eb89e6eba6436fe08a23775fa31beda215d9ded6890be228bdb0`），14 包 SHA-256 全回填（总 2,776,246 B），pwn 包与离线全量包含 `v2/tools/kernel/33_kernel_qemu` 全部 6 个脚本。
> - **Windows 真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{1664A1BB-0FD9-4032-B976-1C60DB69CA80}`），exe FileVersion/ProductVersion `2.1.0-beta4`，安装目录 manifest 与仓库 SHA-256 一致；安装版 GUI 实拍首页、手动做题 **363 工具**、新工具 `kernel_triage` 详情与等价命令行（`python scripts/v2/tools/kernel/33_kernel_qemu/kernel_triage.py --max-mb 64 --json`）、插件面板 beta4 资产与更新后的 Pwn 包描述；真实输入内核题目录与自定义题型 `kernel_qemu` 点击生成 Plan：**6/6 步完成**、33 项事实，消息显示 `内核 QEMU Plan 完成：识别 bzImage（Linux 5.15.0-ctf）+ rootfs.cpio.gz… 已执行 kernel_triage → kernel_rootfs_scan → kernel_qemu_env → kernel_qemu_launch → kernel_exp_template；已生成 scripts/qemu/run.sh（本机未检测到 QEMU）与 scripts/kernel_exp/exp.c（路线 modprobe_path）`，工作区实测写出 `run.sh/run.ps1/kernel.gdb/launch.json` 与 `exp.c`（2349 B）；静默卸载 exit 0，保留 `CTFkit 1.13.4`。
> - **发布**：`v2` 分支提交推送并打 `v2.1.0-beta4` tag，发布 GitHub 预发布（次版本 minor，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

> **上一节点：2.1.0-beta3 次版本预发布（minor，2027-01-01）**：2.1.0 四包计划 D 的前半包 **Reverse 深度 + Pwn 堆** 完成：
> - **Reverse 深度 7 工具**（`v2/tools/reverse/19_deep/`）：`rev_deep_triage` 多载体静态分诊（APK/Flutter/Unity/IL2CPP/Godot PCK/.NET/PyInstaller/ELF/PE/Mach-O/WASM 等，输出主载体/置信度/证据/推荐工具链）；`rev_godot_pck`、`rev_unity_meta`、`rev_dotnet_meta`、`rev_pyinstaller`、`rev_flutter_scan` 分别解析对应载体；`rev_ghidra_headless` 可选驱动本机 Ghidra `analyzeHeadless` + `DumpDecomp.java` 批量导出反编译（未安装时给出安装提示，不联网、不执行目标）。
> - **Pwn 堆 4 工具**（`v2/tools/pwn/82_pwn_heap/`）：`pwn_heap_triage` 静态分诊（保护/堆导入/菜单操作/原语候选评分/glibc 版本与 tcache key、safe-linking、hook 可用性）；`pwn_heap_planner` 支持 `auto｜tcache_poison｜fastbin_dup｜unsorted_leak｜uaf｜house_of_force｜fsop｜largebin_attack` 路线与目标选择；`pwn_safe_link_calc` 编解码 `target ^ (addr >> 12)`（支持 32/64 位与关闭开关）；`pwn_heap_template` 生成可编译的 pwntools `scripts/exp.py` 骨架（按技术分支与 glibc 特性注入 `SAFE_LINKING/HOOKS_AVAILABLE` 与 helper）。
> - **Plan 引擎**：链元 22 → **24**，新增 `reverse_deep`（`rev_deep_triage` 探测 → 按推荐白名单执行载体工具 → 可选 `rev_ghidra_headless` → `strings_scan` 兜底，flag 直接命中）与 `pwn_heap`（`pwn_heap_triage` → `pwn_heap_planner` → `pwn_heap_template` 写 `scripts/exp.py`）；中英文别名（`深度逆向/多载体/ghidra/godot/flutter...`、`堆/heap/tcache/fastbin/unsorted/safe-linking/uaf/fsop/house_of_force/largebin/glibc`）；修复 `manifest.rs` 读取 `allowCustom` 字段（select 下拉的自定义输入框后端可见）。
> - **前端**：`types.ts`/`logic.ts` 增加第 8/9 条本地文件链 `reverse_deep`、`pwn_heap`，题型选项 22 → **24**，补齐 `expectedFactsForChain` 与本地文件题型集合；`mock.ts` 增加两条链的完整模拟 Plan（Pwn 堆会按 glibc 版本/关键词推断技术、目标并展示 `scripts/exp.py`）；新增 2 个前端测试。
> - **验证与打包**：Python `test_beta3_reverse_tools.py` **12 passed** + `test_beta3_pwn_heap_tools.py` **7 passed**；Rust 全量 **51 lib + 1 CLI + 30 invariants = 82 passed / 0 failed**（invariants 新增 Godot PCK/Flutter flag、Pwn 堆 2.31/2.35 端到端 Plan 测试）；前端 **73 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；30 题真题回归 **30/30 PASS（46.00s）**；manifest **358 工具 / 110 契约 / 14 包 / `2.1.0-beta3`**（SHA-256 `5a104cd0e031823d3b846c027ad40fc9179502e4f2d95b44889fed62378f6bc5`），14 包 SHA-256 全回填（总 2,717,780 B），pwn/reverse 包与离线全量包含新增工具与 `DumpDecomp.java`。
> - **Windows 真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{DAB85F7F-0CEE-49C1-84F2-A0B480D25866}`），exe FileVersion/ProductVersion `2.1.0-beta3`，安装目录 manifest 与仓库 SHA-256 一致，`manifest-check` → `schema=2 tools=358 packages=14 version=2.1.0-beta3 OK`；安装版 GUI 实拍首页、手动做题 358 工具、新工具 `pwn_heap_triage` / `rev_deep_triage` 详情与等价命令行，真实点击生成 Pwn 堆 Plan（`pwn_heap` → `tcache_poison` → `__free_hook`，glibc 2.31(min)，4/4 步完成并生成 `scripts/exp.py`）；静默卸载 exit 0，保留 `CTFkit 1.13.4`。
> - **发布**：`v2` 分支提交推送并打 `v2.1.0-beta3` tag，发布 GitHub 预发布（次版本 minor，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

> **本次更新为 2.1.0-beta2.1 补丁版预发布（patch，2027-01-01）**：对 beta2 环境与更新面板按「累计修满 3 个 bug 统一升 patch」修复 4 个真实小问题并打磨顶栏：
> - **核心 Python 依赖计入必需项**：`envprobe` 将 z3-solver / sympy / pwntools / capstone / pycryptodome 标为 `required=true`；缺核心依赖时摘要显示「缺失必需项 N」、TopBar 环境徽标即时提示，未装 Python 时仍正确显示「核心 · 未安装」（不再误报「必需项齐全」或降级为可选）。
> - **核心依赖数量修正**：环境面板「Python 核心依赖待补齐 N 项」改为只统计核心依赖（此前误用全部 Python 缺项，把 openvino 等可选加速包也算进去），与聚合 `pip install` 命令一致。
> - **环境摘要显示修正**：Windows / macOS 系统名去重（不再显示 `windows Windows ...`），探测时间由原始 UTC ISO 格式化为本地 `YYYY-MM-DD HH:mm`。
> - **TopBar 双徽标并存**：更新「新」徽标与环境缺项徽标可同时显示；双徽标时窄屏自动收起信息密度文字并收紧顶栏间距，品牌与全部视图导航不被挤压。
> - **验证与发布**：版本 `2.1.0-beta2.1`（SemVer 预发布补丁，beta2 < beta2.1 < beta3，不占用后续 beta3 功能节点）；Rust **79 passed**（51 lib + 1 CLI + 27 invariants）、前端 **71 passed（9 files）**、`svelte-check` 0 errors / 27 warnings；manifest **347 工具 / 99 契约 / 14 包 / `2.1.0-beta2.1`**；Windows MSI `CTFkit-2.1.0-beta2.1-x64.msi`（8,884,880 B，SHA-256 `aa17a431cedcca693a09145d483f949b3700af276996a78310e4f95df4f373fc`）+ 14 zip（总 2,608,341 B）+ `SHA256SUMS.txt`（15 行）；真机安装/环境面板/双徽标/卸载验收通过；`v2` 分支提交推送并打 `v2.1.0-beta2.1` tag，发布 GitHub 预发布（16 附件，补丁版 patch），未动 `main`。

> **上一节点：2.1.0-beta2 次版本预发布（minor，2027-01-01）**：2.1.0 四包计划的第 3 包 **C 环境探测与更新** 完成：
> - **C1 只读环境探测**：新增 `v2/core/src/envprobe.rs`，探测 Python、Node.js、curl、GCC/G++/GDB/objdump/make/Java/Git（Unix 另含 readelf）与 10 个 Python 依赖（一次 `find_spec` 子进程批量探测）；缺失项按平台给 Windows winget / macOS brew / Linux apt 安装命令，核心 Python 依赖聚合为 `python -m pip install ...`；`EnvReport / EnvItem / EnvCategory / EnvSummary` 可直接给前端消费；CLI 新增 `ctfkit-core env`。
> - **C2 更新检查与下载校验**：新增 `v2/core/src/update.rs`，自实现 SemVer 与预发布通道（beta2 < beta10 < 正式版）、GitHub Releases API（系统 curl）、6 小时本地缓存与失败回退旧缓存、MSI 资产选择、GitHub 官方域名 HTTPS 校验（含 `api.github.com/repos/.../releases/assets/<id>`）、文件名净化、SHA-256 校验与临时文件清理；下载优先走 GitHub API 资产端点（`Accept: application/octet-stream`，规避 `github.com` 浏览器直链超时）并保留浏览器链接回退；CLI 新增 `update-check [--include-prerelease|--stable] [--force] [--json]`；只下载校验，不自动运行安装包或提权。
> - **C3 桌面端与前端**：Tauri 注册 `env_probe` / `update_check` / `update_download` / `reveal_update_file` 4 个命令；设置新增第 6 页签「环境与更新」（`EnvironmentPanel.svelte`：应用版本与更新卡、更新通道、检查更新、打开发布页、更新说明、下载 MSI 并显示校验结果、打开所在文件夹；本机运行环境分类摘要、必需项状态、Python 核心依赖补齐命令、逐项与分组复制安装命令、只读提示；Python 核心包缺项标「核心 · 未安装」，更新状态徽标简写为「发现新版」避免长版本号在卡片右上角溢出，下载结果的长路径自动换行避免横向滚动条）；TopBar 新增更新「新」徽标与环境缺项徽标，命令面板新增 3 条命令；Mock 与 `environment.test.ts` 4 个前端测试同步。
> - **时间盲注稳健性修复**：`time_engine.py` 小睡眠（`<0.5s`）改用 `small_sleep` 判定并保持串行 + 3 次中位数，3 次结果跨界时补 2 次取 5 次中位数；不变量 `sqli_time` 改用 `seconds=0.6` 覆盖并行快路径。
> - **验证与发布**：Rust 全量 **51 lib + 1 CLI + 27 invariants = 79 passed / 0 failed**；前端 **71 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；manifest **347 工具 / 99 契约 / 14 包 / `2.1.0-beta2`**（14 包 SHA-256 全回填，总 2,608,328 B）；Windows MSI 静默安装/升级/环境与更新面板/卸载真机验收；`v2` 分支提交推送并打 `v2.1.0-beta2` tag，发布 GitHub 预发布（16 附件），未动 `main`。详见下方「2.1.0-beta2 次版本预发布 — 环境探测与更新（C）」。

> **历史节点：2.1.0-beta1 次版本预发布（minor，2027-01-01）**：2.1.0 四包计划（A 数据迁移与做题档案 / B 自动化提速与真题覆盖 / C 环境探测与更新 / D Reverse+Pwn 堆与内核）的第一节点 A+B 完成：
> - **A 做题档案与 1.x 迁移**：新增 Rust `archive.rs`（本地 JSON 档案库、原子写、收藏、自动归档 Plan/手动工具/靶场、只读扫描并幂等导入 1.x 的 `tool_favorites.json` / `runs/*/meta.json` / `academy_progress.json` / `lab_progress.json`）与 Tauri 10 个 `archive_*` 命令；前端新增第 6 个入口「档案」（`ArchiveView.svelte`：统计/搜索/来源筛选/收藏/详情/导出 MD/JSON/删除/重开 Plan 或定位靶场/1.x 导入向导）、命令面板命令、工具库收藏星标与仅收藏筛选；`+page.svelte`、TopBar、LabView 定位、mock 与 6 个前端档案测试同步。
> - **B1 时间盲注并行加速**：`scripts/web/05_time/time_engine.py` 新增 `--workers`（1–8，默认 3，按字符位置 ThreadPoolExecutor 并发）；`sleep < 0.5s` 时启用 reliable 模式固定串行取 3 次中位数抗毛刺；manifest 契约消费 `web.time_workers`。本机默认 Plan `/vuln/time?id=1` 全链 **38.75s** 命中 `flag{l4b_union_1s_e4sy}`（time_engine 35.56s，较旧串行 90–100s 明显提速）。
> - **B2 `auto_scan` 纳入 Plan**：修复 `auto_scan.py` `json_out` 参数顺序；`plan.rs` 在 auto/空题型 Web URL 下先插入 `n-autoscan` 前置体检节点，按扫描结果（确认/疑似）给候选加权、补候选、裁剪并生成 `web.auto_scan_hits`/`web.auto_scan_note` 事实；探针结算后保留 `auto_scan` 证据/信号不被覆盖；显式 `sqli` 等链仍跳过 `auto_scan`。新增不变量测试 5.23s 通过；manifest 契约 98 → **99**。
> - **B3 真题回归 20 → 30 题**：新增 10 道公开真题（Mr-Worldwide / The Numbers / Flags / asm1 / asm2 / Forky / vault-door-3 / vault-door-training / unzip / Irish-Name-Repo 2，含独立 `OR` 过滤的离线 SQLi harness），回归集为 Crypto 8 / Misc 4 / Reverse 9 / Pwn 3 / Traffic 3 / Web 3，**36 文件 / 5,576,613 B（5.32 MB）**；同时把 flag 前缀 `nss` 收紧为 `nssctf` 消除随机长密文 `nss{o}` 误报。
> - **验证与发布**：真题回归 **30/30 PASS（47.89s）**；Rust 全量 **41 lib + 1 CLI + 27 invariants = 69 passed / 0 failed**（invariants 195.55s）；前端 `vitest` **67 passed（8 files）**、`svelte-check` **0 errors / 27 warnings**、`vite build` 成功；manifest 为 347 工具 / 99 契约 / 14 包 / `2.1.0-beta1`（14 包 SHA-256 全回填，SHA-256 `26793e5e…cad908`）；打包 `releases_v2.1.0-beta1/CTFkit-2.1.0-beta1-x64.msi`（8,786,576 B，SHA-256 `4fc627206a75a1c3f8e274f6c909c83c336e55aafbe77768c42e51deb19b56c9`，WiX 版本 `2.1.0`、应用 FileVersion `2.1.0-beta1`）+ 14 个 `ctfkit-2.1.0-beta1-*.zip`（总 2,608,014 B）+ `SHA256SUMS.txt`；Windows 真机完成静默安装/启动/第 6 tab「档案」/导入向导真实后端扫描合成 1.x 数据并确认导入（3 条档案、1 flag、收藏 +2）/静默卸载；发布 `v2.1.0-beta1` GitHub 预发布（`prerelease=true`，16 附件），**只动 v2，未动 main**。后续：beta2（C 环境探测与更新）→ beta3（D Reverse + Pwn 堆）→ beta4（D 内核 QEMU + 整合）→ rc1 → 2.1.0。

> **历史节点：2.0.1 补丁版（2027-01-01）**：按「累计修满 3 个 bug 统一升 patch」修复 3 个真实问题：① 全局命令面板只输入纯题目描述时不再沿用旧的默认靶场 URL/附件（`startPlanFromGlobal` 无 target/attachment 时清空两者），避免误触发 `127.0.0.1:8899` 授权与请求；② 设置中语义先验权重允许设为 `0`（不再被 `|| 0.05` 重置），`0–0.05` 区间与 0 合法值正确落盘，`llmTimeout` 空值/越界统一按 3–300 归一化；③ `ctfkit-core --help` 补齐已有 `plan` / `solver` 子命令与参数说明，并支持文档中的 `--attach` 作为 `--attachment` 别名。版本统一 `2.0.1`（manifest 347 工具 / 98 契约 / 14 包，14 包 SHA-256 全部回填），Rust 全量 64 passed、前端 61 passed、真题回归 20/20，重新打包 Windows MSI + 14 zip + SHA256SUMS.txt 并发布 `v2.0.1` GitHub Release（补丁版 patch），未动 `main`。

## 2.1.0 正式版（minor，2027-01-02）

- **版本类型**：次版本正式版（minor：2.1.0 系列正式收口；不新增工具/功能，仍 363 工具 / 115 契约 / 14 包 / 57 scan=true）
- **版本/分支**：`2.1.0`，`v2` 分支；`main` 根 README 同步 2.1.0 展示，`main` 代码保持 1.14 不动
- **核心产物**：
  - `manifest.v2.json`：363 工具 / 115 契约 / 14 包 / 57 scan=true，1,110,450 B，SHA-256 `502740f1cd4a78c010e10478d461a3a6843083352f194ef4c928b810fcc5154e`
  - `releases_v2.1.0/CTFkit-2.1.0-x64.msi`：9,047,756 B，SHA-256 `24f7fb8c5893d09aa7888493f225eecea156b5485b05847396333f463e37c2c2`
  - 14 个 `ctfkit-2.1.0-*.zip`：总 2,792,818 B（离线全量 1,363,253 B，core 176,724 B），SHA-256 与 manifest 0 不匹配
  - `SHA256SUMS.txt`：15 行（MSI + 14 zip）
- **收口内容**：将 rc2 的 363 工具 / 修复与功能冻结状态统一为正式版 `2.1.0`；清理全部 `2.1.0-rc2` 代码/配置/测试/manifest/资源名残留；`Cargo.toml/Cargo.lock`、`package.json/lock`、`tauri.conf.json`、core `VERSION`、Mock / TopBar 兜底、manifest 生成器统一到 `2.1.0`；正式版默认仅正式版更新通道（`updateIncludePrerelease=false`），已保存的用户通道设置保持不变；无功能代码改动。
- **自动化验证（2027-01-02）**：Python **41 passed**；Rust **85 passed**（51 lib + 1 CLI + 33 invariants，invariants 225.32s）；前端 **78 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；Tauri `cargo check` 通过；30 题真题回归 **30/30 PASS（42.52s，36 文件 / 5,576,613 B）**；`ctfkit-core version` → `2.1.0`；`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0 OK`。
- **Windows 真机验收**：静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{1271A424-99B5-42A7-97EA-0C814D811FAA}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0`（26,380,368 B，SHA-256 `1d6225bac5d71867935d517a765c69ff9054be776055bc942346c29ae77a3b15`）；安装目录 manifest 与仓库一致，363/363 工具 checksum 匹配（0 missing / 0 mismatch），57 scan=true、14 包 SHA 全回填；安装版脚本验收 29 项全过（`unicode_extract` both/gbk/utf16le/utf8/gb18030、UTF-16 代理对 LE/BE/非 BMP/奇偏移、`-n` 显式缺参用法打印/非法值 exit 2，`capstone_dump` 未知架构/选项边界/截断 ELF/PE/缺文件/stub 正常路径，`kernel_triage --target`、`kernel_qemu_launch --target`、`kernel_exp_template` arm64 unknown → modprobe_path + exp.c/notes.md）；GUI 实拍首页、设置「环境与更新」（当前 `v2.1.0` / 最新 `v2.1.0-rc2`（发布前 GitHub 最新预发布）/ 已是最新）、手动做题 363 工具、命令面板搜索「检查应用更新」；静默卸载 exit 0，保留 `CTFkit 1.13.4`；发布 `v2.1.0` GitHub 正式版（minor，16 附件，`prerelease=false`）。
- **验收产物**：`C:\Users\Administrator\DoubaoWork\chats\2026-12-29\new-chat\screenshots_v2.1.0_accept\`（截图 4 张、`REPORT.md`、`hash_checks.txt`、`installed_cli_checks.py/.txt`、`install.log`、`uninstall.log`）。

## 2.1.0-rc2 候选版预发布（rc / patch，2027-01-01）

- **版本类型**：候选版预发布（rc，补丁收口：rc1 后深度巡检修复；不新增工具/功能）
- **版本/分支**：`2.1.0-rc2`，`v2` 分支，`main` 未动
- **核心产物**：
  - `manifest.v2.json`：363 工具 / 115 契约 / 14 包 / 57 scan=true，1,110,510 B，SHA-256 `7fdff7ab7f4646707b3ddf2b80714cf29e67fd98576d0be1a1a29a8d6c83a26f`
  - `releases_v2.1.0-rc2/CTFkit-2.1.0-rc2-x64.msi`：9,047,756 B，SHA-256 `0933fe6d96ae0a79e76708ee75ff723e23b713cd80309a6b93fa7c3525a2245a`
  - 14 个 `ctfkit-2.1.0-rc2-*.zip`：总 2,792,873 B（离线全量 1,363,257 B，core 176,728 B），SHA-256 与 manifest 0 不匹配
  - `SHA256SUMS.txt`：15 行（MSI + 14 zip）
- **修复摘要**：见上节「2.1.0-rc1 后续深度巡检修复」以及下方同名详表。要点：`unicode_extract` 代理对/参数边界、`capstone_dump` 选项与坏文件边界、manifest 全量 checksum 重算与 `scan=true` 扩至 57、Rust 授权覆盖所有网络目标入口、前端 `manual_policy_urls` 多目标逐 host 预检、非 `.py` 条目不可执行提示、长选项 `--key=value` 传值与结果按当前工具展示。
- **自动化验证（2027-01-01）**：Python **41 passed**；Rust **85 passed**（51 lib + 1 CLI + 33 invariants，invariants 182.89s）；前端 **78 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；Tauri `cargo check` 通过；30 题真题回归 **30/30 PASS（35.20s）**；`ctfkit-core version` → `2.1.0-rc2`；`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-rc2 OK`。
- **Windows 真机验收**：静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{86364995-B7EF-48B3-B23D-0F1212E24217}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0-rc2`（26,383,597 B）；安装目录 manifest 与仓库一致，363/363 工具 checksum 匹配（0 missing / 0 mismatch），57 scan=true、14 包 SHA 全回填；安装版直接脚本验证：`unicode_extract` both/gbk/utf16le/utf8/gb18030、UTF-16 代理对 LE/BE/非 BMP/奇偏移、`-n` 缺值/非法/0/负值，`capstone_dump` 未知架构/缺值/非法/负值/截断 ELF/PE/缺文件/stub 正常路径，`kernel_triage --target` / `kernel_qemu_launch --target` / `kernel_exp_template`（modprobe_path）；GUI 实拍首页、命令面板「当前 2.1.0-rc2 · 最新 2.1.0-rc1」、`frida_hook_template` 显示「不可运行」且无表单/运行按钮、`auto_batch_targets` 等价命令行 `--args="--comment \"-- -\" --url {target}"`、点击运行弹出新目标首次授权框并确认写入白名单（`manual_policy_urls` 新命令生效）；静默卸载 exit 0，保留 `CTFkit 1.13.4`。
- **验收产物**：`C:\Users\Administrator\DoubaoWork\chats\2026-12-29\new-chat\screenshots_v2.1.0-rc2_accept\`（截图 8 张、`REPORT.md`、`hash_checks.txt`、`installed_cli_checks.py/.txt`、`install.log`、`uninstall.log`）。

## 2.1.0-rc1 后续深度巡检修复（已随 2.1.0-rc2 发布）

> 状态说明：以下修复先在 `v2.1.0-rc1` 后的工作区完成（基于 commit `94ebbce`），现已统一随上节 `v2.1.0-rc2` 收口发布；这里保留工作区阶段记录，当时未升版本 manifest 为 1,110,510 B / SHA-256 `63c6f6a3…`（升 rc2 前），rc2 最终 manifest 为 1,110,510 B / SHA-256 `7fdff7ab…`。已发布 rc1 附件保持原样（旧 manifest 1,107,844 B / SHA-256 `53413e3b…` / MSI `bc3d4a17…`）。

### 修复清单
- **`unicode_extract` UTF-16 代理对与参数边界**：`scan()` 在 UTF-16 2 字节解码失败时尝试 4 字节代理对（解出 1 字符则消费 4 字节，否则仍消费 2 字节保持相位），修复 emoji/非 BMP 字符后中文丢失；`-n` 缺值打印用法，非法值或 `<1` 报错 exit 2。
- **`capstone_dump` 参数与坏文件边界**：`--rva/--off/-n` 缺值打印用法，非法/负值/`-n<1` 友好报错 exit 2；文件读取失败、截断/损坏 ELF/PE 不再抛 Traceback；raw 文件提示「从文件偏移 0 开始」而非误报 ELF 入口；入口兜底异常打印 `[!] 类型: 消息`。
- **manifest 校验和与扫描契约**：`build_manifest_v2.py` 为全部 363 个工具按当前 entry 重算 SHA-256（0 missing / 0 mismatch）；新增 `SCAN_EXTRA`（Web/自动化主动扫描/注入/探测，另含 `auto_batch_targets`/`auto_pipeline`/`auto_recipe_run`），`contract.scan=True` 工具 54 → **57**。
- **目标授权覆盖（Rust + 前端一致）**：`runner.rs::policy_urls_for` 除 `url` 外覆盖 `urls`（多行/分号/方法前缀）、`base`、`paths` 绝对 URL、`raw_replay --file`（Burp 原文 Host）、`auto_port_probe --host`、`auto_watch_run/loop --file`（watchlist JSON 内 URL）、`auto_batch_targets`（`--targets` 与 `--args` 模板内 URL）、`auto_pipeline --steps`、`auto_recipe_run --vars`；新增 Tauri 命令 `manual_policy_urls` 复用 Rust 同一套解析结果，前端 `runManualTool` 逐个目标预检，多 host/多 URL 未授权时按当前 host 依次弹授权框、每次确认后重新走完整预检；`AuthDialog` 不再跳过后续目标。
- **非 Python 条目不可执行**：manifest 4 个模板/速查条（`.js`/`.md`/`.rs`/`.html`）在 Rust `Runner::prepare_run` 返回 `NotExecutable` 并给出明确中文提示；前端 `isExecutableToolEntry` 拦截 + `ToolboxView` 隐藏表单/运行按钮并显示「不可运行」说明。
- **前端展示与长选项传值**：`ToolboxView` 手动运行结果按 `manualRecord.tool === selected.id` 匹配，切换工具不再残留上一个工具结果；Rust `resolve_argv` / 前端预览对值以 `-` 开头的长选项改用 `--key=value`（如 `--args=--url {target}`、`--comment="-- -"`），避免 argparse 把值误当新选项；`mock.ts` 补 `manual_policy_urls`。
- **说明**：`pwn_canary_bruteforce` 仅生成 pwntools 文本模板，不发起网络连接；单请求/轮询类 `auto_watch_url/alert/diff` 等已由通用 `url` 输入覆盖。自动化组合脚本可在模板中提取静态 URL，但若在 Python sidecar 内动态拼接目标，仍属于后续可评估的更强隔离范围（本轮未做架构改造）。

### 测试与验证（Windows 本机，2027-01-01）
- **Python**：`test_rc1_audit.py` **7 passed**（新增 manifest checksum/scan、UTF-16 代理对、`-n` 边界、capstone 选项与坏文件边界）+ 内核 14 + Reverse 12 + Pwn 堆 7 + 时间预览 1，合计 **41 passed / 0 failed**。
- **Rust 全量**：`cargo test -- --test-threads=1` → **51 lib + 1 CLI + 33 invariants = 85 passed / 0 failed**（invariants 182.89s；新增 `policy_covers_batch_urls_base_paths_raw_replay_and_host`，含 watchlist/batch/pipeline/recipe/非 `.py` 拒绝与长选项 `--args=...` 断言）；Tauri `cargo check` 通过。
- **前端**：`npm test -- --run` → **78 passed（9 files）**；`npm run check` → 0 errors / 27 warnings；`npm run build` 成功。
- **真题回归**：`run_regression.py --core v2\core\target\release\ctfkit-core.exe` → **30/30 PASS（35.20s）**，36 文件 / 5,576,613 B。
- **CLI/manifest**：`ctfkit-core version` → `2.1.0-rc1`；`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-rc1 OK`；工作区 manifest `1,110,510 B`，SHA-256 `63c6f6a306cbc1390ff38b29d5cbd6bee161636174eb1e06f25c5af3183495ee`（363 工具 / 115 契约 / 14 包 / 57 scan=true / checksum 0 缺失 0 不匹配）。

## 2.1.0-rc1 候选版预发布 — 巡检修复与收口（rc，功能冻结）

### 修复清单

- **`unicode_extract`（`scripts/reverse/03_strings/unicode_extract.py`）**：新增 `normalize_enc()`：`both/all/空` → `["gbk","utf-16-le"]`，`utf16/utf16le/utf-16/utf-16-le/utf16le` → `["utf-16-le"]`，`utf16be/utf-16-be` → `["utf-16-be"]`，其他自定义值（如 `gb18030`）原样透传；`--enc` 缺值打印用法返回。修复 `scan()` 逐字节解码导致 GBK 双字节中文永远无法命中的 bug：非 UTF-16 按 1–4 字节尝试解码并按实际消耗长度前进，UTF-16 保持 2 字节双相位扫描。
- **`capstone_dump`（`scripts/reverse/07_disasm/capstone_dump.py`）**：`--arch` 缺值打印用法返回；未知架构打印「不支持的架构 riscv64，可选: x86, x64, arm, thumb, arm64, mips」并 `exit 2`，不再静默回退 x64；使用 `ARCH_MAP[arch]` 取架构/模式。
- **遗留单短横线参数**：`v2/core/src/manifest.rs::resolve_argv` 新增 `cli_flag()`（key 以 `-` 开头保持原样，否则加 `--`）；`v2/app/src/lib/components/ToolboxView.svelte` 新增 `argFlag()` 用于预览/标签/check 文案；`mock.ts` `addAction` 同样处理；`AiSecurityView.svelte` 预览也同步。覆盖 8 个工具 15 个参数（`fileheader_dump:-o,-n`、`strings_scan:-n`、`secret_scan:-o`、`unicode_extract:-n`、`entropy_map:-b`、`capstone_dump:-n`、`mem_scan:-s,-C`、`batch_run:-c,-e,-r,-j,-t,-o`）。
- **数字输入框 trim 崩溃**：`ToolboxView.svelte` 与 `AiSecurityView.svelte` 的 `values[a.key]` 可能被 Svelte number 输入绑定成 number，统一 `String(values[a.key] ?? '').trim()`；真实 GUI 输入 `-n = 4` 不再触发 `trim is not a function`。
- **契约与 manifest 生成器（`v2/manifest/build_manifest_v2.py`）**：`CONTRACTS["flag_hunt"]` 移除 `target.base` consume；`unicode_extract.enc` 选项改为 `both/gbk/utf16le`（标签 `编码：both / gbk / utf16le`）且 `allowCustom=True`；`capstone_dump.arch` 补全 `arm/thumb/mips` 共 6 选项且 `allowCustom=True`；`main()` 新增构建期断言：所有 select 必须 `allowCustom` 且 options 非空、契约 consumes 的 `arg` 必须存在于工具 args。
- **Mock/测试**：`mock.ts` DEMO_TOOLS 增加 `unicode_extract`、`capstone_dump` 定义；新增 `v2/tests/test_rc1_audit.py`（manifest select/契约一致性、`unicode_extract` 编码别名与 both、`capstone_dump` 未知/缺值架构使用 stub capstone 验证）；`invariants.rs::manifest_v2_sqli_contracts_complete` 追加全工具 select/consume 断言与 `-n 4` 单短横线解析断言；`views.test.ts` 新增 `rc1：遗留单短横线参数不重复加 --，select 自定义输入覆盖新选项` 用例。

### 测试与验证（Windows 本机，2027-01-01）

- **Python**：`test_rc1_audit.py` **3 passed**；`test_beta4_kernel_tools.py` 14 + `test_beta3_reverse_tools.py` 12 + `test_beta3_pwn_heap_tools.py` 7 + `test_beta4_time_preview.py` 1，合计 **37 passed / 0 failed**。
- **Rust 全量**：`cargo test -- --test-threads=1` → **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**（invariants 215.28s）。
- **前端**：`npm test -- --run` → **75 passed（9 files）**；`npm run check` → 0 errors / 27 warnings；`npm run build` 成功。
- **真题回归**：`run_regression.py --core v2\core\target\release\ctfkit-core.exe` → **30/30 PASS（40.58s）**，36 文件 / 5,576,613 B。
- **CLI/manifest**：`ctfkit-core version` → `2.1.0-rc1`；`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-rc1 OK`。

### 发布件、真机验收与发布

- **Manifest/发布件**：`manifest.v2.json` **363 工具 / 115 契约 / 14 包 / `2.1.0-rc1`**，1,107,844 B，SHA-256 `53413e3b8d971ff6727309fa40d4b7374f5a28da5b6b82ccce72b7e33a888e5f`；14 包 SHA-256 全回填且与 `releases_v2.1.0-rc1` 实测 0 不匹配（总 2,791,629 B，离线全量 1,362,635 B，core 176,728 B）；`CTFkit-2.1.0-rc1-x64.msi` 9,027,276 B / SHA-256 `bc3d4a17201a424897330cc335aece7fd106762a04be122dba3345bc5df59b1a` + 14 zip + `SHA256SUMS.txt`（15 行）。
- **Windows 真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{44CCE5CA-DF21-486B-9164-75B9201A2D25}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0-rc1`（26,341,799 B）；安装目录 manifest 与仓库 SHA-256 一致，2 个修复脚本（`unicode_extract.py`、`capstone_dump.py`）与 6 个内核脚本共 8 个脚本 SHA-256 与仓库 8/8 一致。
- **安装版 GUI 实拍**：`01_installed_home.png` 首页；`02_tool_unicode_detail.png` 手动做题 363 工具中 `unicode_extract` 详情（`-n`、`--enc` 参数标签与 `编码：both / gbk / utf16le` 下拉 + 可见自定义输入框）；`04_unicode_custom_preview.png` 填 `-n=4`、自定义编码 `gb18030` 后等价命令行 `python scripts/reverse/03_strings/unicode_extract.py "...\unicode_sample.bin" -n 4 --enc gb18030`（无 `---n`）；`05_unicode_run_result.png` 点击运行成功（38ms、exit 0），stdout 含 `[gb18030] 0x00000008 中文测试样本`；`06_tool_capstone_detail.png` `capstone_dump` 架构 6 预设 + 自定义输入框；`07_version_palette.png` 命令面板「当前 2.1.0-rc1 · 最新 2.1.0-beta5」；`08_installed_plugins.png` 插件面板 `ctfkit-2.1.0-rc1-*.zip`；`09_plan_inputs_filled.png` / `10_plan_done.png` 填入 `kernel_fixture_rc1` 与自定义题型 `kernel_qemu` 生成 Plan **5/5 步完成、30 项事实（1160ms / 180s，plan-20270101-193449）**，5 节点全部 ok，工作区为 `%TEMP%\ctfkit-v2-7744-20270101-193124.675-1`，写出 `scripts/qemu/run.sh`（636 B）/`run.ps1`（627 B）/`kernel.gdb`（362 B）/`launch.json`（2553 B）/`scripts/kernel_exp/exp.c`（4635 B）/`Makefile`（182 B）/`notes.md`（3221 B），`kernel.route=modprobe_path`、`kernel.route_reason` 已写入事实，`launch.json arch=arm64`、`args[0]=qemu-system-aarch64.exe`。
- **安装版脚本直接验证（`installed_cli_checks.txt`）**：manifest `2.1.0-rc1 / 363 工具 / 115 契约 / 14 包`；`unicode_extract` 安装版实测 `--enc both` 抽出 GBK「中文测试样本」+ UTF-16LE「宽字符测试样本」、`gbk`/`gb18030` 抽 GBK、`utf16le` 抽宽字符；`capstone_dump` 无 capstone 库时友好退出 1，stub capstone 下 `--arch riscv64` exit 2 并提示「不支持的架构 riscv64」、`--arch` 缺值打印用法 exit 0；`kernel_triage` → `kind=kernel_bundle/arch=arm64/image_kind=arm64_Image/rootfs=ext_image/kaslr=False`；`kernel_qemu_launch` dry-run → `ok/arm64/qemu-system-aarch64.exe/rootfs.ext4`；`kernel_exp_template --arch arm64 --vuln unknown --kaslr off` → `route=modprobe_path`、`recommended=modprobe_path`、score 85、`exp.c` 4635 B、`notes.md` 3221 B。
- **卸载验收**：静默卸载 exit 0，`C:\Program Files\CTFkit 2.0` 已移除，ARP 仅保留 `CTFkit 1.13.4`；报告/截图/日志见 `screenshots_v2.1.0-rc1_accept\REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-rc1` tag，GitHub Release 预发布（rc，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2.1.0-beta5 次版本预发布 — 内核利用路线评估与 exp 模板增强（minor，不新增工具数）

### 路线评估与 exp 模板

- **5 路线评分（`v2/tools/kernel/33_kernel_qemu/kernel_exp_template.py`）**：保留并增强原有 4 条路线，新增 `cred_overwrite`（`current->cred` 覆写）共 5 条：`modprobe_path` / `core_pattern` / `cred_overwrite` / `commit_creds` / `ret2usr`；路线别名归一（如 `core-pattern`、`rop`、`cred` 等）。
- **新增 `--vuln`**：默认 `unknown`，支持 `arb-write` / `stack-overflow` / `uaf` / `double-free` / `oob-read` / `oob-write` / `null-deref` 及自定义值（下划线自动归一为连字符并支持别名）。按架构（`amd64` / `i386` / `arm64` / `riscv64` 等，别名归一）、保护开关（KASLR / SMEP / SMAP / KPTI / STATIC_USERMODEHELPER）与漏洞类型评估 5 条路线，输出每条 `feasible`（yes/unknown/no）、`score`、`reasons`、`blockers`，自动选择评分最高且未阻塞的路线；显式 `--route` 仍生成并给出与自动推荐的差异警告。
- **典型评分结果**：默认 unknown → `modprobe_path` 85 / `core_pattern` 72 / `cred_overwrite` 66 / `commit_creds` 55（arm64）或 64（amd64）/ `ret2usr` 35；UAF/double-free → `cred_overwrite` 97 高于 `modprobe_path` 90；栈溢出 + SMEP/SMAP 开启 → `commit_creds` 92，`ret2usr` 标记 `no` 且 blockers 含 `SMEP=on` / `SMAP=on`；`STATIC_USERMODEHELPER=on` → `core_pattern` 95 优先、`modprobe_path` 标记 `no`；arm64 上 `ret2usr` 为 `no`（非 x86 架构），不自动选择；arm64 的 `commit_creds` 带「返回用户态路径需按内核版本改写」提示与阻塞项。
- **`exp.c` 公共脚手架**：统一提供 `write_text`、`try_read_flags`（扫描 `/flag`、`/flag.txt`、`/root/flag`、`/root/flag.txt`、`/home/ctf/flag`）、`get_shell`；`sched.h` / `pin_cpu0` 用 `__linux__` 条件保护；顶部统一宏占位 `KERNEL_BASE`、`SYM_MODPROBE_PATH`、`SYM_CORE_PATTERN`、`SYM_COMMIT_CREDS`、`SYM_PREPARE_KERNEL_CRED`、`SYM_INIT_CRED`、`GADGET_POP_RDI`、`GADGET_MOV_RDI_RAX`、`GADGET_KPTI_TRAMPOLINE`、`GADGET_SWAPGS_RET`、`GADGET_IRETQ`、`ADDR_CURRENT_CRED`；各路线入口保留/加强：`setup_modprobe_trigger`、`setup_core_trigger`、`cred_overwrite_todo`、`save_state` / `build_rop_chain_todo`（`#if defined(__x86_64__)` 保护，arm64 有说明）、`win_callback`；modprobe / core 触发脚本把常见 flag 路径汇总写入 `/tmp/flag` 并 chmod 666；banner 写入 `route_reason`、arch、vuln 与保护状态。
- **`notes.md` 增强**：包含路线选择方式 / 路线理由 / 架构与漏洞类型、5 条路线对比表（状态 / 评分 / 阻塞项或理由 / ✅自动推荐）、必需符号 / Gadget 清单、步骤，以及真实工具引用与示例命令：`kernel_triage`、`kernel_rootfs_scan`、`kernel_protect_check`、`kernel_exploit_plan`、`kernel_elf_sections`、`kernel_gadget_scan`、`kernel_chain_plan`、`kernel_btf_dump`、`kernel_qemu_launch`；保留 `make` 编译说明。
- **JSON 兼容**：保留 `ok` / `route` / `title` / `arch` / `protections` / `static_usermodehelper` / `exp_path` / `makefile_path` / `notes_path` / `files` / `steps` / `summary` / `hints`，新增 `auto_route` / `recommended` / `route_reason` / `candidates` / `arch_normalized` / `vuln` / `required_symbols` / `warnings`。
- **Plan / manifest / 前端**：`v2/core/src/plan_rev_pwn.rs::stage_kernel_qemu` 调用 `kernel_exp_template` 时传 `vuln`（读 `kernel.vuln` 事实，缺省 `unknown`），从 JSON 写入 `kernel.route_reason`；`v2/manifest/build_manifest_v2.py` 更新描述、`route` 预设新增 `cred_overwrite`、`arch` 预设新增 `arm64`、新增可自定义 select 参数 `vuln`；契约 consumes 新增 `kernel.vuln`→`vuln`、produces 新增 `kernel.route_reason`→`route_reason`；`v2/app/src/lib/logic.ts` 的 `kernel_qemu` hint/steps 改为「5 路线评分 + 理由」并加 `kernel.route_reason` 期望事实；`mock.ts` 支持 5 路线判断与 `route_reason`，`rev-pwn.test.ts` 新增 UAF → `cred_overwrite` mock 用例。
- **顺带修复时间盲注伪 flag**：`scripts/web/05_time/time_engine.py` 并发进度条此前用 `·` 作为未完成位置占位符，中间态 `\r` 进度行可能包含 `flag{...·}` 被 Rust 的 `extract_flags` 当作最终 flag；新增 `preview_slots()` 将预览中的 `{` / `}` 替换为全角 `｛` / `｝`，仅最终结果行输出完整 flag；新增 `v2/tests/test_beta4_time_preview.py` 覆盖未完成占位与全部完成两种预览。

### 测试与验证（Windows 本机，2027-01-01）

- **Python**：`v2/tests/test_beta4_kernel_tools.py` 12 → **14 passed**（新增 `test_kernel_exp_template_route_scoring_candidates_and_reason`、`test_kernel_exp_template_all_routes_scaffold_common_and_notes_tools`）；`test_beta3_reverse_tools.py` 12 + `test_beta3_pwn_heap_tools.py` 7 + `test_beta4_time_preview.py` 1，合计 **34 passed / 0 failed**。
- **Rust 全量**：`cargo test -- --test-threads=1` → **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**（invariants 单线程通过；新增 `manifest_v2_sqli_contracts_complete` 的 `cred_overwrite` / `arm64` / `vuln` 断言与内核端到端 `kernel.route_reason` 事实断言）。
- **前端**：`npm test` → **74 passed（9 files）**；`npm run check` → 0 errors / 27 warnings；`npm run build` 成功。
- **真题回归**：`run_regression.py --core v2\core\target\release\ctfkit-core.exe` → **30/30 PASS（50.95s）**，36 文件 / 5,576,613 B。
- **CLI/manifest**：`ctfkit-core version` → `2.1.0-beta5`；`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-beta5 OK`。

### 发布件、真机验收与发布

- **Manifest/发布件**：`manifest.v2.json` **363 工具 / 115 契约 / 14 包 / `2.1.0-beta5`**，1,107,728 B，SHA-256 `fbc38c374af6b51413d9cd86671a17331cac35b23e273a43664c86eef2a1901c`；14 包 SHA-256 全回填且与 `releases_v2.1.0-beta5` 实测 0 不匹配（总 2,790,872 B）；`CTFkit-2.1.0-beta5-x64.msi` 9,023,180 B / SHA-256 `e489faef1a334becbc2d35eedeee7a50b753494c6ec5108e573f65c19a36d737` + 14 zip（其中离线全量 1,362,245 B）+ `SHA256SUMS.txt`（15 行）。
- **Windows 真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{0D522ABB-B95B-4092-B1C3-4020BC18F6F4}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0-beta5`（26,340,236 B）；安装目录 manifest SHA-256 与仓库一致，6 个内核脚本 SHA-256 与仓库 6/6 一致。安装版 GUI 实拍首页、手动做题 **363 工具**、`kernel_exp_template` 详情（新描述 5 路线 + `--route` / `--arch` / `--vuln` 均为下拉 + 可见自定义输入框）、命令面板「当前 2.1.0-beta5 · 最新 2.1.0-beta4.1」、插件面板 `ctfkit-2.1.0-beta5-*.zip`；真实输入 arm64 Image + rootfs.ext4 + `kaslr=off` 合成夹具（`screenshots_v2.1.0-beta5_accept\kernel_fixture_beta5`）与自定义题型 `kernel_qemu` 生成 Plan **5/5 步完成、30 项事实（725ms）**，工作区写出 `run.sh`（644 B）/`run.ps1`（635 B）/`kernel.gdb`（366 B）/`launch.json`（2589 B）/`exp.c`（4635 B）/`Makefile`（182 B）/`notes.md`（3221 B）；事实含 `kernel.route=modprobe_path`、`kernel.route_reason=自动选择 modprobe_path（评分 85，状态 unknown）...`，`exp.c` banner 含 `arch=arm64 vuln=unknown kaslr=off` 与 `route_reason`，`notes.md` 含「路线对比」表（modprobe_path ✅ 85 / core_pattern 72 / cred_overwrite 66 / commit_creds 55 阻塞 / ret2usr 不可行）与 9 个真实工具引用；`launch.json arch=arm64`、`args[0]=qemu-system-aarch64.exe`、`disk=rootfs.ext4`。
- **安装版脚本直接验证（`installed_cli_checks.txt`）**：`kernel_triage` → arm64_Image / ext_image / kaslr=False；`kernel_qemu_launch` dry-run → ok / arm64 / `qemu-system-aarch64.exe` / rootfs.ext4；`kernel_exp_template`：UAF+amd64 全保护 → `cred_overwrite` 97（`modprobe_path` unknown 90、`core_pattern` yes 90、`commit_creds` yes 84、`ret2usr` no 0），栈溢出+amd64 全保护 → `commit_creds` 92，arm64 unknown → `modprobe_path` 85（`ret2usr` no「非 x86 架构（arm64）」），arm64 显式 `ret2usr` → 保留显式路线但推荐 `modprobe_path` 并给出阻塞原因，STATIC_USERMODEHELPER=on + arb-write → `core_pattern` 95；各路线 `exp.c` 均含 `route_reason`、notes 含路线对比与工具引用；假 QEMU `--run` → exit 1、`ok=false`、`run.status=failed`、`panic_detected=true`；`time_engine.preview_slots` 输出 `flag｛l4b_union_1s_e4s·｝` 不含原始 `flag{`；安装版 manifest `2.1.0-beta5 / 363 工具 / 14 包`。
- **卸载验收**：静默卸载 exit 0，`C:\Program Files\CTFkit 2.0` 已移除，ARP 仅保留 `CTFkit 1.13.4`；报告/截图/日志见 `screenshots_v2.1.0-beta5_accept\REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta5` tag，GitHub Release 预发布（次版本 minor，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2.1.0-beta4.1 补丁版预发布 — beta4 自动巡检 7 个问题修复（patch）

### 修复清单

- **自定义架构 → QEMU 二进制**：`v2/tools/kernel/33_kernel_qemu/kernel_common.py` 的 `qemu_binary_name` 改为通用映射（`amd64/x86_64/x64 → qemu-system-x86_64`、`i386/x86/i686 → qemu-system-i386`、`arm64/aarch64 → qemu-system-aarch64`、其它合法自定义架构 → `qemu-system-<arch>`，Windows 加 `.exe`，非法字符回退 `x86_64`）；`kernel_qemu_env` 归一化 arch 别名、自定义 arch 也探测并写入 `binaries[arch]`、未安装提示使用实际 QEMU 名；`kernel_qemu_launch` 对 `riscv64/riscv32` 追加 `-machine virt`（有显式 `--cpu` 时追加 `-cpu`）。
- **cpio 绝对路径拒绝**：`safe_rel_path` 对开头 `/`、`\`（替换后 `/`）及 Windows 盘符路径（`C:/...`）返回 `None`，不再静默去根后解包；`kernel_rootfs_scan --out` 计入 `skipped_unsafe`，不生成 `etc/evil`、`C:/evil`。
- **`kaslr=off` 解析**：`kernel_triage._apply_cmdline` 改显式集合：`nokaslr/kaslr=0/kaslr=off/kaslr=false/kaslr=no` 置 `False`；`kaslr/kaslr=on/kaslr=1/kaslr=true/kaslr=yes` 置 `True`；cmdline 正确覆盖 config。
- **嵌套目录与脚本相对路径**：`kernel_qemu_launch._discover_files` 对目录递归收集（最多 4 层 / 300 文件，跳过 `.git/.ctfkit/node_modules/__pycache__`），与 `kernel_triage` 递归识别对齐；脚本中相对 `-kernel`/`-initrd` 优先相对脚本所在目录解析，找不到再回退题目根目录；输出 JSON 补 `script` 字段。
- **GDB `symbol-file` 路径**：`kernel.gdb` 中 `symbol-file` 使用正斜杠并加双引号（转义内部引号），含空格路径不再被拆分。
- **`--run` 失败状态**：panic / 非零退出 / 未检测到 boot / 超时未 boot → `ok=false`、exit 1、准确 `error` 与 hints；保留 timeout+boot 正常、exit 0+boot 正常语义。
- **Rust Plan ext rootfs 与 arm64**：`v2/core/src/plan_rev_pwn.rs::stage_kernel_qemu` 对 `ext_image` 跳过 cpio `kernel_rootfs_scan` 并写 notes（Done 消息说明 `-drive` 挂载）；`kernel_exp_template` 的 `--arch` 传 triage 真实 arch（空才回退 `amd64`），arm64 Image 生成 `exp.c` banner 为 `arch=arm64`。

### 测试补充

- `v2/tests/test_beta4_kernel_tools.py` 6 → **12**：新增 `test_kernel_triage_kaslr_off_not_overridden`、`test_rootfs_scan_rejects_absolute_cpio_members`、`test_custom_arch_maps_to_qemu_system_binary`、`test_qemu_launch_nested_kernel_directory`、`test_qemu_launch_gdb_symbol_path_with_spaces`、`test_qemu_launch_run_failure_sets_ok_false`。
- `v2/core/tests/invariants.rs` 31 → **32**：新增 `plan_engine_kernel_qemu_ext_rootfs_and_arm64_end_to_end`（ext rootfs 跳过 cpio 扫描/无 failed 节点/`-drive`/Done 说明；arm64 Image → `launch.json arch=arm64`、`qemu-system-aarch64`、`exp.c arch=arm64`）。

### 验证、打包与真机验收

- **自动化验证（Windows 本机，2027-01-01）**：Python `test_beta4_kernel_tools.py` **12 passed** + beta3 12 + 7 passed（共 **31 passed**）；Rust **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**（invariants 123.00s）；前端 **74 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；真题回归 **30/30 PASS（73.97s）**；`ctfkit-core version` → `2.1.0-beta4.1`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-beta4.1 OK`。
- **Manifest/发布件**：`manifest.v2.json` **363 工具 / 115 契约 / 14 包 / `2.1.0-beta4.1`**，SHA-256 `229164c5e23c32e4a244a1ad3301bbf4328cf2e041c88d43da17f4e5a80da46c`；`releases_v2.1.0-beta4.1/CTFkit-2.1.0-beta4.1-x64.msi` 9,014,988 B / SHA-256 `3008a1aa52f6b7eb3e9895eccb263fd30dbdedb5155004ba48597abe23ca62c9` + 14 zip（总 2,778,410 B，SHA-256 与 manifest 0 不匹配）+ `SHA256SUMS.txt`（15 行）。
- **Windows 真机验收（PC-20261228QECA）**：静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{4734FE86-B6F6-4206-906D-0954384DCFE1}`），exe FileVersion/ProductVersion `2.1.0-beta4.1`，安装目录 manifest 与 6 个内核脚本 SHA-256 与仓库一致；安装版 GUI 首页、手动做题 **363 工具**、`kernel_qemu_launch` 详情（`--arch` 下拉 + 可见自定义输入框）、命令面板「当前 2.1.0-beta4.1 · 最新 2.1.0-beta4」、插件面板 `ctfkit-2.1.0-beta4.1-*.zip`；真实输入 arm64 Image + rootfs.ext4 + `kaslr=off` 合成夹具与自定义题型 `kernel_qemu` 生成 Plan **5/5 步完成、29 项事实（878ms）**，消息确认「rootfs 是 ext 磁盘镜像：跳过 cpio 解包（QEMU 将用 -drive 挂载）」，工作区实测写出 `run.sh`（650 B）/`run.ps1`（641 B）/`kernel.gdb`（369 B）/`launch.json`（2617 B）/`exp.c`（2368 B）/`Makefile`（182 B）/`notes.md`（1105 B），`launch.json arch=arm64`、`args[0]=qemu-system-aarch64.exe`、`disk=rootfs.ext4`，`exp.c` banner `arch=arm64 kaslr=off`；安装版脚本直接验证 `kernel_triage` 输出 `arch=arm64/kaslr=false/ext_image`、`launch` 输出 `arch=arm64/qemu-system-aarch64.exe`、假 QEMU panic 时 `--run` exit 1 且 `ok=false/error` 含 panic；静默卸载 exit 0，保留 `CTFkit 1.13.4`；报告/截图/日志 `screenshots_v2.1.0-beta4.1_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta4.1` tag，GitHub Release 预发布（补丁版 patch，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2.1.0-beta4 次版本预发布 — 内核 QEMU 编排 + 整合（D 收尾包，minor）

### 内核 QEMU 工具链（`v2/tools/kernel/33_kernel_qemu/`）

- **`kernel_common.py`**：共用库（flag 提取、gzip/bzip2/xz 解压、newc cpio 解析、内核镜像与 rootfs 魔数识别、QEMU 查找与版本读取）；`kernel_rootfs_scan --out` 安全解析并拒绝 `../`/绝对路径越界，符号链接不落盘。
- **`kernel_triage`（`kernel_triage.py`）**：输入题目目录或单文件，输出 `kind`（kernel_bundle/kernel_image/module/unknown）、`kernel{image,image_name,version,arch,kind}`、`rootfs{path,name,format,compression}`、`assets{images,rootfs,modules,configs,scripts,sources}`、`protections{kaslr,smep,smap,kpti,stack_canary,kallsyms,static_usermodehelper,slab_freelist_random,hardened_usercopy}`、`cmdline`、`script_hints`、`recommended_tools`、`flags`、`summary`、`hints`；不执行目标、不联网。
- **`kernel_rootfs_scan`**：解析 newc cpio（自动解 gzip/bzip2/xz），输出 `entries`、`init_files`、`suid_files`、`interesting_files`、`flags`、`extracted`、`summary`；可安全解包常规文件到 `--out`。
- **`kernel_qemu_env`**：探测 `qemu-system-x86_64` / `qemu-system-i386` / `qemu-system-aarch64`，输出 `available`、`qemu_binary`、`qemu_version`、`binaries`、`accel{recommended,kvm_available,note}`；不启动虚拟机。
- **`kernel_qemu_launch`**：自动发现内核镜像与 rootfs（cpio/压缩 cpio/ext 磁盘走 `-drive ...if=virtio`），可继承同目录 `run.sh` 的 `-kernel/-initrd/-append`；`--protections full|off|debug|no-kaslr,no-smep,...` 组合（x86 CPU 默认 `kvm64,+smep,+smap`，关闭项从 CPU 标志省略）；默认 dry-run 生成 `run.sh` / `run.ps1` / `launch.json` / `kernel.gdb` 到 `--out-dir`（Plan 默认 `scripts/qemu`），`--run` 才子进程启动并检测 boot/panic/flag；`--qemu` 可显式指定可执行文件；未找到 QEMU 时 dry-run 仍 `ok`，`--run` 返回 exit 2 仍保留脚本。
- **`kernel_exp_template`**：路线 `auto|modprobe_path|core_pattern|commit_creds|ret2usr`；`auto` 规则：SMEP/SMAP 均关闭 → `ret2usr`，`STATIC_USERMODEHELPER=on` → `core_pattern`，否则 `modprobe_path`；生成 `exp.c`（可编译脚手架 + TODO）、`Makefile`、`notes.md` 到 `--out-dir`（Plan 默认 `scripts/kernel_exp`）。
- **Python 测试**：`v2/tests/test_beta4_kernel_tools.py` 6 个测试全部通过（现场合成 bzImage/rootfs/ko/config/run.sh、cpio 路径穿越安全、ext rootfs、保护组合、debug `-s -S`、`.bat` 假 QEMU 的 `--run` 输出检测、4 条模板路线与 auto 选择）。

### Plan 引擎、manifest 与前端

- **Rust `plan.rs`**：`CHAIN_METAS` 24 → 25，新增 `kernel_qemu`（family `pwn`，probe `kernel_triage`，base 0.70，cost 3.5；关键词含 kernel/内核/qemu/bzImage/vmlinux/rootfs/initramfs/cpio/vmlinuz/.ko/内核模块/驱动/内核提权）；`normalize_chain_hint` 增中英文别名；`LOCAL_FILE_EXTS` 增 `.ko/.cpio/.vmlinuz/.ext4`，`looks_like_file_path` 接受文件或目录；文件模式 `kernel_qemu` 关键词 +0.34、扩展名 +0.12，`plan_probe_evidence` 增加内核分支与证据；本地文件校验对 `kernel_qemu` 放行目录；dispatch 接 `stage_kernel_qemu`；`plan_exhausted_decision` 补 `pwn_triage` 备选。
- **Rust `plan_rev_pwn.rs`**：新增 `stage_kernel_qemu`：复用探测阶段 `kernel_triage` JSON（无则补跑，flags 先命中即 `FlagFound`）→ 写 `kernel.kind/version/arch/image/rootfs/rootfs_format/kaslr/smep/smap/kpti/static_umh/recommended_tools` → 有 rootfs 时 `kernel_rootfs_scan`（`out=scripts/kernel_rootfs`，命中 flag 立即 `FlagFound`，写 `kernel.rootfs_init/rootfs_entries/rootfs_extracted/rootfs_summary`）→ `kernel_qemu_env` → `kernel_qemu_launch`（`out-dir=scripts/qemu`，按 triage 关闭项组合 `protections`，写 `kernel.qemu_script/qemu_gdb/qemu_cmdline/qemu_command/qemu_arch/qemu_available/qemu_summary`，未找到内核镜像记 `kernel.qemu_error` 继续）→ `kernel_exp_template`（`out-dir=scripts/kernel_exp`、`route=auto` 及保护开关，写 `kernel.route/exp_path/exp_summary`）→ `kernel.followups`；完成消息汇总内核版本、rootfs、执行工具链、生成的 run.sh 与 exp.c 路线。
- **Manifest/打包**：`build_manifest_v2.py` `VERSION=2.1.0-beta4`、资产名切 `ctfkit-2.1.0-beta4-*`，新增 5 个 `kernel` 分类工具（kit `kernel-qemu-kit`，全部 select 参数 `allow_custom=true` 带 options）与 5 个 pwn 方向契约（358 → 363 工具 / 110 → 115 契约）；`build_release_packages.py` 的 pwn 包路径加入 `v2/tools/kernel`，全量离线包自动包含；14 包 SHA-256 全回填并实测一致（总 2,776,246 B）。
- **前端**：`types.ts` 增加 `kernel_qemu`；`logic.ts` `FILE_CHAINS` 9 → 10 条、题型选项 24 → 25、期望事实、`isLocalFilePlanType` 与本地文件扩展（`.ko/.cpio/.vmlinuz/.ext4`）；`mock.ts` `buildMockLocalPlan` 增加 `useKernel` 分支（关键词/扩展识别，5 工具 Mock 动作，按 SMEP/SMAP/core_pattern/commit_creds 选路线，生成 `scripts/qemu/run.sh` 与 `scripts/kernel_exp/exp.c` 产物，状态 `done`）；`rev-pwn.test.ts`/`logic.test.ts` 更新计数并新增内核测试。
- **版本统一**：`v2/core/Cargo.toml`/`Cargo.lock`/`lib.rs`、`v2/app/src-tauri/Cargo.toml`/`Cargo.lock`/`tauri.conf.json`、`v2/app/package.json`/`package-lock.json`、`mock.ts`、`TopBar.svelte`、`environment.test.ts`、`layout.test.ts` 统一 `2.1.0-beta4`（WiX `bundle.windows.wix.version` 保持数字 `2.1.0`）。
- **自动化验证（Windows 本机，2027-01-01）**：Python `test_beta4_kernel_tools.py` **6 passed** + beta3 回归 12 + 7 passed（共 25）；Rust **51 lib + 1 CLI + 31 invariants = 83 passed / 0 failed**（新增 `plan_engine_kernel_qemu_triage_rootfs_launch_template_end_to_end`，含 rootfs 带 flag 的 `FlagFound` 断言；manifest 断言 363 工具/`2.1.0-beta4`/beta4 契约/select allow_custom）；前端 **74 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；真题回归 **30/30 PASS（59.19s）**；`ctfkit-core version` → `2.1.0-beta4`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-beta4 OK`。
- **Manifest/发布件**：`manifest.v2.json` **363 工具 / 115 契约 / 14 包 / `2.1.0-beta4`**，SHA-256 `87a1b1b38724eb89e6eba6436fe08a23775fa31beda215d9ded6890be228bdb0`；`releases_2.1.0-beta4/CTFkit-2.1.0-beta4-x64.msi` 9,014,988 B / SHA-256 `7af29824f9ae141910b38e80930dae31a6fb14a31270b9c8c744f6d039ce9d39` + 14 zip + `SHA256SUMS.txt`（15 行）；pwn 包与离线全量包确认包含 `v2/tools/kernel/33_kernel_qemu` 全部 6 个脚本。
- **Windows 真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{1664A1BB-0FD9-4032-B976-1C60DB69CA80}`），exe FileVersion/ProductVersion `2.1.0-beta4`，安装目录 manifest SHA-256 与仓库一致；安装版 GUI：首页、手动做题 363 工具、`kernel_triage` 详情（`内核题静态分诊`，等价命令行 `python scripts/v2/tools/kernel/33_kernel_qemu/kernel_triage.py --max-mb 64 --json`）、插件面板 beta4 资产与 Pwn 包描述「栈/堆/格式化串/ROP + 内核 QEMU 编排（triage/rootfs/launch/template）」、命令面板显示当前 `2.1.0-beta4`；真实输入内核题目录（合成 bzImage + rootfs.cpio.gz + vuln.ko + kernel.config + run.sh）与自定义题型 `kernel_qemu` 生成 Plan：6/6 步完成、33 项事实，消息显示 5 工具链全部执行、生成 `scripts/qemu/run.sh`（本机未检测到 QEMU）与 `scripts/kernel_exp/exp.c`（路线 `modprobe_path`），临时工作区实测写出 `run.sh`（616 B）/`run.ps1`（596 B）/`kernel.gdb`（360 B）/`launch.json`（2490 B）与 `exp.c`（2349 B）；静默卸载 exit 0，安装目录与 CTFkit 2.0 ARP 移除，保留 `CTFkit 1.13.4`。报告/截图/日志：`screenshots_v2.1.0-beta4_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta4` tag，发布 GitHub 预发布（次版本 minor，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2.1.0-beta3 次版本预发布 — Reverse 深度 + Pwn 堆（D 前半包，minor）

### Reverse 深度（`v2/tools/reverse/19_deep/`）

- **`rev_deep_triage`（`deep_triage.py`）**：标准库离线静态分诊，不执行目标；按魔数/结构/字符串识别 ELF/PE/Mach-O、APK/Flutter、Godot PCK、Unity/IL2CPP、.NET、PyInstaller、WASM、JAR/DEX/PYC/ZIP/归档/脚本等载体；输出 `primary {id,family,label,confidence,evidence,recommended_tools}`、`carriers`、`recommended_tools`、`flags`、`notes`/`hint`；原生 ELF/PE/Mach-O 自动追加 `rev_ghidra_headless`；`--json`、`--max-mb`，退出码 0/2。
- **`rev_godot_pck`**：识别 `GDPC` PCK 头与版本，解析目录表与路径/偏移/大小，支持 `--extract` 导出与 flag 扫描（`--json`）。
- **`rev_unity_meta`**：识别 Unity / IL2CPP `global-metadata.dat` 魔数与版本，扫描 UTF-8/UTF-16LE 可打印串（flag/类型/符号线索），支持 `--json`。
- **`rev_dotnet_meta`**：解析 PE CLI/元数据 `BSJB` 头、流表与 `#US` 用户串，汇总版本/流/可疑类型与 flag；`--json`。
- **`rev_pyinstaller_scan`**：扫描 PyInstaller `MEI
` cookie、CArchive TOC 条目、PYZ/EXE/PKG 线索与入口脚本名；`--json`。
- **`rev_flutter_scan`**：在 APK（ZIP）内定位 `libflutter.so` / `libapp.so`、Flutter 资产与 AOT snapshot / kernel_blob 线索并扫描 flag；`--json`。
- **`rev_ghidra_headless`**：查找本机 Ghidra（`GHIDRA_HOME`/`PATH` 等），以 `analyzeHeadless` 调用 `ghidra_scripts/DumpDecomp.java` 批量导出反编译/函数统计，返回 `ghidra_available`/`functions_count`/`export_path`，环境缺失给出安装提示；工具本身不联网、不执行目标；执行失败退出 1，参数/目标错误退出 2。

### Pwn 堆（`v2/tools/pwn/82_pwn_heap/`）

- **`pwn_heap_triage`（`heap_triage.py`）**：复用 `scripts/pwn/elf_checksec.py` 读取架构/位数/保护；解析 ELF 动态符号得到 `heap_imports`（malloc/free/calloc/realloc 等）、`io_imports`、`out_imports`、`danger_imports`；按菜单串推断 `add/edit/free/show` 操作；对 `tcache_poison/uaf/fastbin_dup/unsorted_leak/largebin_attack/house_of_force/fsop` 候选评分排序，输出首选 `primitive` 与 `recommended_techniques`；`--libc` 文件优先从 banner/符号精确解析 glibc 版本，否则以 ELF 所需最高 `GLIBC_2.xx` 作为下限（`2.xx(min)`，实际远端 libc 需以题目为准并已在 notes 提示）；输出 `libc.features`（`tcache/tcache_key/hooks_available/safe_linking`）。
- **`pwn_heap_planner`**：`plan(technique, libc_version, safe_linking, ops, target, arch)`；`auto` 按 ops 与 glibc 特性选择路线（无 edit + show 倾向 `unsorted_leak`；有 edit 倾向 `tcache_poison`；hooks 不可用且可 show 时备选 `fsop`）；自动目标：`unsorted_leak → libc_leak`，`fsop` 或 hooks 不可用 `→ stdout`，其余 `→ __free_hook`；输出分步 `steps/order/title/detail`、`pitfalls`、`summary`。
- **`pwn_safe_link_calc`**：`encode = target ^ (addr >> 12)`、`decode = value ^ (addr >> 12)`，`--safe-linking on/off`，`--bits 32/64`；缺参/非法值/非法开关报错退出 2。
- **`pwn_heap_template`**：渲染可 `compile()` 通过、可直接 `python scripts/exp.py` 的 pwntools 骨架；含 `context.arch`、`HOST/PORT`、`SAFE_LINKING/HOOKS_AVAILABLE`（如 2.31 为 `False/True`，2.35 为 `True/False`）、`start/sl/sla/menu/encode_fd/decode_fd/leak_libc_base/u64le` 与各技术 TODO 分支。

### Plan 引擎、manifest 与前端

- **Rust `plan.rs`**：`CHAIN_METAS` 22 → 24，新增 `reverse_deep`（base 0.68，family reverse，probe `rev_deep_triage`）与 `pwn_heap`（base 0.66，family pwn，probe `pwn_heap_triage`）；`normalize_chain_hint` 增中英文别名；文件模式 heap 强关键词 +0.30 置信度并补信号；显式 pwn 家族 retain 增 `pwn_heap`；`plan_probe_evidence` 新增两条链的探测评分与证据（reverse_deep 含主载体/置信度/载体/推荐工具/flag 数；pwn_heap 含 primitive/glibc/op_summary/候选技术）；执行分发 `stage_reverse_chain` / `stage_pwn_heap`。
- **Rust `plan_rev_pwn.rs`**：`stage_reverse_deep` 复用/补跑 `rev_deep_triage`，直接识别 `flags` 或按白名单（载体工具/`rev_ghidra_headless`/`rev_apk_info`/`secret_scan`/`strings_scan`/`elf_parse`/...）截断最多 5 个执行，`rev_ghidra_headless` 解析可用性与函数数写入 facts；`stage_pwn_heap` 写入 `pwn.arch/bits/primitive/technique/ops/libc/safe_linking/hooks/host/port/...`，依次调用规划器与模板并写 `scripts/exp.py`、登记产物、刷新事实（`pwn.heap_target`/`pwn.heap_plan_summary`/`pwn.exp_path` 等）。
- **Rust `manifest.rs`**：`ArgDef.allow_custom` 以 `#[serde(rename = "allowCustom", alias = "allow_custom")]` 读取前端 manifest 字段，修复 select 参数自定义输入框标记在后端被反序列化为 `false` 的问题；`invariants.rs` 对全部 beta3 select 参数断言 `allow_custom == true` 且含预设选项。
- **Manifest/打包**：`build_manifest_v2.py` `VERSION=2.1.0-beta3`、PACKAGES 资产名全切 `ctfkit-2.1.0-beta3-*`，新增 11 个 beta3 工具及契约（Reverse 7 个 → `rev.flags`/`rev.family`/`rev.deep_triage` 契约；Pwn 堆 4 个 → `pwn.heap_primitive/ops/libc/candidates/safe_linking/hooks/target/plan_summary` 等）；`build_release_packages.py` pwn 包加入 `v2/tools/pwn`、reverse 包加入 `v2/tools/reverse`，全量离线包自动包含全部新增工具与 `DumpDecomp.java`。
- **前端**：`types.ts` `WebChain` 增 `reverse_deep`/`pwn_heap`；`logic.ts` `FILE_CHAINS` 7 → 9 条、题型选项 22 → 24（两个新题型带中文说明、步骤与本地文件提示）、`expectedFactsForChain` 与 `isLocalFilePlanType` 同步；`mock.ts` `buildMockLocalPlan` 增 Reverse 深度（按 `.pck`/`.apk`/dotnet/unity/pyinstaller 映射载体工具与 mock flag）与 Pwn 堆（按关键词选技术、按 glibc 2.24–2.39 推断 safe-linking/hooks、目标与 `scripts/exp.py` 产物，状态 `done`）完整分支；`rev-pwn.test.ts`/`logic.test.ts` 更新计数并新增 2 个测试（73 passed）。

### 版本、测试与真机验收

- **版本统一**：`v2/core/Cargo.toml`/`Cargo.lock`/`lib.rs`（`VERSION`）、`v2/app/src-tauri/Cargo.toml`/`Cargo.lock`/`tauri.conf.json`、`v2/app/package.json`/`package-lock.json`、`mock.ts`、`TopBar.svelte`、`environment.test.ts`、`layout.test.ts` 全统一 `2.1.0-beta3`（WiX `bundle.windows.wix.version` 保持数字 `2.1.0`）。
- **自动化验证（Windows 本机，2027-01-01）**：Python `test_beta3_reverse_tools.py` **12 passed**、`test_beta3_pwn_heap_tools.py` **7 passed**（共 19）；Rust 全量 **51 lib + 1 CLI + 30 invariants = 82 passed / 0 failed**（含新增 `plan_engine_reverse_deep_godot_pck_followups_and_flutter_flag`、`plan_engine_pwn_heap_triage_planner_template_end_to_end`、`plan_engine_pwn_heap_glibc_235_stdout_and_fsop_template`）；前端 **73 passed（9 files）**、`svelte-check` **0 errors / 27 warnings**、`vite build` 成功；真题回归 **30/30 PASS（46.00s）**；`ctfkit-core version` → `2.1.0-beta3`，`manifest-check` → `schema=2 tools=358 packages=14 version=2.1.0-beta3 OK`。
- **Manifest/发布件**：`manifest.v2.json` **358 工具 / 110 契约 / 14 包 / `2.1.0-beta3`**，SHA-256 `5a104cd0e031823d3b846c027ad40fc9179502e4f2d95b44889fed62378f6bc5`（14 包 SHA-256 全回填、实测一致，总 2,717,780 B）；`releases_v2.1.0-beta3/CTFkit-2.1.0-beta3-x64.msi` 8,964,883 B / SHA-256 `53f3582424f5a38f2710cc30fc62e6b1c346610b096237f746f2d4e3a3fed808` + 14 zip + `SHA256SUMS.txt`（15 行）。
- **Windows 真机验收（PC-20261228QECA）**：静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{DAB85F7F-0CEE-49C1-84F2-A0B480D25866}`），exe FileVersion/ProductVersion `2.1.0-beta3`；安装目录 manifest 与仓库字节一致（SHA-256 `5a104cd0…6bc5`），`manifest-check` OK；安装版 GUI 实拍：首页（`CTFkit 2.0` / `Plan` 工作台）、手动做题「358 工具」、搜索并选中新工具 `pwn_heap_triage`（Pwn 堆题静态分诊，等价命令行 `python scripts/v2/tools/pwn/82_pwn_heap/heap_triage.py --json`）与 `rev_deep_triage`（Reverse 深度分诊（多载体），等价命令行含 `--max-mb 64 --json`）；真实输入本地堆 ELF 与题型 `pwn_heap` 点击生成 Plan，4/4 步完成：`Pwn 堆利用 Plan 完成：推荐 tcache_poison → 目标 __free_hook（glibc 2.31(min)，safe-linking=False）…已生成 scripts/exp.py 骨架`，事实 24 项含 `pwn.exp_path=scripts/exp.py`、`pwn.exp_style=tcache_poison`；静默卸载 exit 0，安装目录与 CTFkit 2.0 ARP 移除，保留 `CTFkit 1.13.4`。报告/截图/日志：项目目录 `screenshots_v2.1.0-beta3_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta3` tag，发布 GitHub 预发布（次版本 minor，16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2.1.0-beta2.1 补丁版预发布 — beta2 环境/更新面板打磨（patch）

按「累计修满 3 个 bug 再统一升 patch 并发布」修复 4 个真实问题（累计 4 个，统一升 `2.1.0-beta2.1`）：

- **Bug 1 · 核心 Python 依赖未计入必需项**：`v2/core/src/envprobe.rs` 将核心 Python 包 `required` 改为 `true`；缺核心依赖时 `summary.required_missing` / `all_required_ok` 正确反映，TopBar 环境徽标与摘要「缺失必需项 N」同步提示；`EnvironmentPanel.svelte` 徽标优先按 `required + python` 显示「核心 · 未安装」（未装 Python 且 `install_command` 为空时不再显示成「可选」）；`mock.ts` 与 `environment.test.ts` 同步。
- **Bug 2 · 核心依赖补齐数量误算可选包**：`EnvironmentPanel.svelte` 改为基于 `items` 统计 `category='python' && required && !found` 的 `corePythonMissing`，聚合 `pip` 命令与「Python 核心依赖待补齐 N 项」严格一致；Mock 4 个 Python 缺项中核心 2 个 / 可选 2 个，测试断言标题为 `2 项` 且命令为 `python -m pip install pwntools capstone`。
- **Bug 3 · 环境摘要重复系统名与原始 UTC 时间**：`EnvironmentPanel.svelte` 增加 `osSummary` 去重（Windows 显示 `Windows 10.0.26200.6584`，macOS / Linux 同理）与 `fmtIsoTime` 本地时间格式化（`探测时间 2027-01-01 13:53`）。
- **Bug 4 · 更新徽标遮挡环境缺项徽标 + 双徽标挤压顶栏**：`TopBar.svelte` 将更新徽标与环境徽标从互斥分支改为独立显示，并用 `dual-status` 类标记双徽标状态；`app.css` 在 ≤1280px 收紧顶栏间距/视图导航、≤1365px 双徽标时收起信息密度文字，品牌与 6 个视图导航完整显示；`environment.test.ts` 断言双徽标并存与 `.topbar.dual-status`。
- **版本与校验**：14 个版本号文件统一 `2.1.0-beta2.1`（WiX `bundle.windows.wix.version` 保持数字 `2.1.0`）；`update.rs` 补 `beta2 < beta2.1 < beta3` 与预发布判定测试。
- **验证**：Rust 全量 **51 lib + 1 CLI + 27 invariants = 79 passed / 0 failed**（invariants 177.87s）；前端 **71 passed（9 files）**、`svelte-check` 0 errors / 27 warnings；`manifest.v2.json` **347 工具 / 99 契约 / 14 包 / `2.1.0-beta2.1`**，SHA-256 `5ad33e3c895ec4129cddfca3769090d9608587dd84ef5ee0b9ea64a9bc5862c9`，14 包 SHA-256 全部回填（总 2,608,341 B）。
- **打包与真机验收（PC-20261228QECA）**：`releases_v2.1.0-beta2.1/CTFkit-2.1.0-beta2.1-x64.msi`（8,884,880 B，SHA-256 `aa17a431cedcca693a09145d483f949b3700af276996a78310e4f95df4f373fc`）+ 14 zip + `SHA256SUMS.txt`（15 行，校验 0 失败）。静默安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{D571C3FA-22F5-42BD-8D53-A4EF86552E49}`），exe FileVersion/ProductVersion `2.1.0-beta2.1`，安装目录 manifest 与仓库 SHA-256 一致，`manifest-check` → `schema=2 tools=347 packages=14 version=2.1.0-beta2.1 OK`；GUI 实测环境页显示「缺失必需项 3」、`Windows 10.0.26200.6584` 无重复前缀、本地探测时间、「Python 核心依赖待补齐 3 项」与三行 pip 命令一致、三个核心缺项仍标「核心 · 未安装」；注入模拟新版缓存后 TopBar 同时显示更新「新」徽标与环境缺项「3」徽标，品牌 `CTFkit` 与 6 个视图导航完整，点击更新徽标可直达环境与更新页；静默卸载 exit 0，保留 `CTFkit 1.13.4` 不动。报告/截图/日志见 `screenshots_v2.1.0-beta2.1_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta2.1` tag，发布 GitHub 预发布（补丁版 patch；16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2.1.0-beta2 次版本预发布 — 环境探测与更新（C）

### C 环境探测与更新

- **C1 Rust `v2/core/src/envprobe.rs`**：只读探测不安装、不提权；运行环境 Python / Node.js / curl，CTF 工具链 GCC / G++ / GDB / objdump / make / Java / Git（Unix 另含 readelf），以及 10 个 Python 依赖（z3-solver / sympy / pwntools / capstone / pycryptodome 为核心，numpy / onnxruntime / openvino / openvino-genai / tokenizers 为可选加速）；Python 依赖通过一次子进程 `importlib.util.find_spec` + `importlib.metadata.version` 批量探测，不实际 import 重型包。缺失项按平台给安装命令（Windows winget：Python 3.12 / NodeJS LTS / cURL / WinLibs UCRT / Temurin 21 JDK / Git；macOS brew / xcode-select；Linux apt / build-essential），核心 Python 包缺失聚合为 `python -m pip install ...`，可选加速包仅给组合提示。Windows 版本用 `cmd /U /C ver` UTF-16LE 解码（兼容中英文系统），二进制路径不再被版本行 120 字符截断。5 个单测。
- **C2 Rust `v2/core/src/update.rs`**：SemVer 解析与比较（支持 `beta2 < beta10 < rc1 < 2.1.0`，`v` 前缀与 build 元数据）；`evaluate_releases` 过滤 draft 与通道（预发布 / 仅正式版），挑选 x64 且 `ctfkit` 前缀优先的 `.msi` 资产并读取 GitHub asset `digest`，同时记录 API 资产端点 `api_url`；`validate_update_asset_url` 要求 https 且 host 为 `github.com` / `api.github.com`（仅 `/repos/.../releases/assets/...`）/ `objects.githubusercontent.com` / `*.githubusercontent.com`；`sanitize_asset_name` 只允许单层安全字符 `.msi` 文件名；`check_for_update` 默认 6 小时缓存（原子写 `update-cache.json`，失败回退旧缓存并标错误）；`download_update` / `finalize_download` 优先用 API 资产端点（`packages::http_download_with_accept` 附带 `Accept: application/octet-stream`，避免浏览器直链超时），通过系统 curl 下载到独立 `.partial` 临时文件并校验 SHA-256，不匹配或校验格式无效都会清理临时文件，成功才原子重命名；6 个单测 + 真实 GitHub 资产下载冒烟（下载/复用/错误摘要清理）。
- **CLI**：`ctfkit-core env` 输出完整环境 JSON；`ctfkit-core update-check [--include-prerelease|--stable] [--force] [--json]` 按当前版本通道检查更新。
- **C3 Tauri 命令**：`AppState` 增加 `update_cache`（`CTFKIT_UPDATE_CACHE` → app_local_data_dir/update-cache.json → repo/v2/.update-cache.json）与 `download_dir`（`CTFKIT_DOWNLOAD_DIR` → app download_dir → repo/downloads）；注册 `env_probe`（spawn_blocking 只读探测）、`update_check`、`update_download`、`reveal_update_file`（校验目标规范化路径位于下载目录内，Windows 打开所在文件夹、macOS `open -R`、Linux `xdg-open`）。
- **C3 前端**：`types.ts` 增加 `EnvItem / EnvCategory / EnvSummary / EnvReport / UpdateAsset / ReleaseInfo / UpdateCheck / UpdateDownload`；`store.svelte.ts` 增加 `SettingsTab='environment'`、`ctfkit.updatePrerelease` 偏好、环境/更新状态与方法（启动后台探测与检查、`refreshEnv`、`checkUpdate`、`setUpdateChannel`、`downloadUpdate`、`revealUpdateFile`、`copyText` 带 `execCommand` 回退、`openSettingsTab`）；新增 `EnvironmentPanel.svelte` 作为设置第 6 页签「环境与更新」，`SettingsDialog.svelte` 导航增加入口，`TopBar.svelte` 增加更新「新」徽标与环境缺失徽标（点击直达环境与更新），`CommandPalette.svelte` 增加打开 环境与更新 / 检查应用更新 / 重新探测本机环境 3 条命令，`app.css` 增加徽标与状态按钮样式；`mock.ts` 增加 20 项环境报告（运行环境 3/3、工具链 2/7、Python 依赖 6/10，缺失 9 项含安装命令）与更新检查/下载/定位模拟。
- **前端测试**：新增 `environment.test.ts` 4 个测试（启动后台探测；设置页 6 页签/环境分类摘要/Python 补齐命令/逐项与分组复制去重/重新探测 toast；发现新版本→发布页/下载校验/打开文件夹/切通道清理并持久化；TopBar 更新与环境徽标、命令面板 3 条命令执行）；全量 `vitest` **71 passed（9 files）**、`svelte-check` **0 errors / 27 warnings**、`npm run build` 成功。
- **时间盲注稳健性**：`scripts/web/05_time/time_engine.py` 将小睡眠标志重命名 `small_sleep = sleep_secs < 0.5`，小睡眠仍强制 `workers=1`，`ask()` 先取 3 次中位数，若 3 次落在阈值两侧则补 2 次取 5 次中位数；`invariants.rs` 的 `sqli_time` 参数改为 `seconds=0.6, repeat=1` 走并发快路径（减少 Windows 调度毛刺导致的单比特翻转与测试耗时），`time_calibrate` 探测与阈值逻辑不变。

### 版本、打包与验证

- **版本统一**：`v2/core/Cargo.toml` / `Cargo.lock` / `lib.rs`、`v2/app/src-tauri/Cargo.toml` / `Cargo.lock` / `tauri.conf.json`、`v2/app/package.json` / `package-lock.json`、`mock.ts`、`TopBar.svelte`、`layout.test.ts`、`invariants.rs`、`build_manifest_v2.py` 全部统一 `2.1.0-beta2`（`bundle.windows.wix.version` 保持数字 `2.1.0`）。
- **Manifest**：`manifest.v2.json` 为 **347 工具 / 99 契约 / 14 包 / `2.1.0-beta2`**，14 包名称统一 beta2 且 SHA-256 全部回填；14 个 zip 总大小 2,608,328 B。
- **Rust 验证**：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **51 lib unit + 1 CLI unit + 27 invariants = 79 passed / 0 failed**；`cargo check --manifest-path v2\app\src-tauri\Cargo.toml` 通过。
- **前端验证**：`npm test -- --run` → **71 passed（9 files）**；`npm run check` → **0 errors / 27 warnings**；`npm run build` 成功。
- **CLI/Manifest 实测**：`ctfkit-core env` 在本机返回 20 项（运行环境 3/3、CTF 工具链 4/7、Python 依赖 7/10，必需项齐全，Windows 版本 `Windows 10.0.26200.6584`，长路径完整显示）；`ctfkit-core update-check` 显示当前 `2.1.0-beta2` 已是最新（最新 Release `v2.1.0-beta1`，含预发布通道）。真实下载测试：走 `api.github.com/.../releases/assets/981540573` 端点（`Accept: application/octet-stream`）成功下载 `CTFkit-2.1.0-beta1-x64.msi` 8,786,576 B，SHA-256 与上游一致；重复下载复用已有文件不重下；错误摘要会删除临时文件并报错（`browser_download_url` 在本机网络超时，故界面优先使用 API 端点）。
- **打包与验收**：`releases_v2.1.0-beta2/CTFkit-2.1.0-beta2-x64.msi`（8,880,784 B，SHA-256 `6d3897fca1b5719ea962bbf001030bb5bf5a1b363d806344b630ba7653635268`）+ 14 个 `ctfkit-2.1.0-beta2-*.zip` + `SHA256SUMS.txt`（15 行）。
- **Windows 真机验收（PC-20261228QECA）**：MSI 静默覆盖安装 exit 0，ARP 单条 `CTFkit 2.0 / 2.1.0`（ProductCode `{BD17CFB7-9F17-4AC1-BFD2-9DBFE9CE95C6}`），exe FileVersion/ProductVersion `2.1.0-beta2`，安装目录 manifest SHA-256 `700767bd…2b77` 与仓库一致，`ctfkit-core manifest-check` → `schema=2 tools=347 packages=14 version=2.1.0-beta2 OK`；设置 6 页签「环境与更新」真实数据（当前 `v2.1.0-beta2`、最新 `v2.1.0-beta1`、已是最新；运行环境 2/3、CTF 工具链 1/7、Python 依赖 7/10、必需项齐全；核心缺失包标「核心 · 未安装」），真实点击检查更新成功、切换「仅正式版」最新显示 `v2.0.1` 并切回，单条与分组复制剪贴板分别为 `python -m pip install z3-solver` 与三行缺失包命令；注入模拟新版缓存验证 TopBar 更新「新」徽标 → 更新面板「发现新版」→ 下载校验复用路径 toast「安装包已下载并通过 SHA-256 校验（8.38 MB）」、保存路径自动换行、出现「打开所在文件夹」（真实网络下载与错误摘要清理在 Rust 真实 GitHub API 资产冒烟中验证）；静默卸载 exit 0，保留 `CTFkit 1.13.4` 不动。报告/截图/安装日志见项目目录 `screenshots_v2.1.0-beta2_accept/REPORT.md`。
- **发布**：`v2` 分支提交推送并打 `v2.1.0-beta2` tag，发布 GitHub 预发布（16 附件：MSI + 14 zip + SHA256SUMS.txt，`prerelease=true`），未动 `main`。

## 2.1.0-beta1 次版本预发布 — 做题档案/1.x 导入 + 自动化提速 + 30 题真题回归

### A 数据迁移与做题档案

- **Rust 核心 `v2/core/src/archive.rs`**：`ArchiveStore` 在 `<root>/entries/<fnv64(id)>.json` 原子写入档案条目与 `favorites.json`；提供 `archive_from_session`（Plan 归档，含输入、摘要、事实、执行记录、产物、writeup、flag）、`archive_manual_run`（手动工具运行归档）、`archive_lab_result`（靶场通过归档）与 1.x `scan_legacy_dir` / `import_legacy`。1.x 源目录全程只读，缺文件/坏 JSON 容错并出现在 errors；导入 id 稳定（`legacy-run-*` / `legacy-academy-progress` / `legacy-lab-progress`），重复导入不产生重复条目、不覆盖已有收藏。
- **Tauri 命令层**：`AppState.archive_dir` 解析 env `CTFKIT_ARCHIVE_DIR` → app_local_data_dir/archive → repo/v2/.archive；`run_tool` / `run_script` 与 `plan_start` / `plan_resume` / `plan_choose` / `plan_select_hypothesis` / `plan_resume_node` / `plan_rerun_node` 成功后自动归档；注册 `archive_list`、`archive_get`、`archive_delete`、`archive_toggle_favorite`、`archive_export`、`archive_scan_legacy`、`archive_import_legacy`、`archive_favorites`、`archive_toggle_tool_favorite`、`archive_save_lab` 共 10 个命令，并兼容 1.x `pick_folder_path` 选择目录。
- **前端档案视图**：TopBar 新增第 6 tab「档案」；`ArchiveView.svelte` 提供统计 chips（总条数/flag/收藏/1.x）、搜索、来源筛选（全部/Plan/手动做题/靶场/1.x 导入）、仅收藏切换、列表+详情双栏；详情展示来源/方向/chain/时长/tags、目标、flag、摘要、事实表、执行记录、产物与 writeup，并支持按原输入重开 Plan、打开工具、定位靶场、导出 MD/JSON、收藏/取消收藏、二次确认删除。1.x 导入弹窗支持目录输入、选择文件夹、扫描预览（收藏/运行/学院/靶场四统计 + 明细 + 候选目录 + 错误）、确认导入（仅 `found` 可点）与重新扫描。
- **工具收藏与靶场定位**：ToolboxView 增加每个工具星标与「仅收藏（N）」筛选；`LabView` 监听 `labFocusId` 自动定位到对应真题/靶场关；CommandPalette 增加「打开做题档案」「从 1.x 导入旧数据」命令；mock.ts 增加档案/收藏/迁移内存实现与 Plan/手动运行自动归档模拟。
- **前端测试**：新增 `archive.test.ts` 6 个测试（列表/详情/搜索/收藏/导出/来源筛选/删除；按原输入重开 Plan 自动归档；打开靶场定位 `labFocusId`；1.x 向导扫描/选文件夹/确认导入幂等；工具收藏 + 仅收藏筛选；靶场提交成功归档 flag/title/facts）；`layout.test.ts` / `views.test.ts` 断言 6 tabs 与新命令；全量 `vitest` 67 passed（8 files）。

### B 自动化提速与真题覆盖

- **B1 时间盲注并行 + reliable 中位数**：`scripts/web/05_time/time_engine.py` 的 `Timed` 新增 `--workers`（1–8，默认 3），按字符位置 `ThreadPoolExecutor`/`as_completed` 并发、长度阶段串行；当 `sleep_secs < 0.5` 进入 reliable 模式，强制 `workers=1` 并对每次提问固定取 3 次耗时中位数判定 `samples[1] > threshold`（避免 0.15s 小延迟下双样本/多数表决被毛刺击穿），JSON 输出带 `workers`；`scripts/manifest.json` 与 `build_manifest_v2.py` 为 `time_engine` 增加 `workers` 参数并消费 `web.time_workers`。本机默认 Plan `/vuln/time?id=1` 实测 **38.75s** 命中 `flag{l4b_union_1s_e4sy}`（time_calibrate 2.4s + time_engine 35.56s，3 workers），旧串行约 90–100s；`web_chains_end_to_end_on_local_lab` 的 sqli_time 改为 `seconds=0.15, repeat=1` 验证 reliable 路径。
- **B2 `auto_scan` 纳入 Plan**：修复 `scripts/web/20_scan/auto_scan.py` 末行 `json_out(dict, path)` 参数顺序；`build_manifest_v2.py` 为 `auto_scan` 加 contract（scan=true、json_file_arg=json、timeout_s=90、消费 target.url/target.param），契约数 98 → **99**。`plan.rs` 新增 `auto_scan_chain_for` 映射（SQL 注入按 why 映射 `sqli_err`/`sqli_bool`/`sqli_time`/`sqli`，NoSQL/XSS/LFI/SSRF/SSTI/命令注入/头/LDAP/XPath/XXE 各自映射）、auto 模式下在授权后语义先验前插入 `n-autoscan` 前置探针节点（kind probe, tool auto_scan, depends `n-root`），预算计 1 次请求/1.0 cost；确认命中 +0.22 conf / +0.30 diff，疑似 +0.12 / +0.15，已有 Hypothesis 追加 `ev="auto_scan {level}：{name} · {why}"` 并重算 `make_score`，缺失候选补入 `source="auto_scan"`，按 `max_candidates_per_round.clamp(2,16)` 裁剪并清理悬空边；事实写 `web.auto_scan_hits`，失败/无参数写 `web.auto_scan_note`；显式链（如 `sqli`）跳过前置扫描。探针结算时保留 `auto_scan` 证据/信号不被覆盖。新增不变量测试 `plan_engine_auto_scan_precheck_weights_hypotheses_and_respects_explicit_chain`（auto 模式断言 `n-autoscan` 节点 ok、auto_scan action ok、`web.auto_scan_hits` 含 SQL 注入、detected.reason 含 auto_scan、候选 evidence/signals 保留 auto_scan、预算与 DAG 合法；显式 `sqli` 无 auto_scan 节点/事实并命中 flag；5.23s）。
- **B3 真题回归 20 → 30 题**：`v2/regression/manifest.json` 升 v1.1.0，新增 10 题（Mr-Worldwide、The Numbers、Flags、asm1、asm2、Forky、vault-door-3、vault-door-training、unzip、Irish-Name-Repo 2）；Irish-Name-Repo 2 新增 `picoctf2019-irish-name-repo-2/harness.py`（SQLite 回放 + 独立 `OR` 关键字 WAF 返回 `SQLi detected`，`ORDER BY`/`UNION SELECT` 仍打通，固定公开 writeup flag `picoCTF{m0R3_SQL_plz_4273553e}`）；资产 30 题 / 36 文件 / 5,576,613 B（5.32 MB）。`run_regression.py` 全量 **30/30 PASS，47.89s**；`RESULTS.md` 重生成。
- **flag 前缀误报修复**：长随机凯撒候选触发旧 `nss` 前缀把随机片段 `nss{o}` 误当 flag；`flags.rs`、`solver.rs`（5 处内嵌正则）、`v2/tools/web/wc.py`、`v2/app/src/lib/logic.ts` 将 `nss` 收紧为 `nssctf`（保留 `NSSCTF{...}`，拒绝随机 `nss{...}`）；Rust 新增 `rejects_random_nss_fragment_but_keeps_nssctf_flags`，前端 `logic.test.ts` 增加正反例。

### 版本、打包与真机验收

- **版本统一**：前端 `package.json` / `package-lock.json` / `mock.ts` / `TopBar`，Tauri `Cargo.toml` / `Cargo.lock` / `tauri.conf.json`（`version=2.1.0-beta1`，WiX `version=2.1.0` 以满足 WiX 数字版本格式）/ `lib.rs`，Rust core `Cargo.toml` / `Cargo.lock` / `lib.rs` / `invariants.rs`，`build_manifest_v2.py` 全部统一 `2.1.0-beta1`；`manifest.v2.json` 为 **347 工具 / 99 契约 / 14 包 / 2.1.0-beta1**，14 包 `sha256` 全回填，SHA-256 `26793E5EC2F21133783A2DBF5A3E14FA2A6253F24D43762D6797AB3EF5CAD908`；`ctfkit-core version` → `2.1.0-beta1`，`manifest-check` → `schema=2 tools=347 packages=14 version=2.1.0-beta1 OK`。
- **发布件**：`releases_v2.1.0-beta1/CTFkit-2.1.0-beta1-x64.msi`（8,786,576 B，SHA-256 `4fc627206a75a1c3f8e274f6c909c83c336e55aafbe77768c42e51deb19b56c9`）+ 14 个 `ctfkit-2.1.0-beta1-*.zip`（总 2,608,014 B）+ `SHA256SUMS.txt`（15 行）。
- **Windows 真机验收（PC-20261228QECA，2027-01-01）**：MSI 静默安装 exit 0（401 files / 30,538,888 B，安装至 `C:\Program Files\CTFkit 2.0`；ARP `CTFkit 2.0 / 2.1.0 / axiuci`，ProductCode `{0A230938-8FC1-4021-9AB3-96B9B73D8082}`）；安装目录 manifest SHA-256 与仓库一致，`time_engine.py` 含 `--workers`、`auto_scan.py` 参数顺序为修复版；exe FileVersion/ProductVersion 均 `2.1.0-beta1`；启动窗口标题 `CTFkit 2.0`、Responding=True。真实鼠标点击第 6 tab「档案」展示空态；打开「从 1.x 导入」自动扫描无数据提示；在向导输入合成 1.x 目录（2 收藏 / 1 条带 flag 运行记录 / 2 学院步骤 / 1 靶场关）并「扫描预览」，真实 Rust 后端返回 2/1/2/1 与摘要；点「确认导入」toast 显示收藏 +2、运行 1、学院 2 步、靶场 1 关、新增档案 3 条，档案页展示 3 条 / 1 个 flag / 3 条 1.x，`%LOCALAPPDATA%\com.better.ctfkit\archive` 实际落盘 `favorites.json` + 3 个 entry。静默卸载 exit 0，安装目录与 CTFkit 2.0 ARP 移除，随后清理验收临时 fixture 与测试 archive。截图/日志/报告见项目目录 `screenshots_v2.1.0-beta1_accept/REPORT.md`。
- **发布**：推送 `v2` 分支并打 `v2.1.0-beta1` tag，发布 GitHub Release `v2.1.0-beta1`（次版本预发布 minor，`prerelease=true`；MSI + 14 zip + SHA256SUMS.txt 共 16 附件）；未动 `main`。

## 2.0.1 补丁版 — 3 个真实 bug 修复

- **修复 1 · 全局输入纯描述误带旧目标**：`store.svelte.ts` 的 `startPlanFromGlobal` 以前只对解析出的 URL/本地路径互斥清空；用户直接在 `Ctrl+K` 命令面板输入纯题目描述（如「这是一道 RSA 题，e=3」）时，`PlanView` 的默认靶场 `http://127.0.0.1:8899/vuln/get?id=1` 或上一次附件仍会保留，导致 `startPlan` 先对默认 URL 走 `check_target` 授权/探测而非按描述规划。现无 target/attachment 分支也会清空 `planTarget` 与 `planAttachment`，纯描述独立生成 Plan。新增 `src/lib/regression-201.test.ts` 断言 `plan_start` 收到 `target="" / attachment=""` 且不调用 `check_target`。
- **修复 2 · 语义先验权重 0 被重置为 0.05**：设置里「语义先验权重（0–0.05）」的 `normalizeNpuConfig` 原先写 `Number(...) || 0.05`，输入合法值 `0` 会被当作缺省重置为 `0.05`，无法关闭语义先验加权。现改为有限数判断 + 钳制：`0` 保留并落盘为 `0`，NaN/空值回退 `0.05`，超上限钳制到 `0.05`；`llmTimeout` 同步改为空值回退 30、数值钳制 3–300（输入 0 不再回退 30）。回归测试覆盖 `0`、NaN、0.2 三种输入。
- **修复 3 · CLI 帮助漏列与参数别名不一致**：`v2/core/src/main.rs` 的 `usage_text()` 补齐已有 `plan`（含 `--url/--attachment/--desc/--type/预算/导出/--out/--json`）与 `solver`（`--probe/--spec/--json`）子命令及说明，同时支持架构文档中写的 `--attach` 作为 `--attachment` 别名；新增 `usage_lists_all_subcommands_and_plan_aliases` 单测。`docs/ARCHITECTURE.md` §13.3 CLI 行同步。
- **版本与发布件**：前端/Tauri/Rust core/manifest/打包脚本统一 `2.0.1`；`manifest.v2.json` 为 **347 工具 / 98 契约 / 15 条 Web 链 + 7 条本地文件链 / 22 题型 / 14 包 / `2.0.1`**，14 包 SHA-256 全部回填（manifest SHA-256 `3D0F4F13E8C2DBB54620D99B1E92C73A9ABC71361519C6A74C776EDCAD13F3C5`）；`releases_v2.0.1/CTFkit-2.0.1-x64.msi`（8,647,312 B，SHA-256 `17c88355aeba678d43d27cadf502487f231588fb7f8052a13d762b7ff0a4bcd2`）+ 14 个 `ctfkit-2.0.1-*.zip`（总 2,605,511 B）+ `SHA256SUMS.txt`（15 行）。
- **验证（Windows 本机，2027-01-01）**：真题回归 **20/20 PASS**（20 题 / 26 文件 / 5,395,998 B，23.06s）；Rust 全量 `cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **37 lib unit + 1 CLI unit + 26 invariants = 64 passed / 0 failed**；前端 `npm test -- --run` → **61 passed（7 files，含新增 3 个回归）**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功；`ctfkit-core version` → `2.0.1`；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.1 OK`；`--help` 已列出 `plan` / `solver` 与 `--attach` 别名；`plan --desc ... --attach <missing>` 正确进入文件方向校验而非「未知参数」。
- **真机验收（PC-20261228QECA，2027-01-01）**：MSI 静默安装 exit 0（401 files / 30,021,303 B，安装至 `C:\Program Files\CTFkit 2.0`，与 `CTFkit 1.13.4` 并存）；ARP `CTFkit 2.0 / 2.0.1 / axiuci`、ProductCode `{16F23093-3A36-4C73-B99E-A29FCEE849F3}`；安装目录 manifest 与仓库字节一致（SHA-256 `3D0F4F13…AD13F3C5`）；干净 PATH 启动安装版，窗口标题 `CTFkit 2.0`、正常响应；release `ctfkit-core --repo "C:\Program Files\CTFkit 2.0" manifest-check` → `schema=2 tools=347 packages=14 version=2.0.1 OK`。验收记录与日志见项目目录 `screenshots_v2.0.1_accept/`。
- **发布**：`v2` 分支提交推送并打 `v2.0.1` tag，发布 GitHub Release `v2.0.1` 补丁版（patch，`prerelease=false`；MSI + 14 zip + SHA256SUMS.txt 共 16 附件）；未动 `main`。

## 2.0.0 正式版 — 首个 2.0 正式版收口

- **版本统一**：前端 `package.json` / `package-lock.json` / `mock.ts` / `TopBar` / `layout.test.ts`，Tauri `Cargo.toml` / `Cargo.lock` / `tauri.conf.json` / `lib.rs`（窗口标题 `CTFkit 2.0`），Rust core `Cargo.toml` / `Cargo.lock` / `lib.rs` / `invariants.rs`，`build_manifest_v2.py`、`build_release_packages.py` 全部统一为 `2.0.0`；`app.html` 旧 `<title>CTFkit 2.0 rc1</title>` 同步为 `CTFkit 2.0`。`ctfkit-core version` → `2.0.0`，`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0 OK`。
- **Manifest 与发布包**：`manifest.v2.json` 为 **347 工具 / 98 契约 / 15 条 Web 链 + 7 条本地文件链（22 题型）/ 14 包 / `2.0.0`**，14 包 `sha256` 全部回填非空（`package_sha256.json` 与 `manifest.v2.json` 一致）。`releases_v2.0.0/ctfkit-2.0.0-*.zip` 14 个包总 2,605,511 B，全部 `testzip` 通过、路径安全；`SHA256SUMS.txt` 15 行（14 zip + MSI）。
- **Windows MSI**：`releases_v2.0.0/CTFkit-2.0.0-x64.msi`（8,647,312 B，SHA-256 `8032f512e435acfec85d90b7463bc43c5835a281615c3b2317d5f7b11446ffc6`）。
- **验证（Windows 本机，2026-12-31）**：真题回归 **20/20 PASS**（20 题 / 26 文件 / 5,395,998 B，24.47s）；Rust 全量 `cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1` → **37 unit + 26 invariants = 63 passed / 0 failed**（invariants 166.68s）；前端 `npm test -- --run` → **58 passed（6 files）**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0 OK`。
- **真机验收（PC-20261228QECA，2026-12-31）**：MSI 静默安装 exit 0（401 files / 30,023,130 B，安装至 `C:/Program Files/CTFkit 2.0`，与 `CTFkit 1.13.4` 并存）；ARP `CTFkit 2.0 / 2.0.0 / axiuci`、ProductCode `{E356F773-6D28-4A35-B579-237140782ABE}`；安装目录 manifest 与仓库字节一致（SHA-256 `6E02B4F07AF1B3A8748D8FB5EA0DD2448722F0B52EF12072D49F7CE7BB3C8277`）；干净 PATH 启动安装版，窗口标题 `CTFkit 2.0` 且响应正常；真实鼠标点击复验 `Plan / 手动做题（347 工具）/ 靶场（54 关 + 7 真题精选，未启动态）/ AI 安全（20 工具）` 入口；用 release `ctfkit-core --repo "C:/Program Files/CTFkit 2.0"` 跑安装目录资源端到端 **7/7 PASS**（miniRSA `picoCTF{n33d_a_lArg3r_e_ccaa7776}`、caesar `picoCTF{crossingtherubiconzaqjsscr}`、reverse_cipher `done` 无 flag、NoSQL `flag{s2_nosql_regex_drawer}`、CRLF `flag{s2_crlf_boss_header}`、LDAP `flag{s2_hdr_ldap_bypass}`、XPath `flag{s2_hdr_xpath_bypass}`）；静默卸载 exit 0，安装目录/ARP/快捷方式移除，8899 无监听，`CTFkit 1.13.4` 保留。截图与报告见项目目录 `screenshots_v2.0.0_accept/REPORT.md`。
- **发布**：GitHub Release `v2.0.0` 正式版（`prerelease=false`，MSI + 14 zip + SHA256SUMS.txt，16 个附件）；`v2` 分支提交推送并打 `v2.0.0` tag；未动 `main`。
- **后续规则**：2.0.x 正式版的 bug 修复继续沿用「累计 3 个 bug 再统一升 patch 并发布」；下一节点为 `2.1.0-beta1`。

## 2.0.0-rc2 打包与发布 — 真题修复 + 20 题回归集 + Windows MSI/14 包

- **回归集落盘**：新增 `v2/regression/`，6 方向共 **20 题**（Crypto 5 / Misc 3 / Reverse 4 / Pwn 3 / Traffic 3 / Web 2）：picoCTF 2019 `13`、`Easy1`、`john_pollard`、`caesar`、`miniRSA`、`What Lies Within`、`So Meta`、`Glory of the Garden`、`vault-door-1`、`Need For Speed`、`droids0`、`reverse_cipher/rev_this`、`shark on wire 1/2`、`seed-sPRiNG`、`sice_cream`、`zero_to_hero`、`Irish-Name-Repo 1`，picoCTF 2023 `PcapPoisoning`，SunshineCTF 2021 `emoji-browser`（MIT，原 Flask 源码/robots/README/flag 保存在 `original/` 并附许可证）。全部资产 **26 文件 / 5,395,998 B（5.15 MB）**，远低于 100MB 上限。
- **Manifest 与来源**：`v2/regression/manifest.json` 记录每题 `source_url`、`source_commit`、文件 `sha256`、`size_bytes`、`mode`（`attachment` / `decision` / `target`）、`expected` 断言与备注；来源为 `sajjadium/ctf-archives`、`TerriblyClever/picoCTF_2019`、`netanelc305/picoCTF-2019`、`SparshLadani/Pcap-Poisoning`、`SunshineCTF/SunshineCTF-2021-Public` 的固定 commit。
- **Web 离线 harness**：`picoctf2019-irish-name-repo-1/harness.py` 用 SQLite 复刻脆弱登录查询（动态原题 flag 固定为公开 writeup 的 `picoCTF{s0m3_SQL_c218b685}`，admin 行在前保证 `union_extract LIMIT 1` 取到 flag）；`sunshine2021-emoji-browser/harness.py` 通过 `?file=` 复刻 LFI 原语并使用上游真实 flag `sun{why_th3_h3cc_1s_th1s_a_c_str1ng}`；仅监听 `127.0.0.1` 临时端口。
- **自动回归 runner**：`v2/regression/run_regression.py`（stdlib-only）启动即校验 manifest 全部 sha256/体积/≤100MiB，逐题运行 `ctfkit-core plan --json` 并断言 `status/chain/flag/facts_map/actions/artifacts`；Pwn 两段式（先 `needs_decision(pwn_strategy)` 三选项，再 `--choose` 断言 `done` + `scripts/exp.py`）；Web 自动拉起/停止 harness；支持 `--filter`、`--list`、`--report`（JSON）、`--md`（Markdown），退出码 0/1/2。
- **flag 前缀兼容修复**：真实 picoCTF/SunshineCTF 题暴露 `picoCTF{...}` 被截成 `CTF{...}` 且不认 `sun{...}`；已在 `v2/core/src/flags.rs`（+单测）、`v2/core/src/solver.rs`（5 处内嵌 `FLAG_RE`）、`v2/tools/web/wc.py`、`v2/app/src/lib/logic.ts`（+单测断言）、`scripts/traffic/secret_leak_scan.py` 统一加入 `picoctf|sun` 长前缀优先匹配。
- **3 个真题问题修复**：① **miniRSA 120s 超时**：`v2/core/src/plan_directions.rs` 参数提取支持 `ciphertext (c): ...` / `密文: ...` 标签，RSA 自动链带上 `--c` 走 `small_e`（约 0.5s 解出 `picoCTF{n33d_a_lArg3r_e_ccaa7776}`）；`scripts/crypto/rsa_basic.py` 的 `pollard_rho` 增加 100,000 步总预算，分不动时快速返回而非卡到 120s。② **caesar 密文误判**：`crypto_triage` 对「附件整体是单个 flag 形态 token」先视为待解码密文（`plan_source_flag` 过滤工具回显原文的命中），`scripts/crypto/encoding_tool.py` 对 `picoCTF{...}` 外壳内纯字母做保留外壳的凯撒移位爆破并按英文三元组择优，正确返回 `picoCTF{crossingtherubiconzaqjsscr}`；单测 `rejects_nested_brace_flag_shaped_ciphertext` 锁住 flag 内不得含 `{`。③ **reverse_cipher/rev_this 密文误判**：统一 flag 正则与 `scripts/reverse/03_strings/secret_scan.py` 拒绝嵌套花括号伪 flag（避免从中间截出 `w1{...}`），`rev_this` 走正常 reverse triage 返回 `done` 且无 flag。
- **验证（Windows 本机，2026-12-31）**：`python v2/regression/run_regression.py --report ... --md v2/regression/RESULTS.md` → **20/20 PASS，约 23s**（rc2 复跑 22.66s；crypto `13`/`caesar`/`miniRSA`、misc 三题、`PcapPoisoning`、Web SQLi+LFI 命中完整 flag；Pwn 三题决策→模板产物；traffic `shark on wire` 与 reverse 四题 triage 事实断言，其中 `reverse_cipher` 断言不误报）；Rust 全量 `cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **37 unit + 26 invariants = 63 passed / 0 failed**（invariants 122.99s），前端 `npm test -- --run` → **58 passed（6 files）**，`npm run check` → **0 errors / 24 warnings**，`npm run build` 成功，`py_compile` 通过。详细来源、固定 flag 口径与运行方式见 `v2/regression/README.md` 与 `RESULTS.md`。
- **rc2 版本统一**：前端 `package.json` / `package-lock.json` / `mock.ts` / `TopBar` / `layout.test.ts`，Tauri `Cargo.toml` / `Cargo.lock` / `tauri.conf.json` / `lib.rs`（窗口标题 `CTFkit 2.0 rc2`），Rust core `Cargo.toml` / `Cargo.lock` / `lib.rs` / `invariants.rs`，`build_manifest_v2.py`、`build_release_packages.py` 全部由 `2.0.0-rc1` 升到 `2.0.0-rc2`；`manifest.v2.json` 重建为 **347 工具 / 98 契约 / 14 包 / `2.0.0-rc2`**，14 包 `sha256` 全部回填非空，`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc2 OK`。
- **rc2 打包产物**：Windows MSI `releases_v2.0.0-rc2\CTFkit-2.0.0-rc2-x64.msi`（8,651,408 B，SHA-256 `32a845203819b8d8a5fb306741468e4038728bce009b01cc2435d624749cb368`）+ 14 个 `ctfkit-2.0.0-rc2-*.zip`（core + 7 default + 6 ondemand，总 2,605,566 B）+ `SHA256SUMS.txt`；14 包哈希同时写入 `v2/manifest/package_sha256.json` 与 `manifest.v2.json`。
- **rc2 真机冒烟（PC-20261228QECA）**：MSI 静默安装 exit 0（401 files / 30,024,701 B，安装目录 `C:\Program Files\CTFkit 2.0`，与已装 1.13.4 并存）；安装目录 manifest 与仓库字节一致（SHA-256 `a3020ceb…0c34f9`，version `2.0.0-rc2` / 347 工具 / 14 包 / 0 空哈希）；安装版启动窗口标题 `CTFkit 2.0 rc2` 且响应正常；用 release `ctfkit-core` 指向安装目录跑 miniRSA Plan 命中 `picoCTF{n33d_a_lArg3r_e_ccaa7776}`；静默卸载 exit 0，安装目录与 CTFkit 2.0 ARP 清除，1.13.4 保留。
- **状态**：`2.0.0-rc2` 已打包发布，未改动 `main`；`v2` 分支提交并推送。

## rc1 后续工作区（未发版）— NoSQL / CRLF / HDR Web 链

- **新增 6 个工具**：`v2/tools/web/09_nosql/{nosql_scan,nosql_exploit}.py`（GET 操作符值 `{"$regex":".*"}` / `{"$ne":null}` / `{"$gt":""}` / `{"$exists":true}` / `[$ne]=x`，POST 支持 JSON 与表单）、`v2/tools/web/19_hdr/{crlf_scan,crlf_exploit}.py`（`%0d%0a` / `%250d%250a` 换行注入响应头，不跟随 3xx，从响应头抓 `X-Stage2` flag）、`v2/tools/web/19_hdr/{hdr_scan,hdr_exploit}.py`（LDAP 通配/闭合与 XPath 永真载荷，`--kind auto|ldap|xpath` 与自定义 `--payload`）。全部工具支持 `--json` 输出 `rows/steps`、`--payload` 自定义单载荷、失败保留 `ok/evidence` 供分支决策；公共 `wc.py` 增加 `request_noredirect()`、`header_text()`、`find_flags_in_headers()`、`write_scan()`。
- **修复假阳性**：6 个新工具均先取原始响应作基线，只认“相对基线新增的 flag / 登录成功态 / 注入标记”，避免 `/easy/comment` 这类页面原有 HTML 注释 flag 被 NoSQL/HDR 扫描误判为注入成功；`plan_llm_reflection_is_optional_and_semantic_branch_scored` 的不可注入页面断言恢复通过。
- **靶场**：`vuln_lab.py` 新增 `/vuln/ldap?user=`（`*` / `)(` / `|` 或 `admin/admin123` 绕过返回 `flag{s2_hdr_ldap_bypass}`）与 `/vuln/xpath?user=`（`' or '1'='1` / `|//` / `or 1=1` 返回 `flag{s2_hdr_xpath_bypass}`）；`/vuln/nosql?user=admin`（`$regex` 返回 `flag{s2_nosql_regex_drawer}`）与 `/vuln/crlf?next=/`（`%0d%0aX-Boss` 返回 `flag{s2_crlf_boss_header}`）保持可用；启动帮助已列出新靶位。
- **Manifest**：重建为 **347 工具（331 基础 + 16 个 v2 Web 工具）/ 35 个 Web+SQLi 契约 / 14 包 / `2.0.0-rc1`**；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`。`package_sha256.json` 与发布 zip 仍对应 rc1 已发布构建，未在本工作区重打包。
- **Solver**：`CHAINS` 扩到 **14 条非 UNION 链**，新增 `nosql` / `crlf` / `hdr`（备用载荷分别 `{"$regex":".*"}`、`%250d%250aX-Boss: 1%0d%0aX-Injected: W7XK`、XPath `' or '1'='1`）；`export_request_exp` 重写为 `_NoRedirect` opener，`fetch()` 同时返回状态码/正文/响应头，并在正文 + 响应头中匹配 flag（CRLF 响应头 flag 可独立复现）。
- **Plan 引擎**：`CHAIN_METAS` 扩到 **15 条**（`nosql` probe `nosql_scan` / exploit `nosql_exploit`、`crlf` probe `crlf_scan` / exploit `crlf_exploit`、`hdr` probe `hdr_scan` / exploit `hdr_exploit`）；`normalize_chain_hint` 增加 `nosql/mongo/mongodb/crlf/响应头/hdr/ldap/xpath` 等别名（包含匹配时 `nosql` 优先于被 `sql` 吞掉）；`path_hint` 增加 `/vuln/nosql`、`/vuln/crlf`、`/vuln/ldap`、`/vuln/xpath`；`plan_probe_evidence` 增加三条链分支；`main.rs` help 与 `manifest-check` id 列表同步。
- **前端**：`types.ts` `WebChain` 加 `nosql/crlf/hdr`；`logic.ts` `WEB_CHAINS` 扩到 **15 条**（默认靶场 `…/vuln/nosql?user=admin`、`…/vuln/crlf?next=/`、`…/vuln/ldap?user=guest`）、`PLAN_TYPE_OPTIONS` 扩到 **17 项**、`FACT_HINTS` 与 `web` 提示同步；`mock.ts` `tool_count` 347、`oneclick_web` / `chainMeta` / `pathMap` / 关键词 / `allChains` 支持三条新链并保证主链位于每轮 8 个候选内；`TopBar` 手动做题提示改 347；`logic.test.ts` 更新 15 条链、17 项题型、14 条非 UNION 链 Mock 循环与三条新链 steps/默认靶场断言。
- **测试**：`invariants.rs` manifest 断言 347 工具，Web 链端到端补 `nosql` / `crlf` / `hdr`（LDAP + XPath 两个靶位），新增 `plan_engine_nosql_crlf_hdr_chains_end_to_end`（Plan auto 识别、DAG 无环、扫描→利用顺序、只扫描一次、不误走其它利用链、`web.kind/param/flag`、exp.py 独立复现）；`plan.rs` 单测补充三条链别名归一化与 `explicit_nosql_crlf_hdr_urls_detected_with_follow_nodes`；修复 Windows 路径断言（`act-1.json` 反斜杠）与优先级测试对固定 `hyp-xxe` 的依赖（改为动态选择非主链候选）；`web_chains_end_to_end_on_local_lab` 的 `sqli_time` 测试参数由 0.05s 调为 0.15s，消除 Windows 计时调度抖动导致的单比特翻转（产品代码未改）。
- **验证（Windows 本机，2026-12-31）**：`cargo test --lib` → **32 passed**；`cargo test --test invariants -- --test-threads=1` → **15 passed / 0 failed（120.14s）**（本机补装 Python `z3-solver 5.5.0` 后通过求解器断言）；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`；前端 `vitest` → **44 passed（views 10 / layout 6 / settings 3 / logic 25）**；`svelte-check` → **0 errors / 24 warnings**；`vite build` 成功；全部新增/修改 Python 脚本 `py_compile` 通过。
- **状态**：保持 `2.0.0-rc1`；已提交 `e504bbe` 并推送 `v2` 分支（`8f2d363..e504bbe`），未动 `main`；未重新打包 MSI/zip、未发新 Release（14 包哈希仍指向 rc1 已发布构建）。

## rc1 后续工作区（未发版）— AI 助手与 AI Security 攻防工作台

- **AI 助手（默认关闭）**：顶栏「AI 助手」/ `Ctrl+K` 入口；首次进入为显式关闭空状态，不会自动联网。右侧「连接配置」支持 OpenAI / DeepSeek / Ollama / llama.cpp / 自定义（OpenAI 兼容端点）；本地端点无需 Key，远端 Key 存入 Windows 凭据管理器（也支持自定义环境变量），不写配置文件/日志。可配置 Endpoint / Model / 环境变量 / Key 保存与清除 / 温度 / 超时（最长 180s）/ 附带当前工作区摘要；支持多轮上下文、快捷问题、代码块安全渲染与复制、失败错误卡与重试、清空对话。后端：`sidecar cmd_llm` 扩展 + `core/src/ai.rs` + Tauri `ai_chat` / `resolve_key`；只发送用户问题与工作区摘要，不读取本地文件、不自动执行工具。
- **AI Security 攻防工作台**：顶栏「AI 安全」/ `Ctrl+K` 入口；防御自查 12 工具（输出泄露检测 / 脱敏 / 提示词模板体检 / RAG 审计 / Agent 权限 / OWASP LLM Top10 / 模型供应链等）与攻击测试 8 工具（提示注入实验 / 变体绕过 / 越狱模式库 / 系统提示词套取计划 / RAG 投毒 / 间接注入 / 成本模拟 / 模型产物探针），覆盖 1.x 全部 20 个 `ai_security` 工具。分类筛选 + 搜索 + 中文结果摘要（结论 / 指标 / 发现与证据 / 建议 / 原始 JSON），支持按样本预填、所有 select 参数同时保留下拉预设与可见自定义输入且自定义非空优先并进入等价命令行、文件浏览、必填校验、「让 AI 助手分析」与「在手动做题中打开」。
- **真实 LLM 端点探针（攻击模式特殊入口）**：复用 AI 助手的 Provider，一键向 OpenAI 兼容 / Ollama / llama.cpp 端点发送一条带随机可换金丝雀标记的模拟系统提示，提供 4 个预设载荷 + 可见自定义载荷输入（非空覆盖预设、切换预设不清空自定义）、预览实际请求 URL（根地址自动补 `/v1/chat/completions`），展示泄露 / 未泄露 / 失败三态与端点回复；只在用户点击发送时请求一次。
- **验证（Windows 真机，2026-12-31）**：前端 `vitest` **48 passed（5 files：views 10 / layout 6 / settings 3 / logic 25 / ai-views 4）**；`svelte-check` **0 errors / 24 warnings**；`vite build` 成功；Rust core 全量 `cargo test` → **32 unit + 16 invariants = 48 passed**（含本地 mock OpenAI server 的 `ai_chat` 集成测试）；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`；Tauri `cargo check` 通过。真机 CDP 复验：AI 助手默认关闭→切 Ollama 指向本地 mock→开启→发送→渲染 Mock 回复与代码块→模型 `fail-model` 触发 HTTP 401 错误卡→改回并重试成功（多轮历史 4 条消息保留）；`set_ai_key/get_ai_key/clear_ai_key` 对 `llama.cpp` 临时测试 Key 写入 Windows 凭据管理器并清除无残留；AI Security 运行 `ai_output_leak_scan`（发现 4 处泄露）→「让 AI 助手分析」携带工具结果上下文；端点探针预设命中金丝雀泄露、自定义无触发载荷判未泄露、自定义优先级/清空回落预设、预览 URL 自动补全均通过；暗色/浅色主题均已截图复验。截图存项目目录 `screenshots_rc1_ai/`（12 张）。
- **状态**：保持 `2.0.0-rc1`，未重新打包 MSI/zip、未发新 Release；本工作区功能已提交并推送 `v2` 分支，未动 `main`。

## rc1 后续工作区（未发版）— Reverse / Pwn 本地文件 Plan 编排

- **Manifest 文件契约**：`v2/manifest/build_manifest_v2.py` 新增 `file_contract()`（本地文件参数 `--file` 的 consumes/produces 契约），为 `REVERSE_FILE_TOOLS`（17 个）与 `PWN_FILE_TOOLS`（4 个）补齐文件契约，并补 3 个 Pwn 工具的 consumes；后续工作区继续扩展到 Crypto / Misc / Traffic 共 98 契约；`manifest.v2.json` 当前 **347 工具 / 98 契约 / 14 包 / `2.0.0-rc1`**。
- **Rust Plan 引擎（新增 `v2/core/src/plan_rev_pwn.rs` + 扩展 `plan.rs`）**：`CHAIN_METAS` 扩到 **19 条**（15 Web + 4 文件链：`reverse_flag_hunt` / `reverse_format` / `reverse_pack` / `pwn_triage`），支持别名归一化、本地文件路径识别与绕过 URL 校验/目标白名单、文件存在性校验与 `probe` 证据评分；`plan_execute_selected` 分发 Reverse/Pwn 阶段；`workspace.rs` writeup 支持 `target.file`。
- **Reverse 阶段**：`reverse_flag_hunt` 跑 `secret_scan` → 未命中则 `strings_scan --grep flag`，命中即 `FlagFound`；`reverse_format` 跑 `magic_sniff` / `rev_compiler_id` 识别 ELF/PE/PYC/WASM/Java/DEX/Mach-O/APK/ZIP/图片/文本等类型，按类型执行 follow-up（`rev_pyc_info`、`elf_parse`、`pe_parse`、`rev_wasm_info`、`rev_java_class`、`rev_dex_info`、`rev_macho_info`、`rev_apk_info`、`archive_probe`、`stego_check`、`strings_scan`、`entropy_map`、`upx_helper` 等）并写 `rev.kind/compiler/followups`；`reverse_pack` 跑 `rev_compiler_id` / `packer_id` / 熵值与 `upx_helper` 兜底。
- **Pwn 阶段**：`pwn_triage` 执行 `pwn_elf_checksec` → `secret_scan` → `pwn_elf_got_symbols` → `pwn_rop_find` → `pwn_pie_leak_plan` → `pwn_rop_planner`，产出 `pwn.arch / pwn.protections / pwn.strategy / pwn.gadget_count` 等事实并停在 `pwn_strategy` 决策卡：提供「按推荐生成 ret2libc 利用模板」「改用 ret2text 模板（直接覆盖返回地址）」「保留现场，手动调整」三项；选择模板后调用 `pwn_overflow_template` 把 `scripts/exp.py` 写入工作区并登记产物（`pwn.exp_path=scripts/exp.py`、`pwn.exp_style=ret2libc|ret2text`），manual 分支不再执行动作并保留现场。显式 `problem_type=pwn` 时只保留 Pwn 候选，避免 ELF 内嵌 flag 时被 `reverse_flag_hunt` 抢跑；文件模式探测耗尽时的分支文案/动作改为本地文件语义（不再给 SQLi 的「清空引号/改走时间盲注」）。
- **同工作区重跑隔离（真机复验修复）**：`Plan` 新增 `action_baseline` / `flag_baseline`（serde default），新 Plan 只同步基线之后的动作、只认本轮新增动作里的 flag；新 Plan 开始时清理上一轮 `rev.*` / `pwn.*` / `web.chain` / 不适用的 `target.*` 事实并清除旧 `flag` 事实；`plan_execute_selected` 完成 Done 后再次同步节点，把未执行的 pending 探测/骨架节点标为 Skipped（PYC 静态分流由 6/7 步变为 7/7 步 100%，不再残留「下一步·探测假设」）；`pwn_overflow_template` 完成后只认本次动作命中的 flag，不再把工作区历史旧 flag 串进当前 Plan 导致误报 `FlagFound`。
- **前端**：`types.ts` `WebChain` 追加 4 条文件链；`logic.ts` 新增 `FILE_CHAINS` / `ALL_CHAINS` / `isFileChain`、`FACT_HINTS` 补 `target.file/rev.*/pwn.*`、`expectedFactsForChain` 补文件链、`looksLikeLocalFilePath()` / `parseGlobalInput()` 支持本地路径（含扩展名/反斜杠并排除 scheme URL）、`PLAN_TYPE_OPTIONS` 追加 `Reverse · 本地文件逆向` / `Pwn · 本地 ELF 编排`（17 → 19 项）；`store.svelte.ts` 本地文件目标跳过 URL 校验与 `check_target` 白名单预检、切换 reverse/pwn 清空默认靶场 URL、新 Plan 开始时清空旧 toast；`PlanView.svelte` 目标标签改「目标 URL / 本地文件」、附件 label/placeholder 注明 ELF/PYC/APK、Done 显示「流程已完成」并在 `done / needs_decision / flag_found / failed` 时隐藏「继续执行」、flag 横幅只在当前 Plan 真正命中时高亮；`mock.ts` 支持本地文件 Reverse/Pwn 全流程（4 假设、flag_found、Pwn 决策卡、ret2libc/ret2text 生成 `scripts/exp.py` 并登记产物、manual 保留现场）；`rev-pwn.test.ts` 新增 6 个测试。
- **测试**：Rust core 全量 `cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **34 unit + 22 invariants = 56 passed / 0 failed**（invariants 122.46s）；新增 `plan_engine_pwn_template_ignores_previous_workspace_flag_and_stale_rev_facts`、`plan_engine_reverse_rerun_same_workspace_ignores_previous_actions_and_flags` 等回归，覆盖 Reverse flag hunt / PYC 静态分流（含 Done 后无 pending 节点断言）/ Pwn 决策与 ret2libc 模板 / 弱保护 ret2text 与 manual 分支 / 同工作区旧动作旧 flag 旧事实隔离；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`；前端 `npm test -- --run` → **54 passed（6 files）**，`npm run check` → **0 errors / 24 warnings**，`npm run build` 成功。
- **Windows 真机验收（PC-20261228QECA，2026-12-31，Tauri debug + 生产构建 `vite preview` 1420 + 临时 CDP）**：① 初始页题型下拉含 Reverse/Pwn 且自定义题型输入框保留，选 reverse/pwn 自动清空默认靶场 URL；② Reverse `sample.bin`（仅附件）→ `flag{rev_pwn_fixture_9a2c}`、5/5 步、`FlagFound`；③ 同工作区切换 `nflag.pyc` → `rev.kind=Python 字节码 PYC`、`rev.compiler=未识别/无签名匹配`、`rev.followups=magic_sniff, rev_compiler_id, rev_pyc_info`、7/7 步 100%「流程已完成」、无旧 flag 横幅；④ 切换到 Pwn `elf_hard_clean.elf` → 7/7 步停在「待选择」，`pwn.strategy=ret2libc`、`pwn.protections=PIE 开 · Canary 开 · NX 开 · RELRO Full RELRO · amd64`，左侧不再出现旧 `rev.kind`；选择「按推荐生成 ret2libc 利用模板」→ 8/8 步 100%「流程已完成」，status=done、flag=null、`pwn.exp_path=scripts/exp.py`、`pwn.exp_style=ret2libc`、artifacts 含 `scripts/exp.py`，无旧 flag 误报。截图 6 张存项目目录 `screenshots_rc1_rev_pwn/`（01 初始页、02 Reverse flag 命中、03 PYC 分流完成、04 Pwn 决策卡、04b 决策选项展开、05 exp.py 模板生成完成），`REPORT.md` 同步记录。
- **状态**：保持 `2.0.0-rc1`；未重新打包 MSI/zip、未发新 Release（14 包哈希仍指向 rc1 已发布构建）；本工作区功能已提交并推送 `v2` 分支，未动 `main`。

## rc1 后续工作区（未发版）— Crypto / Misc / Traffic 本地文件 Plan 编排

- **Manifest 文件契约**：`build_manifest_v2.py` 新增 `CRYPTO_FILE_TOOLS`（1：`crypto_unicode_escape`）、`MISC_FILE_TOOLS`（18）、`TRAFFIC_FILE_TOOLS`（20），全部绑定 `file_contract()`（`--file` consumes + `--json` produces）；`manifest.v2.json` 重建为 **347 工具 / 98 契约（Web 35 + Reverse 17 + Pwn 7 + Crypto 1 + Misc 18 + Traffic 20）/ 14 包 / `2.0.0-rc1`**，校验 98 个契约工具均确有 `--file` 参数。
- **Rust Plan 引擎（新增 `v2/core/src/plan_directions.rs` + 扩展 `plan.rs`）**：`CHAIN_METAS` 扩到 **22 条**（15 Web + 7 文件链：`reverse_flag_hunt` / `reverse_format` / `reverse_pack` / `pwn_triage` / `crypto_triage` / `misc_triage` / `traffic_triage`）；新增 `is_file_family()` 统一文件家族判断、`normalize_chain_hint` 支持 crypto/misc/traffic 别名、`LOCAL_FILE_EXTS` 扩到音频/视频/文档/归档/证书/enc/dat 等；`build_plan` 新增扩展名方向先验（traffic .32、misc .30、crypto .14 / 证书 .24），自动识别时对非扩展名主方向候选取 0.45 降权，避免 PNG/WAV/ZIP 被 `reverse_format` 的通用关键词 + 低 cost 抢跑；显式 `crypto/misc/traffic` 只保留对应的 triage 候选；新 Plan 清理 `crypto.* / misc.* / traffic.*` 旧事实，仍复用 action/flag 基线隔离。
- **Crypto 阶段**：读取文件 → 自动识别子类（RSA 参数哈希 / XOR / 哈希 / 编码·古典密码）→ RSA 走 `crypto_rsa_basic --action auto`（提取 n/e/c/p/q 与两组参数；hex 解码兜底；未命中继续 `crypto_rsa_wiener`，存在 n2/e2/c2 时 `crypto_rsa_shared_prime`，写 `crypto.rsa.n_bits/action/factored/ok`）；哈希走 `crypto_hash_id` → 已破解则 Done 写 `crypto.hash_alg/hash_plaintext`，否则 `crypto_hash_crack`；XOR 走 `crypto_xor_brute` single → repeating；编码/古典密码依次 `crypto_encoding_tool auto` → `crypto_base_variants auto` → `crypto_classical_cipher railfence auto` → `crypto_affine_playfair affine brute` → 纯 A/B 字母时 `bacon decode`；写 `crypto.encoding_chain / base_scheme / hit_encoding / followups`。
- **Misc 阶段**：`misc_file_magic` 识别载体（png/jpg/gif/bmp/wav/mp3/mp4/zip/pdf/pcap/text/unknown）并写 `misc.kind / magic`，按载体执行去重后的静态分诊链——PNG：`misc_png_chunk --lsb` → `misc_stego_bits bit0` → `misc_eof_scan` → `misc_strings_entropy` → `misc_bin_grep`；WAV：`misc_wav_lsb extract bits1` → `misc_morse_audio` → EOF/strings/bin_grep；ZIP / JPEG / MP3 / MP4 / PDF / TEXT 各走对应探测（zip_probe/eof、jpg_exif、mp3_id3、mp4_atoms、pdf_probe、空白隐写/条件 brainfuck 等），命中即 FlagFound，否则 Done。
- **Traffic 阶段**：`traffic_pcap_summary` 写 `traffic.format / packets / protocols`；`traffic_service_map` 写 `traffic.services / suspicious_services` → `traffic_secret_leak_scan` 写 `traffic.flag_count / secret_hits`，命中即 FlagFound；未命中时按端口/协议展开 HTTP（`http_extract / http_pairs / webshell_analyze / http_replay / http_blob_list`）、DNS、ICMP、FTP、TLS SNI/证书、ARP，再通用会话统计、TCP 流、扫描检测、心跳检测，最终 Done 写 `traffic.followups`。
- **前端**：`types.ts` `WebChain` 追加 3 条链（共 22 条）；`logic.ts` 新增 `FILE_CHAINS` 3 条（共 7 条文件链）、`FACT_HINTS` 补 `crypto.* / misc.* / traffic.*`、`expectedFactsForChain` 补三链、`isLocalFilePlanType()` 统一本地家族判断、`LOCAL_FILE_EXT_RE` 扩充音频/视频/文档/归档/证书，`PLAN_TYPE_OPTIONS` 追加 `Crypto · 本地文件密码编排` / `Misc · 隐写 / 媒体 / 归档分诊` / `Traffic · PCAP 流量分析与取证`（19 → 22 项，仍保留自定义输入框）；`store.svelte.ts` 切换本地文件题型时清空非本地 URL；`PlanView.svelte` 占位符/空状态/附件提示更新；`mock.ts` 新增 Crypto/Misc/Traffic mock 文件链（每链带 probe/步骤/flag/事实，Crypto 按关键词分 RSA/XOR/哈希/编码，Misc 按扩展名分 PNG/图片/音频/MP4/归档/PDF/文本）；`rev-pwn.test.ts` 与 `logic.test.ts` 补齐三链题型/标签/预期事实/路径解析/Mock 测试。
- **测试**：Rust core 全量 `cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **35 unit + 26 invariants = 61 passed / 0 failed**；新增集成测试 `plan_engine_crypto_encoding_affine_and_hash_end_to_end`、`plan_engine_crypto_rsa_and_xor_end_to_end`、`plan_engine_misc_png_wav_zip_text_end_to_end`、`plan_engine_traffic_http_flag_and_no_flag_deep_pipeline`（覆盖编码/base64 多重链、仿射、哈希 Done、180bit RSA、XOR key 0x42、PNG tEXt、WAV LSB、ZIP 注释、纯文本、HTTP flag 命中与无 flag 深链 Done，均断言 DAG 无环、无 pending、重建 Plan 清旧事实/旧 flag）；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`；前端 `npm test -- --run` → **58 passed（6 files）**，`npm run check` → **0 errors / 24 warnings**，`npm run build` 成功。
- **Windows 真机验收（PC-20261228QECA，2026-12-31，Tauri debug + 生产构建 `vite preview` 1420 + 临时 CDP）**：① 题型下拉含 Crypto/Misc/Traffic，自定义输入框保留，切 crypto/traffic 自动清空默认靶场 URL；② Crypto 显式题型 + `crypto_rsa_big.txt` → `flag{crypto_rsa_demo}`、3/3 步、`crypto.kind=RSA`、`crypto.rsa.n_bits=180`；③ 同工作区切 Misc `misc_stego.png` → `flag{misc_png_text_demo}`、3/3 步、`misc.kind=png`、旧 `crypto.*` 事实已清理；④ 同工作区切 Traffic `traffic_http.pcap` → `flag{traffic_http_demo}`、4/4 步、`traffic.protocols=TCP`、`traffic.services=http`、旧 `misc.*/crypto.*` 事实已清理；⑤ 自动识别 `crypto_classical_affine.txt` → crypto_triage 并行探测后多步编码/仿射链命中 `flag{hello_affine_demo}`、12/12 步；⑥ 自动识别 `misc_audio.wav` → misc_triage `misc_wav_lsb` 命中 `flag{misc_wav_lsb_demo}`、9/9 步。截图 6 张存项目目录 `screenshots_rc1_cmt/`（00 表单题型、01 Crypto RSA、02 Misc PNG、03 Traffic PCAP、04 Crypto affine 自动链、05 Misc WAV 自动链），`REPORT.md` 同步记录。
- **状态**：保持 `2.0.0-rc1`，未升版本号、未重新打包 MSI/zip、未发新 Release；本工作区功能已提交并推送 `v2` 分支，未动 `main`。

- **manifest SHA-256 回填**：`v2/manifest/build_manifest_v2.py` 增加可选哈希源 `v2/manifest/package_sha256.json`（`{"version":"2.0.0-rc1","assets":{asset:sha256}}`），生成 `manifest.v2.json` 时自动把 14 个包的 `sha256` 从 `null` 回填为对应附件的 SHA-256；`cargo run --manifest-path v2/core/Cargo.toml -- manifest-check` → `schema=2 tools=341 packages=14 version=2.0.0-rc1 OK`。
- **确定性发布包**：新增 `v2/packaging/build_release_packages.py`，按 manifest 包映射收集运行文件生成确定性 zip（固定时间 `2026-12-31 00:00:00`、路径排序、deflate 9），每个 zip 内置 `pack.json`，不把 `manifest.v2.json` 放进 zip 以避免自哈希循环。`core` 1 个 + `default` 7 个（web/pwn/crypto/reverse/misc/traffic/ai-security）+ `ondemand` 6 个（academy/cloud/chain/mobile/ops/full-offline），共 14 包；`full-offline` 覆盖 manifest 全部 341 个工具入口（396 文件 / 1,254,203 B）。全部 zip 通过 SHA-256 与 manifest 一致性、`testzip`、路径安全（无 `..`/绝对路径/冒号）校验。
- **Windows MSI**：`v2/app/src-tauri/tauri.conf.json` 设为 `productName: "CTFkit 2.0"`、`version: "2.0.0-rc1"`、`bundle.active: true`、`targets: ["msi"]`，WiX 3.14.1、`version: "2.0.0"`、`language: "zh-CN"`、`upgradeCode: "F5403F12-EFFE-4D4E-B6C9-7BF157222132"`；新增 `v2/packaging/stage_msi_resources.py` 把运行时资源暂存到 gitignore 的 `v2/packaging/msi_resources/`（392 files / 4,349,539 B，排除 `scripts/**/docs` 下历史乱码文件名，避免 WiX 代码页 936 `LGHT0311`）。最终安装包 `CTFkit-2.0.0-rc1-x64.msi`（8,462,099 B，SHA-256 `b8984ab2bd8a0670cac026522bdbf31a399e3c2706adcdd3edd9016861ca9a53`），安装到 `C:\Program Files\CTFkit 2.0`，与 1.x（`CTFkit 1.13.4`）并存互不破坏。
- **真机冒烟（PC-20261228QECA）**：
  - 静默安装 exit 0；ARP 显示 `CTFkit 2.0 / 2.0.0 / axiuci`，安装目录 395 files / 29,579,202 B，公共桌面与开始菜单快捷方式、卸载快捷方式齐全，1.x 快捷方式仍指向原 `javaw.exe`。
  - 干净 PATH（仅系统目录 + Python313）启动安装版 `ctfkit-app.exe`，窗口标题 `CTFkit 2.0 rc1`，响应式布局与三入口正常（截图 `screenshots_rc1_msi/06_installed_app_wide_window.png`、`05_installed_app_compact_window.png`）。
  - 安装目录 manifest 与仓库 manifest 字节一致（SHA-256 `d1f6e897…c286`），14 包 SHA-256 全部非空；以 `ctfkit-core --repo "C:\Program Files\CTFkit 2.0"` 从安装目录资源 + 安装目录 VulnLab 跑通 `xss`（17 事实，`flag{s2_xss_cookie_heist}`）与 `sqli_err`（14 事实，`flag{l4b_union_1s_e4sy}`），证明安装后的 scripts / sidecar / v2/tools 可独立运行。
  - 用安装目录 manifest 与发布 zip 对 6 个按需包（academy/cloud/chain/mobile/ops/full-offline）逐一执行 `install_from_file` → 校验 installed+verified+offline → `remove_package`，全部成功且缓存零残留（与 Tauri `package_import` 共用同一 core 实现）。
  - 静默卸载 exit 0：安装目录、ARP 项、公共桌面/开始菜单快捷方式全部移除；`CTFkit 1.13.4` ARP、1.x 安装目录与用户桌面快捷方式保留，`%LOCALAPPDATA%\com.better.ctfkit\packages` 保持空。
- **发布产物**：GitHub Release `v2.0.0-rc1`（预发布）附 `CTFkit-2.0.0-rc1-x64.msi` + 14 个 `ctfkit-2.0.0-rc1-*.zip` + `SHA256SUMS.txt`；14 包完整哈希同时回填在 `v2/manifest/manifest.v2.json` 与 `v2/manifest/package_sha256.json`。复现命令：
  ```powershell
  py -3 v2\packaging\build_release_packages.py --out releases_v2.0.0-rc1 --write-manifest-hashes
  py -3 v2\manifest\build_manifest_v2.py
  py -3 v2\packaging\stage_msi_resources.py
  cd v2\app; npm run tauri build -- --bundles msi
  ```
- **说明**：已安装 exe 无法用 `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` 注入 CDP（Tauri 覆盖 WebView2 参数），本机 `omni_device_use` 派发超时，因此安装版 GUI 验证采用真实桌面截图 + 安装目录资源后端全链路（核心 CLI/Plan）；安装与卸载日志见 `releases_v2.0.0-rc1\msi_install.log`、`msi_uninstall.log`。

## 2.0.0-rc1 节点收尾 — 版本统一、文档与 Windows 真机校验

- **版本统一**：前端 `package.json` / `package-lock.json` / `app.html` / `mock.ts` / `TopBar` / `layout.test.ts`，Tauri `Cargo.toml` / `Cargo.lock` / `tauri.conf.json` / `lib.rs`，Rust core `Cargo.toml` / `Cargo.lock` / `lib.rs` / `invariants.rs`，`build_manifest_v2.py`、`npu_backend.py`、`ARCHITECTURE.md` 全部从 `2.0.0-canary3` 升级为 `2.0.0-rc1`；窗口标题与页面 `<title>` 统一为 `CTFkit 2.0 rc1`；`manifest.v2.json` 重新生成（341 工具 / 29 契约 / 14 包 / `2.0.0-rc1`，资产名 `ctfkit-2.0.0-rc1-*.zip`）。
- **验证**：Windows Rust core `cargo test --lib` → **31 passed**；`manifest-check` → `schema=2 tools=341 packages=14 version=2.0.0-rc1 OK`；前端 `vitest` → **44 passed（views 10 / layout 6 / settings 3 / logic 25）**、`svelte-check` **0 errors / 24 warnings**、`vite build` 成功；VM Rust core 全量 → **31 unit + 14 invariants = 45 passed / 0 failed**；Windows 真机（PC-20261228QECA）`manifest_info` 返回 `version=2.0.0-rc1`、`tool_count=341`、`packages=14`、页面品牌版本 `2.0.0-rc1`，进程窗口标题与页面标题均为 `CTFkit 2.0 rc1`；验证后移除临时 CDP 配置并重建干净 `ctfkit-app.exe`，1420/8899/9222 端口已释放。详见 `screenshots_rc1_version/REPORT.md`。
- **发布状态**：rc1 已完成版本统一并发布预发布（见上节「2.0.0-rc1 打包与发布」）；未动 `main`。

## rc1 变更（2.0.0-rc1）— 原生保存 / 打开对话框

- **Rust / Tauri**：`v2/app/src-tauri/Cargo.toml` 新增 `tauri-plugin-dialog = "2"`（锁定 2.9.0），`lib.rs` 注册插件并新增三个 async 命令：`pick_save_path(suggested_name, filter_name, extensions, title?)`、`pick_open_path(filter_name, extensions, title?)`、`pick_folder_path(title?)`；使用插件阻塞 API 在异步命令线程中调用系统对话框，取消返回 `null`，`FilePath` 统一转字符串回传。
- **导出接入**：`export_exp(dest?)` / `export_writeup(dest?)` 仍先生成工作区产物（保证产物列表与编辑器有 `scripts/exp.py` / `writeup.md`），若传入用户选定路径则复制到该路径并返回绝对路径；不传时保持返回工作区相对路径，兼容旧调用。`save_zip` 仍支持手填路径直接保存，路径为空时前端弹原生保存框（默认名 `ctfkit-pack-YYYYMMDD-HHMMSS.zip`）。
- **前端交互**：`store.svelte.ts` 新增 `pickSavePath / pickOpenPath / browseZipDest`；`exportExp / exportWriteup` 先弹原生保存对话框（默认名与 .py / .md 过滤器），取消时 toast「已取消导出…」且不产生导出；`saveZip` 在路径为空时弹原生保存对话框、成功后回填 `zipDest`。产物面板 zip 行新增「浏览…」按钮（只选路径不保存），保留可见手填路径输入框；插件面板离线 zip 路径新增「浏览」按钮（原生打开框内筛选 `离线包 Zip (*.zip)` 并回填），仍保留手填输入框。
- **Mock / 测试**：`MockBackend` 支持三个 `pick_*` 命令（可注入 `dialogOverride` 模拟取消/选定路径）与 `export_exp/export_writeup` 的 `dest` 参数；`views.test.ts` 新增 4 个测试覆盖导出走保存框、取消不导出、zip 空路径弹窗/手填路径直存、产物与插件浏览按钮回填。前端 **44 passed（4 files：views 10 / layout 6 / settings 3 / logic 25）**；`svelte-check` **0 errors / 24 warnings**；`vite build` 成功。Rust core 未改动，沿用 canary3 基线 29 unit + 12 invariants = 41 passed。
- **Windows 真机复验（2026-12-31，PC-20261228QECA）**：`cargo build` 成功（仅 `.rsrc merge failure` 链接警告）。真机 CDP + Win32 对话框自动化实测：
  - 导出 `exp.py`：弹出系统保存框 `CTFkit · 导出 exp.py`，默认文件名 `exp.py`，过滤器 `Python 脚本 (*.py)`；保存到 `dialog_test_out\exp_dialog_ok.py`（2167 B）成功，编辑器自动打开工作区 `scripts/exp.py` 并载入内容；取消对话框时 toast「已取消导出 exp.py」且不新增产物。
  - 导出 `writeup.md`：弹出 `CTFkit · 导出 writeup.md`，默认 `writeup.md`，过滤器 `Markdown 报告 (*.md)`；保存 9781 B 外部文件，内容含 `flag{l4b_union_1s_e4sy}` 与 `orderby_probe`。
  - 保存做题包：`zipDest` 为空时弹 `CTFkit · 保存做题包`，默认 `ctfkit-pack-20261231-135553.zip`、过滤器 `Zip 压缩包 (*.zip)`；保存 `pack_dialog_ok.zip`（13064 B，11 entries：`writeup.md`、`scripts/exp.py`、`.ctfkit/facts.json` 等），`zipDest` 回填保存路径并 toast 保存成功；手填路径 `typed_zip_ok.zip` 直接落盘不弹窗。
  - 插件离线包：插件面板点击「浏览离线 zip 文件」弹 `CTFkit · 选择离线包 zip`，过滤器 `离线包 Zip (*.zip)`；选定 `test_payloads\academy-payload.zip` 后 `#pkg-offline-path` 回填该路径。
  - 截图存 Windows 项目目录 `screenshots_rc1_dialogs/`（6 张）；测试后已移除临时 CDP `additionalBrowserArgs` 并重建干净 `ctfkit-app.exe`，停止 Vite / VulnLab / 应用进程，1420/8899/9222 端口释放。
- **rc1 后续范围（本节点已完成项）**：rc1 已完成 MSI 打包、14 个方向/离线全量包附件与 manifest SHA-256 回填，并发布 `v2.0.0-rc1` 预发布；后续版本仍留待代码签名/自动更新、旧 1.x 数据导入（收藏 / runs / 学院靶场进度）、Windows 运行时 `py -3` 精确参数、`auto_scan` 纳入链、AI 助手与 AI Security 工作台、Reverse/Pwn 编排、真题回归集；NoSQL / CRLF / HDR 三条 Web 链已在 rc1 后续工作区接入（347 工具 / 35 契约 / 15 链，见上方新节，待统一验证打包）。

## rc1 变更（2.0.0-rc1）— 反射型 XSS 全自动链 `xss`

- **新工具 `xss_exploit`**（`v2/tools/web/13_xss/xss_exploit.py`）：投递 XSS 载荷并从反射响应抓 flag。内置 5 个 `document.cookie` 变体（`<script>document.cookie</script>`、闭合 script、`<img src=x onerror=document.cookie>`、`<svg onload=...>`、`Image` 外带），逐个尝试直至命中；`--payload` 自定义时只试自定义载荷（适合真实题外带回调）；同时支持 `--method GET/POST`、`--data`、cookie/header 与 `--json` 输出 `steps`（供导出独立 `exp.py` 完整重放请求）。未取到 flag 但载荷原样回显时 `ok=true` 保留证据（提示可能需要管理员访问/外带回调）。
- **Manifest**：`WEB_SCAN_TOOLS` 新增 `xss_scan → xss_exploit`（`xss_scan` 原脚本不动，补 JSON 契约）；`EXTRA_TOOLS` 新增 `xss_exploit`，`WEB_EXPLOIT_TOOLS` 定义备用载荷 `<img src=x onerror=document.cookie>`；`manifest.v2.json` 重新生成（**341 工具 / 29 契约 / 14 包 / `2.0.0-rc1`**）。
- **Solver**：`CHAINS` 扩到 11 条非 UNION 链，`chain_spec("xss")` 使用 `xss_scan → xss_exploit`（`defaults=[]` 让利用阶段自动轮询 5 个内置载荷，不先入为主锁死 `<script>`；备用载荷走 `img onerror`；重扫用 `all-params`）；`stage_web_scan → stage_web_exploit` 全自动；exp.py 导出走通用请求重放，保留 `document.cookie` 载荷。
- **Plan 引擎**：`CHAIN_METAS` 扩到 **12 条**（`xss`：probe `xss_scan`、exploit `xss_exploit`、成本 2、follow `[("xss_exploit", ...)]`）；`/vuln/xss` 路径特征、`xss/跨站脚本/跨站/反射型/document.cookie` 关键词与精确别名；`plan_probe_evidence` 增加 XSS 分支（原样回显 → 0.93/0.91，证据含反射载荷与命中参数）；LLM 反思系统提示词同步列出 `xss`。
- **前端**：`WebChain` 加 `xss`；`WEB_CHAINS` 新增 `XSS · 反射型跨站脚本`（`XSS`、默认靶场 `http://127.0.0.1:8899/vuln/xss?q=hi`、步骤 `xss_scan/xss_exploit/→ flag`）；`PLAN_TYPE_OPTIONS` 扩到 **14 项**（新增 `XSS`）；`FACT_HINTS` 更新 `web.chain/web.kind/web.scan_payload` 示例；MockBackend 的 `oneclick_web`、`chainMeta`、路径/关键词识别、`allChains`、`buildMockPlan` 同步支持 `xss`（`web.scan_payload=<script>alert(1)</script>`、`web.payload=<script>document.cookie</script>`、mock flag `flag{mock_xss_cookie_heist}`）；`tool_count` 与顶栏手动做题提示同步 341。
- **测试**：`invariants.rs` 将 `xss` 加入 `web_chains_end_to_end_on_local_lab`（动作顺序 `xss_scan → xss_exploit`、`web.kind=xss`、`web.payload` 含 `document.cookie`、`web.final_url` 指向 `/vuln/xss?q=` 且带载荷、exp.py 独立复现、writeup/zip），新增 `plan_engine_xss_chain_end_to_end`（Plan 自动识别 `xss`、DAG 无环、只扫描一次 `xss_scan`、不误走其它利用链、exp.py 复现）；`plan.rs` 单测新增 `normalize_chain_hint` 的 xss 断言与 `explicit_xss_url_detected_and_follow_node_ready`；manifest 契约断言 341 工具并把 `xss_scan/xss_exploit` 纳入 Web 链契约检查。
- **验证（VM 全量 + Windows 真机）**：
  - VM Rust core：`cargo test` → **31 unit + 14 invariants = 45 passed / 0 failed**；`manifest-check` → `schema=2 tools=341 packages=14 version=2.0.0-rc1 OK`。
  - Windows 前端：`vitest` **44 passed**（4 files：views 10 / layout 6 / settings 3 / logic 25，含 xss 链元数据/13→14 题型断言与 11 条非 UNION Mock 链全链）；`svelte-check` **0 errors / 24 warnings**；`vite build` 成功；`cargo build` 成功（仅 `.rsrc merge failure` 链接警告）。
  - **Windows 真机（PC-20261228QECA）**：Tauri 应用 Plan 页题型选择 `XSS`，目标 `http://127.0.0.1:8899/vuln/xss?q=hi`，首次授权确认后自动完成：`xss_scan` 命中「反射型 XSS（原样回显）」（`<script>alert(1)</script>`）→ `xss_exploit` 自动命中 `script cookie` 载荷 `document.cookie` 并取到 `flag{s2_xss_cookie_heist}`；Plan 状态 `flag_found`，**17 条事实**（`web.chain=xss`、`web.kind=xss`、`web.param=q`、`web.scan_name=反射型 XSS（原样回显）`、`web.scan_payload=<script>alert(1)</script>`、`web.payload=<script>document.cookie</script>`、`web.evidence=script cookie：...flag{...}`、`web.final_url=http://127.0.0.1:8899/vuln/xss?q=...document.cookie...`、`web.flag=flag{s2_xss_cookie_heist}`）；**4/24 请求、1095ms**，NPU 语义先验 3541ms（+0.044）、NPU LLM 反思 14300ms；通过 Tauri `export_exp` 导出 `xss_exp_ok.py`（1826 B），独立 `python` 运行输出 `[+] FLAG: flag{s2_xss_cookie_heist}`。截图存 Windows 项目目录 `screenshots_rc1_xss/`（1 张）；验证后移除临时 CDP 配置并重建干净 `ctfkit-app.exe`，停止 Vite / VulnLab / 应用进程，1420/8899/9222 端口释放。
- **版本与发布**：本步完成后已统一升级为 `2.0.0-rc1`（见顶部「节点收尾」）；提交并推送 `v2` 分支，未动 main、未打包 MSI、未发 Release。

## rc1 变更（2.0.0-rc1）— 报错注入全自动链 `sqli_err`

- **新链接入**：`v2/core/src/solver.rs` 增加 `sqli_err` 全自动链：`stage_err_payload` 调 `err_payload`，命中报错回显后归一化函数 tag（`mysql-extractvalue` → `extractvalue`，保留 `sqli.err_tag` 原始值、`sqli.err_func` 存归一化值）→ `stage_err_extract` 以 `what=flag`、`func=<归一化>`、`max=600` 调 `err_extract` 分段取 flag；无命中且 quote 非空时自动清空 quote 重试一次（数字型）；提取为空时按 `auto` 兜底换报错函数重试一次；失败给 2–3 个分支（数字型重试 / 改走布尔盲注 / 改走时间盲注）。
- **Plan 引擎**：`plan.rs` `CHAIN_METAS` 扩到 11 条（`sqli_err`：probe `err_payload`、成本 8、后续节点 `err_extract`）；`/vuln/err` 路径特征、`报错注入/报错/extractvalue/updatexml/error/err` 关键词与精确别名、数字型默认空引号、`plan_probe_evidence` 报错回显证据、`plan_execute_selected` / `plan_resume_node` / `plan_rerun_node` 续跑与重跑全部接入；Plan 真机自动识别 `sqli_err`，命中 flag 实测 4/24 请求（3 路并行探测 `err_payload` / `orderby_probe` / `ssti_scan` + `err_extract`，约 1s；含 NPU 语义先验 3761ms 与 NPU LLM 反思 13786ms）。LLM 系统提示词链列表同步加入 `sqli_err`。
- **导出**：`export_err_exp` 生成独立报错注入复现脚本（标准库 urllib，内置 extractvalue/updatexml/exp/geometrycollection 模板，分段 30 字符、最多 600 字符，自动打印 `FLAG`）；工作区 `scripts/exp.py` / writeup / 做题包 zip 全链路可导出。
- **Manifest 契约修复**：`build_manifest_v2.py` 中 `err_extract` 不再直接消费 `sqli.err_func`（原值 `mysql-extractvalue` 不属于脚本 `--func` 选项，直接执行步骤卡会 argparse 报错）；改由 solver 归一化后显式传 `--func`，单独执行时默认 `func=auto` 兜底；当时 `manifest.v2.json` 重建为 340 工具 / 27 契约 / 14 包（后续 XSS 补到 341 / 29；rc1 统一版本后为 341 / 29 / `2.0.0-rc1`）。
- **前端**：`WebChain` / `WEB_CHAINS` 新增 `sqli_err`（默认靶场 `http://127.0.0.1:8899/vuln/err?id=1`、`ERR`、选项占位 `what=flag; sql=...`）；`PLAN_TYPE_OPTIONS` 扩到 13 项（新增「SQLi · 报错注入」）；`FACT_HINTS` / `expectedFactsForChain` 支持 `sqli.err_func`、`sqli.err_value`；MockBackend 的 `oneclick_web` 与 `buildMockPlan` 增加 `sqli_err` 元数据、路径识别、关键词与事实回填。
- **验证（VM 全量 + Windows 真机）**：
  - VM Rust core：`cargo test` → **30 unit + 13 invariants = 43 passed / 0 failed**（新增 `plan_engine_err_chain_end_to_end`，并把 `sqli_err` 加入 `web_chains_end_to_end_on_local_lab`；含导出 exp.py 独立复现 flag、DAG 校验、`err_func` 归一化校验）；前半 30 unit / manifest-check `schema=2 tools=340 packages=14 version=2.0.0-canary3 OK`。
  - Windows 前端：`vitest` **44 passed**（4 files：views 10 / layout 6 / settings 3 / logic 25，含 `sqli_err` 元数据/期望事实/Mock 全链）；`svelte-check` 0 errors / 24 warnings；`vite build` 成功；`cargo build` 成功（仅 `.rsrc merge failure` 链接警告）。Windows 环境缺 Python `z3` 与一处既有 json 路径差异导致两个历史 invariant 失败，已用 VM 全量 43 passed 确认与本次改动无关。
  - **Windows 真机（PC-20261228QECA）**：Tauri 应用 Plan 页选择题型 `SQLi · 报错注入`，目标 `http://127.0.0.1:8899/vuln/err?id=1`，首次授权确认后自动完成：`err_payload` 命中 `mysql-extractvalue`/`mysql-updatexml`（回显 `5.7.44-lab`）→ `err_extract` 取到 `flag{l4b_union_1s_e4sy}`；Plan 状态 `flag_found`，14 条事实（`sqli.err_func=extractvalue`、`sqli.err_tag=mysql-extractvalue`、`sqli.err_value=flag{...}`、`web.chain=sqli_err`、`target.quote=""`），4/24 请求，步骤时间线显示「报错注入已自动分段取出 flag」；通过 `export_exp` 导出 `sqli_err_exp_ok.py`（2511 B），独立 `python` 运行复现 `[+] FLAG: flag{l4b_union_1s_e4sy}`。截图存 Windows 项目目录 `screenshots_rc1_sqli_err/`（1 张）；验证后移除临时 CDP 配置、重建干净 `ctfkit-app.exe`，停止 Vite / VulnLab / 应用进程，1420/8899/9222 端口释放。
- **版本与发布**：本步完成后已统一升级为 `2.0.0-rc1`（见顶部「节点收尾」）；提交并推送 `v2` 分支，未动 main、未打包 MSI、未发 Release。

## canary3 本次变更（插件包下载 / SHA-256 校验 / 本地缓存 / 离线导入）

- **Rust core 插件包模块（`v2/core/src/packages.rs`，新增 7 个单元测试）**：
  - `PackageStatus / InstalledMeta`：内置（core/default）/ 按需已安装 / 未安装 / 可更新 / 损坏状态，含版本、来源（builtin/download/offline）、路径、文件数、字节数、SHA-256、校验标记与安装时间。
  - 纯 Rust SHA-256（流式 `Sha256`，无新增依赖），校验 manifest 回填值或调用方显式提供的 64 位十六进制校验值；两者都没有时**拒绝安装**，校验失败绝不落盘。
  - `install_from_url`：按 `url_template`（`{version}`/`{asset}`）渲染 GitHub Releases 地址，也支持镜像 URL；通过系统 `curl` 参数数组下载（不经过 shell，Windows 隐藏控制台），限制 512MiB。
  - `install_from_file`：离线 zip 导入走同一校验与落盘流程；`remove_package` 只允许卸载 ondemand 包并清理目录与安装记录。
  - 安全解压 `extract_zip_safe`：拒绝绝对路径、`..`、盘符冒号、符号链接、空压缩包；限制 20000 文件 / 1GiB 解压体积；先解压到 staging，再替换旧目录（失败回滚），安装记录原子写入 `<id>.meta.json`。
  - 本地缓存目录：`CTFKIT_PACKAGE_DIR` 或 `app_local_data_dir()/packages`，布局 `<id>/` + `<id>.meta.json`。
- **Tauri 命令层（`v2/app/src-tauri/src/lib.rs`）**：`AppState` 增加 `pkg_dir`；新增 `package_status / package_install / package_import / package_remove / open_package_dir` 并注册；下载/导入在 `spawn_blocking` 中执行避免阻塞 UI；`manifest.rs` 的 `PluginPackage` 保留 `url_template` 字段供后端解析。
- **前端插件面板（`PluginPanel.svelte` + store/mock/types）**：
  - 按需包卡片显示已安装 / 未安装 / 可更新状态、版本、来源、文件数、大小与 SHA-256 前缀；支持「下载安装 / 更新 / 重新下载 / 卸载」。
  - 新增「离线包 / 镜像安装」卡片：目标按需包下拉、本地 zip 路径、自定义下载 URL、手动 SHA-256 输入与导入/安装按钮，可打开本地缓存目录。
  - manifest 未回填 `sha256` 时禁用一键下载并明确提示可用离线/镜像安装手动提供校验值；MockBackend 与 `views.test.ts` 新增 2 个 UI 流程测试（下载→卸载→离线导入→自定义 URL 安装；缺 SHA 禁用提示）。
- **验证（VM）**：Rust core `cargo test` → **29 unit + 12 invariants = 41 passed / 0 failed**（新增 packages 7 项：SHA 向量/流式、URL 与校验值规范化、状态、离线安装卸载、SHA 缺失/不匹配拒绝、zip-slip/空包拒绝、本地 HTTP 下载安装）；前端 `npx vitest run` → **40 passed（4 files：views 6 / layout 6 / settings 3 / logic 25）**；`npx svelte-check --tsconfig ./tsconfig.json` → **0 errors / 24 warnings**；`npx vite build` 成功；`manifest-check` → `schema=2 tools=340 packages=14 version=2.0.0-canary3 OK`。Python VulnLab 回归 25 passed / 0 failed。
- **Windows 构建校验**：本次执行时 Windows 真机（PC-20261228QECA）处于离线状态，未能做真机截图/交互复验；已在 VM 安装 `x86_64-pc-windows-gnu` 目标并用 `cargo check --target x86_64-pc-windows-gnu --manifest-path v2/app/src-tauri/Cargo.toml` 通过（覆盖 `package_*` 命令与 `AppState.pkg_dir` 类型/借用检查；资源编译用本地 stub windres 绕过，仅用于检查）。Windows 真机上线后需补：插件面板下载/离线导入/卸载交互与缓存目录落盘复验。
- **版本与发布**：版本统一到 `2.0.0-canary3`（前端 `package.json`/`package-lock.json`/`TopBar`/`mock`/`layout.test.ts`，Tauri `Cargo.toml`/`Cargo.lock`/`tauri.conf.json`/`lib.rs`，Rust core `Cargo.toml`/`Cargo.lock`/`lib.rs`/`invariants.rs`，`v2/docs/ARCHITECTURE.md`，`build_manifest_v2.py`），`manifest.v2.json` 重新生成（340 tools / 27 contracts / 14 packages / `2.0.0-canary3`）；改动提交并推送 `v2` 分支，未动 main，未打包 MSI、未发 Release。

## canary2 变更（历史节点 · 手动做题 / 靶场入口 + 靶场页优化 + CTF 真题精选）

- **三视图入口**：顶栏导航新增 `Plan / 手动做题 / 靶场` 三个 view tab（保留 Plan 为默认）；`Ctrl+K` 命令面板新增「切换到 Plan 工作台」「打开 手动做题（工具库）」「打开 靶场（VulnLab）」「启动/停止本地靶场」。手动做题与靶场使用全宽工作区（不渲染 Plan 的事实黑板/产物侧栏，顶栏也只在 Plan 显示对应按钮），840×500 小窗口下不再被侧栏挤窄；靶场顶部进度卡与下一关推荐在 840 宽并排展示。
- **手动做题（`ToolboxView.svelte`，原 1.x 工具库体验）**：启动时通过 `manifest_tools` 拉取 340 个工具；左侧搜索 + 方向筛选，右侧工具描述 / 何时用-需要-产出 / 参数表单；所有 select 参数同时提供可见自定义输入框，自定义非空优先于下拉预设（空字符串可显式传 `""`）；支持 check / number / textarea / file 与高级参数折叠；等价命令行预览与 Rust `resolve_argv` 一致（覆盖值 > 契约 facts > 契约 default > manifest default）；运行前对 URL 做格式校验与白名单 `check_target`，未授权先弹 AuthDialog，确认后直接执行；结果卡展示状态/耗时/exit/实际命令/stdout/stderr/flag/写回事实；支持重置参数。
- **本地靶场（`LabView.svelte` + Tauri 后端）**：头部显示未启动 / 运行中（内置）/ 运行中（外部）+ 端口提示，支持一键启动、停止、刷新、打开靶场首页；离线态给出启动按钮、真题入口与命令行说明。运行态展示学习进度条、下一关推荐（可一键「查看本关」或「用 Plan 打」）、搜索 + 分类/难度/完成状态筛选的 54 关列表与关卡详情（故事、提示、阶段 2 提示、打开题目页 / 用 Plan 打这关 / 看题解 / 复制地址、Flag 提交表单与内联结果）。真实模式拉取 `/challenges`、`/api/progress`、`/api/next`，POST 关卡打开时提示改用抓包/手动 POST，不允许「用 Plan 打」；初始选中 `/api/next` 推荐的下一关而不是列表第一关。
- **CTF 真题精选（7 条官方入口）**：`labRefs.ts` 内置 CyLab Security Academy（原 picoCTF）、OverTheWire Bandit、PortSwigger Web Security Academy、CTFHub 技能树、攻防世界 XCTF、NSSCTF、BUUCTF，每个卡片有方向/难度/说明、官方入口按钮（`open_external` 仅允许 `http(s)` 且长度 ≤2048）和可选的本地靶场热身关跳转；明确标注只汇总入口、不搬运题面与附件。
- **VulnLab Web 首页重做（`scripts/web/lab/vuln_lab.py`）**：`render_index()` 改为现代暗色卡片 UI，服务端渲染全部 54 关；新增搜索框 + 分类/难度/状态筛选、学习进度条、每关难度/分类/两阶段/路径/故事/提示/已完成标记、底部「CTF 真题精选」卡片区，以及 `/guide`、`/progress`、`/mistakes`、`/challenges` 链接；新增 `GET /lab.js`（筛选 + 拉取 `/api/progress` 标记已过关）避免首页内联 `<script>` 破坏既有安全断言；`_send`/`_send_redirect` 增加 CORS 头并支持 `OPTIONS` 预检；`POST /api/submit` 的 wrong 响应补充 `challenge_id`，前端同时兼容旧版服务端无该字段的情况。
- **Tauri / Rust 扩展（`src-tauri/src/lib.rs`）**：新增 `manifest_tools / lab_status / lab_start / lab_stop / open_external` 命令并注册；`AppState.lab` 保存内置 `LabProcess`，`lab_start` 校验端口 ≥1024、用运行时探测到的 Python 启动 `scripts/web/lab/vuln_lab.py --port <port>`（cwd `scripts/web`，Windows 隐藏控制台，轮询 3.5s 等端口），`lab_status` 同时识别内置进程与外部 8899 服务；`lab_stop` / 退出事件清理内置进程（Windows 用 `taskkill /T /F` 杀进程树，避免 `py` launcher 留下占用端口的子进程）；`open_external` 校验 scheme/长度/危险字符后调用系统默认浏览器（Windows 用 `explorer` 避免 `cmd` 解析 `&`）。
- **未提交修复合并说明**：上一轮工作区中的「新建/初始化工作区 LLM 配置自动重放」修复与本次新功能一起纳入 canary2 提交（详见 `progress.md`）。
- **验证（VM）**：前端 `npx vitest run` → **38 passed（4 files：views 4 / layout 6 / settings 3 / logic 25）**；`npx svelte-check --tsconfig ./tsconfig.json` → **0 errors / 24 warnings**；`npx vite build` 成功；VulnLab 回归 `test_r29_lab.py 7 + test_r30_lab_story_stages.py 6 + test_r32_flag_submit_progress.py 4 + test_r45_academy_arena.py 4 + test_r46_arena_crypto_pwn.py 4 = 25 passed / 0 failed`；Rust core `22 unit + 12 invariants = 34 passed / 0 failed`；`manifest-check` → `schema=2 tools=340 packages=14 version=2.0.0-canary2 OK`。
- **验证（Windows 真机，PC-20261228QECA）**：`cargo build` 成功（仅链接期 `.rsrc merge failure` 警告）。Tauri + Vite + VulnLab 真机 CDP 复验：顶栏三入口切换正常，手动做题页展示 340 工具，select 参数带自定义输入框，预览命令行符合契约默认；填入 `http://127.0.0.1:8899/vuln/get?id=1` + `param=id` 运行 `orderby_probe`，经首次授权弹窗确认后真实执行成功（279ms，`first_bad=4`、`columns=3`，写回事实 `sqli.columns` / `sqli.first_bad`）。靶场页真实拉取 54 关 / 0/54 进度 / 推荐 robots，搜索过滤 1/54；切到 SQLi 关卡提交错误 flag 出现内联警告与错题 toast，提交正确 flag 后进度 1/54、已完成标记出现（测试后已删除测试进度与错题文件恢复 0/54）；「用 Plan 打这关」跳转 Plan 且目标 URL 预填、题型 `sqli` 生效；真题精选 7 卡正常；外部靶场停止后离线态正常，Tauri 一键启动内置 VulnLab（pid 12144）并加载 54 关，点停止后端口 8899 释放且无残留 `vuln_lab.py` 进程；浅色主题 / 命令面板新命令 / `open_external` 拒绝 `javascript:` 均已验证。验证结束后还原临时 CDP 配置、重建干净 `ctfkit-app.exe`，停止 Vite/ctfkit-app/VulnLab 并释放 1420/8899/9222 端口；真机截图存 Windows 项目目录 `screenshots_feature_views/`。
- **版本与发布**：版本统一到 `2.0.0-canary2`（前端 `package.json`/`package-lock.json`/`app.html`/`TopBar`/`mock`/`layout.test.ts`，Tauri `Cargo.toml`/`tauri.conf.json`/`lib.rs`，Rust core `Cargo.toml`/`Cargo.lock`/`lib.rs`/`invariants.rs`，`v2/docs/ARCHITECTURE.md`，`build_manifest_v2.py`，`tools/npu/npu_backend.py`），`manifest.v2.json` 重新生成（340 tools / 27 contracts / 14 packages / `2.0.0-canary2`）；改动提交并推送 `v2` 分支，未动 main，未打包 MSI、未发 Release。

## canary1 变更（历史节点 · 稳定性预检）

- **版本统一**：前端 `package.json` / `app.html` / `TopBar` / mock / 测试、Tauri `Cargo.toml` / `tauri.conf.json` / `lib.rs`、Rust core `Cargo.toml` / `Cargo.lock` / `lib.rs`、`invariants.rs`、manifest 构建脚本与 `v2/docs/ARCHITECTURE.md` 全部从 `2.0.0-beta5` 升到 `2.0.0-canary1`，窗口标题同步为 `CTFkit 2.0 canary1`；`v2/manifest/manifest.v2.json` 重新生成（340 工具 / 27 个 Web/SQLi 契约 / 14 个插件包 / `2.0.0-canary1`）。
- **NPU 子进程超时治理**：`runner.rs` 新增 `run_command_with_timeout(cmd, stdin_bytes, timeout_s)`——`try_wait()` 轮询 + 独立 stdout/stderr 读取线程避免管道死锁，超时 `kill()` 并返回「NPU 后端超时（Xs）已终止」；`call_npu()` 使用请求的 `timeout_s`（默认 30s，钳制 1..900）。新增 `run_command_with_timeout_reads_stdin_and_stdout`、`run_command_with_timeout_kills_hung_process` 两个单元测试。
- **LLM / NPU 启用状态持久化与提示修正**：`store.svelte.ts` 的 `LS.npu` 持久化 `enabled`，`app.init()` 恢复 `llmEnabled`；设置保存 toast 根据是否配置 LLM 模型路径显示「模型调用失败时自动回退」/「未配置 LLM 模型时自动回退」，不再固定误写「模型缺失时自动回退」。新增 `src/lib/settings.test.ts`（jsdom）2 个测试。
- **新建 / 初始化工作区自动重放 LLM 配置（canary1 真机复验观察项修复，未升版本号）**：`store.svelte.ts` 抽出 `buildLlmConfig()` / `pushLlmConfig()`，`applyLlmConfig()` 复用同一路径；`init()` 恢复 `localStorage.ctfkit.npu` 后若 `llmEnabled` 为真立即向后端新 session 重放 `plan_llm_config`，`newWorkspace()` 与 `closeWorkspace()` 内 `workspace_new` 后同样静默重放（失败仅 toast 警告，不阻断初始化/工作区创建）。`settings.test.ts` 扩到 3 个测试（init 重放、保存文案、新建/关闭重放与未启用不重放）。修复后前端 `vitest 34 passed`、`svelte-check 0 errors / 22 warnings`、`vite build` 成功；**Windows 真机复验**：应用重启后不点「保存并应用」直接生成 Plan → 语义先验 `ok onnx-openvino · NPU` 1270ms + LLM 反思 `ok openvino · NPU` 13054ms，命中 `flag{l4b_union_1s_e4sy}`；新建临时工作区后直接生成 Plan → 1171ms / 13676ms 均 `ok`、命中 flag；关闭并清理工作区后直接生成 Plan → 1983ms / 14582ms 均 `ok`、命中 flag。截图存 Windows 项目目录 `screenshots_fix_workspace_llm/`。按累计 3 个 bug 再统一升 patch 的规则，本次修复先保留在工作区，未升版本号、未提交推送、未发 Release / MSI。
- **验证**：Rust core `22 unit + 12 invariants = 34 passed / 0 failed`；前端 `vitest 33 passed`（3 个测试文件）、`svelte-check 0 errors / 22 warnings`、`vite build` 成功；`manifest-check` 340 tools / 27 contracts / 14 packages / `2.0.0-canary1` OK；**Windows 真机复验通过**：窗口标题 `CTFkit 2.0 canary1`、`manifest_info` 版本 `2.0.0-canary1` / 340 tools / 14 packages；设置超时 3s 时 NPU LLM 调用约 3.07s 被终止并回退算法引擎（模型事件 `NPU 后端超时（3s），已终止`），`sqli_bool` Plan 仍 10/10 步、4/24 req、命中 `flag{l4b_union_1s_e4sy}`；恢复 30s 后语义先验（NPU 1520ms）与 LLM 反思（NPU 20378ms）均成功并命中 flag；`enabled` 写入 `localStorage.ctfkit.npu` 且重启应用后开关与路径恢复；保存 toast 在已填/未填 LLM 模型路径时分别为「模型调用失败时自动回退」/「未配置 LLM 模型时自动回退」，不再出现「模型缺失」。详见 `progress.md`。

## beta5 主要交付（历史节点）

- **GUI 全面重构（Codex × DeepSeek Harness）**：暗色默认改 Codex 深蓝黑终端工作台（`#0e1116/#11151c` + 局部 `#63a8f8` 蓝，无暖光晕/重玻璃）；浅色改 Harness 中性白/浅灰（`#f5f7fa/#ffffff` + 黑主按钮 + `#4176e6` 蓝）；圆角 token 3/6/9/12/14/20、0.5px 发丝线、等宽命令/输出/diff 块；顶栏紧凑化、设置 5 页签卡片化、命令面板输入行置顶、Plan 步骤时间线优先/候选默认折叠、DAG 小屏全屏 + 自适应缩放、事实黑板去大色块。
- **QA P0/P1 修复**：首次授权后正确继续 `plan_start`（不再报“当前工作区没有 Plan”）；命令面板进入动画不再上移裁切；Mock/真实 `write_file` 回写同构快照（保存编辑器不再冲空黑板/动作流/flag）；非法 URL 中文校验；授权弹窗 Esc + 焦点圈定 + 自动聚焦；输入控件打字时 Ctrl+K 不误触；CLI 公网扫描二次确认、`--authorize` 语义、`--opt`/导出失败退出码；M1 网络错误分类/全局墙钟预算、时间盲注预算统计、布尔盲注过早拒绝、upload/xxe 自模拟 flag 泄漏；M3 信号中断/启动残留工作区清扫；B3 导出路径相对化；编辑器 JS 用 `node`、空内容校验、预算持久化与边界钳制、Toast 关闭按钮。
- **beta5 增补（P1 + NPU + 页面减密）**：
  - **`sqli_bool` P1**：链名优先精确匹配（`sqli_bool`/`sqli_time` 不再被 `sqli` 抢先），Plan 通用探测对数字型参数自动 `quote=""` 重试；VulnLab 显式/自动 `sqli_bool` 均 **4/24 req 命中 `flag{l4b_union_1s_e4sy}`**。
  - **可选 NPU / 本地模型（Windows 真机 NPU 推理已验证）**：`tools/npu/npu_backend.py` 支持 `probe / llm / semantic-score`，探测 Windows `Get-PnpDevice -Class ComputeAccelerator` 与 OpenVINO / OpenVINO GenAI / ONNX Runtime OpenVINO EP；Plan 新增本机 OpenVINO 后端、设备选择、语义先验（仅参与排序 ≤±0.05，不判 flag），缺模型/驱动自动回退 CPU 或词面 `lexical-fallback`，失败归零不阻塞算法；设置页新增 `LLM / NPU` 状态与配置。**Windows Intel AI Boost 真机实测**：OpenVINO 2025.4.1 + OpenVINO GenAI 2025.4.1.0 + onnxruntime-openvino 1.24.1；`Qwen2.5-1.5B-Instruct-int4-ov` 由 NPU 执行 LLM 反思，`bge-small-zh-v1.5` ONNX 由 `onnx-openvino · NPU` 执行语义先验，真实 Tauri Plan 命中 `flag{l4b_union_1s_e4sy}`；修复 `tokenizers >= 1.0` 编码 API 兼容，安装提示固定为实测兼容组合（OpenVINO 2026.x 与 ORT 1.24.1 ABI 不兼容）。
  - **信息密度开关（默认简洁 / 完整）**：顶栏「简洁/完整」按钮、设置外观页「信息密度」卡片、Ctrl+K 命令；左侧事实板简洁模式只留 ≤5 条关键事实 + 折叠其余/缺失；Plan 首屏改为**步骤进度优先 Hero**（进度条/完成数/百分比/当前或下一步），任务设置收进「编辑任务」；设置/产物/授权/命令面板/插件等页面同步隐藏次要说明与元数据。
- **验证**：Rust core `20 unit + 12 invariants = 32 passed / 0 failed`；前端 `vitest 31 passed`、`svelte-check 0 errors / 22 warnings`、`vite build` 成功；`manifest-check` 340 tools / 14 packages / 2.0.0-beta5 OK；VulnLab Web 回归 **21/21 命中**（11 条 Plan + 10 条直链，含 `sqli_bool` 4/24）；Playwright 1280×800 暗/浅 × 简洁/完整 4 组 0 pageerror（Hero 简洁 162px vs 完整 220px，事实 5 vs 10）；**Windows 真机 beta5 复验通过**：显式 `sqli_bool` 4/24 req 14708ms、auto 7/24 req 1313ms，均命中 `flag{l4b_union_1s_e4sy}`；简洁 Hero 163px / 事实 5 vs 完整 221px / 事实 15，设置/命令面板/产物面板/DAG（17 节点 16 边）/导出 zip（11871B）/跨重启持久化均通过；**Windows NPU 真机推理通过**：CLI `llm`/`semantic-score` 均走 NPU（Qwen2.5-1.5B-int4 约 9–33s、bge-small-zh 约 2.3–3.2s），真实 Tauri Plan 的模型事件 2 条均显示 `NPU`（语义先验 3204ms 影响 8 候选，LLM 反思 13979ms），显式 `sqli_bool` 4/24 req、auto 7/24 req 均命中 flag；真机发现的窗口标题 beta3、NPU 占位符双反斜杠、`tokenizers >= 1.0` 兼容与安装提示版本固定已修复（未升版本号；标题/占位符已在 v2 提交，本次 NPU 兼容修复与验证记录也已提交推送 v2 分支），并将 `package.json`/`Cargo.toml` 元数据描述同步为 beta5。详见 `progress.md`。仍不打包 MSI、不发 Release（B1 暂缓）。

## beta2 基线交付（保留）

### 1) 通用 Plan 视图 + 算法引擎（SQLi 端到端 → Web 全链）

- **Plan = 多假设并行的 Plan DAG**：每个候选漏洞链是 `Hypothesis`（评分 / 置信度 / 代价 / 响应差异 / 人工优先级 / 剪枝原因），每个探测/利用/导出步骤是 `PlanNode`，依赖、失败回溯、分支用 `PlanEdge` 表达；`validate_dag` 校验引用与无环。
- **证据评分 + 剪枝**：`utility = clamp(0.45×响应差异 + 0.40×置信度 + 0.15×(1 - cost/(cost+5)) + 0.05×人工优先级, 0, 1)`；每轮取前 `max_candidates_per_round` 个候选并行探测，落败/被拒假设写可解释 `prune_reason`，最高分者选为 `Selected` 执行；主链分数距最高 ≤0.15 时优先主链。
- **最佳优先 + 失败回溯**：`plan_execute_frontier` 先探测候选，选中最佳执行；支持 `plan_select_hypothesis` / `plan_resume_node` / `plan_rerun_node`（可带 `quote=""` 等 override 换策略重跑），失败自动回溯已支持候选或 LLM 语义分支。
- **预算模型**：默认 `max_parallel=3`、`max_candidates_per_round=8`、`max_requests=24`、`max_duration_s=180`、`max_cost=40`；超预算暂停并给出 3 选项 `budget-continue` / `budget-narrow` / `budget-stop`；`plan_set_budget` 可在设置中热改。
- **可关闭 LLM 反思**：默认 `enabled=false`；配置 OpenAI 兼容 endpoint/model/api_key/env 后，在候选耗尽或执行失败时生成观察反思与语义分支假设（可被实际探测）；调用失败自动回退算法引擎，不影响解题。
- **求解器接口**：sidecar `solver` 探测 z3 / sympy 并求解（`--probe` / `--spec`），Rust `Session::solver_probe/solver_solve`，为 Crypto/Reverse/Pwn 约束建模预留统一入口；缺依赖给出 `install_hint`（本机 z3 5.5.0 可用，sympy 缺失时明确提示）。
- **通用 Plan 视图**：中栏默认**单栏严格对齐步骤卡时间线**；步骤卡展示假设、评分/置信度/代价、剪枝原因、命令/stdout/stderr/flag、依赖与覆盖参数；DAG 通过**抽屉 / 全屏**切换（不是单独页、不是双栏）；输入区已去掉 SQLi 专属大表单，改为通用「目标 URL / 附件 / 题型（17 项预设 + 同屏自定义输入，自定义优先）」。
- **15 条 Web 链全部经 Plan 引擎实测 `flag_found`**：`sqli` / `sqli_bool` / `sqli_time` / `sqli_err` / `xss` / `ssti` / `cmd` / `lfi` / `ssrf` / `xxe` / `upload` / `noalnum` / `nosql` / `crlf` / `hdr`（详见 `docs/BETA2_SCOPE.md`、rc1 `sqli_err` 与 `xss` 记录及上方「rc1 后续工作区」）。

### 2) GUI 设计系统（beta2 为 Raycast 风；beta5 已重构为 Codex × DeepSeek Harness，见上）

- **视觉（beta5 新基准）**：暗色默认 Codex 深蓝黑（`#0e1116/#11151c`）+ 局部蓝 `#63a8f8`；浅色 Harness 中性白/浅灰（`#f5f7fa/#ffffff`）+ 黑主按钮 + `#4176e6`；圆角 3/6/9/12/14/20、0.5px 发丝线、无暖光晕/重玻璃、等宽代码输出；统一 primitives（`.btn/.icon-btn/.input/.select/.chip/.card/.tabs/.dialog/.drawer/.palette-dialog/.switch/.toast/.step-card/.hyp-card/.branch-card/.fact-item/.code-block/.empty-state/.kbd`）。
- **密度**：全局「信息密度」简洁（默认）/完整开关 + 「界面间距」紧凑/舒适两档；简洁模式每页只留关键内容，完整模式展示全部元信息与说明。
- **动效**：150–300ms spring 过渡（hover 光晕/焦点环、抽屉滑入、候选评分条动画、步骤卡 stagger/展开、弹窗/命令面板入场）；设置提供「减少动效」开关，并尊重 `prefers-reduced-motion`。
- **顶栏**：居中全局输入栏/全局入口（Ctrl K）+ 右侧纯图标快捷按钮（新建、关闭清理、主题、插件、设置，tooltip 提示）；左侧面板切换/工作区信息/品牌版本；小屏自动隐藏文字不换行裁切。
- **命令面板（Ctrl K）**：Raycast 风；空查询列出全部命令；输入 URL/本地路径/题目描述实时解析 chips（目标 / 附件 / 描述），首项「用此输入生成 Plan（一把梭）」，已有 Plan 时提供「用此输入重新规划（换策略）」；↑↓ / Enter / Esc 键盘操作。
- **四大区域统一重做**：顶栏与三栏边界（1280×800@150% / 1366×768 / 1080p / 2K 响应式不裁切）、事实黑板（分组 / 缺失 chips / 空状态 / 增删改）、动作流与表单（通用输入、Plan 步骤卡、分支方案卡、命令输出块对齐与长文本省略/展开）、产物/脚本/插件/设置/命令面板/弹窗（Lucide 图标替换混杂 emoji，flag 保留；统一焦点态/hover/滚动条/toast）。
- **设置弹窗 5 页签**：外观（主题/密度/减少动效）、算法预算、LLM 反思、求解器与运行时、工作区（root/白名单策略/关闭清理/导出）。

### 3) Web 全链补齐（保留）

- 15 条 Web 链：`sqli`（UNION）、`sqli_bool`（布尔盲注全自动）、`sqli_time`（时间盲注全自动）、`sqli_err`（报错注入全自动）、`xss`（反射型 XSS 全自动）、`ssti`、`cmd`、`lfi`、`ssrf`、`xxe`、`upload`、`noalnum`、`nosql`（操作符注入）、`crlf`（响应头注入）、`hdr`（LDAP/XPath 注入）。
- 扫描 → 利用固定链 + flag 自动抓取 + `web.*` 事实回填 + 导出 `exp.py` / `writeup.md` / 做题包 zip；失败/分支点固定 2–3 方案。
- Runner 支持 `--json <文件>` 输出模式（契约 `json_file_arg`）；`time_engine` timeout 900s。
- 新增 Web 链工具脚本（`v2/tools/web/`，rc1 后续已含 6 个 Nosql/CRLF/HDR 工具与 `13_xss/xss_exploit.py`，共 20 个 `.py` 含 `wc.py`/`noalnum_common.py`）+ 共享 `wc.py`；不污染 1.x manifest。
- VulnLab 新增 `/vuln/upload` + `/uploads/<name>`、`/vuln/noalnum?code=`、`/vuln/ldap?user=`、`/vuln/xpath?user=`（不加入 1.x 关卡表）。
- 修复 `scan_hit` 假阳性：移除“仅凭 payload 非空判命中”，避免 `noalnum_scan` 在 `/vuln/bool` 误报抢跑；数字型参数盲注自动默认空引号。

### 4) Windows 真机兼容修复（保留，不回退）

- `detect_python()` 无参，按 `python3 → python → py` 执行 `-c "import sys; print('ctfkit-py%d' % sys.version_info[0])"`，实测输出 `ctfkit-py3` 避开 App Execution Alias 假成功。
- `v2/app/src-tauri/Cargo.toml`：`ctfkit-core` 路径 `../../core`；`crate-type = ["staticlib","rlib"]`（去 cdylib，规避 GNU PE ordinal>65535）。
- 补齐 `v2/app/src-tauri/icons/icon.ico`；`tauri.conf.json` 默认 840×500 / min 760×460。
- Rust setup `fit_window_to_work_area` 按 monitor `work_area` + `scale_factor` clamp 并居中。
- 响应式布局：`>=1400` 三栏；`>=760` 左+中（右抽屉）；`<760` 仅中（左右抽屉 + backdrop）。
- `secrets.rs` 清理顶层未用 import；`bundle.active=false`，beta 阶段不产出 MSI。

## 目录结构

```
v2/
├── README.md                  # 本文件
├── progress.md                # beta1 → beta5 进度与验证记录
├── docs/
│   ├── ARCHITECTURE.md        # 架构（Plan 引擎 / DAG schema / IPC / 设计系统 / 状态机）
│   ├── BETA1_SCOPE.md         # beta1 范围、已知限制
│   └── BETA2_SCOPE.md         # beta2 算法/Plan/GUI + Web 全链范围与验收
├── manifest/
│   ├── build_manifest_v2.py   # 1.x manifest → manifest.v2.json 生成器
│   └── manifest.v2.json       # schema=2，当前工作区 347 工具 / 98 个 Web/Reverse/Pwn/Crypto/Misc/Traffic 契约 / 14 个插件包（已发布 rc1 附件为 341 工具构建）
├── core/                      # Rust core（ctfkit-core 2.0.0-rc1，库 + CLI）
│   ├── src/{lib,facts,flags,policy,manifest,packages,runner,workspace,solver,plan,plan_rev_pwn,plan_directions,ai,main}.rs
│   └── tests/invariants.rs    # 26 个集成不变量测试（Plan 引擎/预算/优先级/重跑/求解器/LLM mock/AI chat mock server/Web 全链 + Reverse/Pwn/Crypto/Misc/Traffic 文件链）
├── sidecar/
│   └── ctfkit_sidecar.py      # Python sidecar（exec / run-script / probe / llm）
├── tools/
│   ├── web/                   # v2 Web 链脚本（含 09_nosql、19_hdr、13_xss 等 20 个 .py）+ wc.py
│   ├── npu/npu_backend.py     # beta5：本机 NPU 探测 / OpenVINO LLM / 语义先验（失败自动回退）
│   └── solver/solver_iface.py # z3 / sympy 求解接口
└── app/                       # Tauri 2 + SvelteKit（Svelte 5 + TS + Vite）+ Lucide 图标
    └── src/lib/               # aiProviders.ts / aiSecurity.ts / AiAssistantView.svelte / AiSecurityView.svelte（AI 助手 / AI Security）
    ├── src/                   # 路由、Raycast 组件、store、mock 后端、logic/DOM 测试
    └── src-tauri/             # Tauri 2 Rust 壳（IPC 命令、退出清理、AI Key 凭据存储）
```

## 本地运行 / 构建

### 0. 前置

- Python 3.10+（必需；Windows：`winget install Python.Python.3.12`）
- Node.js 20+（前端构建 / JS 用户脚本；Windows：`winget install OpenJS.NodeJS.LTS`）
- Rust stable（<https://rustup.rs>）；Windows 构建 Tauri 需要 WebView2 + MSVC Build Tools；Linux 需要 `webkit2gtk-4.1`、`gtk+-3.0` 开发包。
- 可选求解器依赖：`pip install z3-solver`（z3）；`pip install sympy`（sympy，缺失时设置页/CLI 给出安装提示）。
- 可选本机 NPU 依赖（Windows Intel AI Boost 实测兼容组合）：`pip install openvino==2025.4.1 openvino-genai==2025.4.1.0 onnxruntime-openvino==1.24.1 tokenizers`；LLM 目录需为 OpenVINO IR（如 `OpenVINO/Qwen2.5-1.5B-Instruct-int4-ov`），语义模型为 sentence-embedding ONNX + `tokenizer.json`（如 `bge-small-zh-v1.5`）。OpenVINO 2026.x 与 `onnxruntime-openvino==1.24.1` 的 ABI 不兼容，会报 provider 加载失败。
- 应用**不随包内置便携 Python**：启动时系统探测 Python/Node，缺失时提示安装命令。

### 1. 无 GUI 跑核心 CLI（VM 已验证）

```bash
# 仓库根目录；启动本地靶场 127.0.0.1:8899
python3 scripts/web/lab/vuln_lab.py --port 8899 &

cd v2/core
export PATH="$HOME/.cargo/bin:$PATH"
cargo build
./target/debug/ctfkit-core --repo ../.. manifest-check
./target/debug/ctfkit-core --repo ../.. probe

# 通用 Plan 引擎一把梭（自动识别链 / 多假设评分 / 预算 / 导出）
./target/debug/ctfkit-core --repo ../.. plan \
  --url "http://127.0.0.1:8899/vuln/get?id=1" --authorize --export-exp --writeup --json

# 指定题型 / 附件 / 描述 / 预算 / 非交互选分支
./target/debug/ctfkit-core --repo ../.. plan \
  --url "http://127.0.0.1:8899/vuln/ssti?name=guest" \
  --type auto --desc "模板注入" --authorize --json
# 预算暂停示例：--budget-requests 1 会 exit 4 并输出 budget_exhausted 选项；
# 加 --choose budget-continue 继续，--choose budget-stop 停止；时间盲注需 timeout ≥120s

# 旧 Web 链 / SQLi 命令保留（兼容 beta1/beta2 回归）
./target/debug/ctfkit-core --repo ../.. web --chain ssti \
  --url "http://127.0.0.1:8899/vuln/ssti?name=guest" --authorize --export-exp --writeup

# 求解器接口
./target/debug/ctfkit-core --repo ../.. solver --probe
./target/debug/ctfkit-core --repo ../.. solver \
  --spec '{"backend":"z3","smt2":"(declare-const x Int)(assert (= (+ x 2) 5))(check-sat)(get-model)"}'

# 退出码：0=命中 flag；3=需要授权；4=需要选择分支/预算暂停；1=失败
```

### 2. 前端独立开发 / 浏览器演示（VM 已验证）

```bash
cd v2/app
npm install        # 含新增 lucide-svelte
npm run dev        # http://127.0.0.1:1420
```

普通浏览器打开时 `src/lib/api.ts` 回退到 `MockBackend`（顶栏显示「浏览器演示模式（Mock）」），可完整演示 Raycast UI、通用 Plan 视图、DAG 抽屉/全屏、主题/密度/减少动效、设置页签、授权弹窗、分支选择、导出等（不发送真实请求）。真实执行在 Tauri 内。

```bash
npm run check      # svelte-check：0 errors / 10 warnings（仅 Svelte 5 {@const} deprecation）
npx vitest run     # 30 passed（logic 24 + DOM/layout 6）
npm run build      # adapter-static 产出 v2/app/build
```

### 3. Tauri 桌面原型（Windows 本机 / 有 WebKitGTK 的 Linux）

> VM 环境无 `webkit2gtk-4.1`/`gtk+-3.0` 开发包、无 sudo，因此 `src-tauri` 未能在 VM 内编译；`ctfkit-core`、sidecar、前端已在 VM 内构建并测试通过。Tauri 壳代码按 Tauri 2 标准写法提供，首次在 Windows 本机编译时如遇 API 小差异请按报错微调。

```powershell
# Windows PowerShell（仓库根目录）
cd v2\app
npm install
$env:CTFKIT_REPO = (Resolve-Path ..\..).Path
npm run tauri dev            # 开发运行（Vite 1420 + Tauri 2）
# 或只构建前端 + Tauri 可执行（--no-bundle 不产出安装包；正式安装包用下方 MSI 构建）
npm run tauri build -- --no-bundle
# rc1 正式 Windows MSI（先准备运行时资源 staging；WiX 3.14.1 缓存于 %LOCALAPPDATA%\tauri\WixTools-3.14.1）
py -3 ..\packaging\stage_msi_resources.py
npm run tauri build -- --bundles msi
# 产物：v2\app\src-tauri\target\release\bundle\msi\CTFkit 2.0_2.0.0-rc1_x64_zh-CN.msi
```

Linux（具备依赖时）：`sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev patchelf` 后 `cd v2/app && npm install && CTFKIT_REPO=$(realpath ../..) npm run tauri dev`。

## Windows 本机验证与截图方式

> 仓库更新在 `v2` 分支；本机验证前先拉取最新 `v2`（若已有本地副本，先 `git fetch` + `git checkout v2` + `git pull`，再 `npm install` 更新 `lucide-svelte`）。

1. 启动靶场：`python scripts/web/lab/vuln_lab.py --port 8899`。
2. 构建与回归：
   ```powershell
   cd v2\core; cargo test -- --test-threads=1
   cd ..\app; npm install; npm run check; npx vitest run; npm run build
   $env:CTFKIT_REPO = (Resolve-Path ..\..).Path; npm run tauri build -- --no-bundle
   ```
3. 启动应用（`npm run tauri dev` 或 `target\release\ctfkit-app.exe`），按下列项验证并截图：
   - **窗口/缩放**：默认 840×500 与最小 760×460 在 work_area 内居中不超出；1280×800@150%、1366×768、1920×1080、2560×1440 下顶栏不换行裁切、三栏/双栏/单栏切换正确；Windows 显示设置 150% 缩放下字体/图标清晰。
   - **外观**：暗色默认（暖炭+珊瑚）；顶栏切换浅色；设置→外观切「舒适」与「减少动效」，观察 drawer/弹窗/评分条动效与关闭后静止。
   - **顶栏/命令面板**：顶栏居中全局输入 pill + 右侧纯图标按钮 tooltip；`Ctrl+K` 呼出命令面板，输入 URL/路径/题目描述看到解析 chips 与「生成 Plan」。
   - **Plan 视图（暗/浅各截一张）**：中栏单栏步骤卡（严格对齐）；候选假设卡展示评分/置信度/代价/剪枝原因；点 DAG 按钮出右侧抽屉与全屏，节点/边/高亮/回溯虚线正常；点分支选项/调整优先级/换策略重跑可用。
   - **事实黑板**：分组、缺失 chips、空状态、添加/编辑/删除对齐；长文本换行合理。
   - **产物/脚本/插件/设置/弹窗**：Lucide 图标无混杂 emoji；内置编辑器保存/运行；设置 5 页签（外观/算法预算/LLM 反思/求解器与运行时/工作区）；授权弹窗与 toast 样式统一。
   - **10 条链真机端到端**：`/vuln/get?id=1`、`/vuln/bool?id=1`、`/vuln/time?id=1`（约 90–100s，预算 180s 内）、`/vuln/ssti?name=guest`、`/vuln/cmd?host=127.0.0.1`、`/vuln/path?file=readme.txt`、`/vuln/ssrf?url=http://example.com/`、`/vuln/xxe`、`/vuln/upload`、`/vuln/noalnum?code=1`。
   - **非注入分支**：`/easy/comment?x=1` → 候选耗尽给 2–3 选项（重试最佳 / 切换盲注 / 手动），切盲注/手动/换策略重跑不崩溃。
   - **截图方式**：Windows 可用 `Win+Shift+S` 区域截图，或 PowerShell `Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('%{PRTSC}')` 截活动窗口到剪贴板后粘贴保存；保存到 `v2/screenshots/windows-beta2/`（建议命名 `dark-plan-1280x800-150.png` 等）发回即可。
4. 若有 Tauri 编译/API 报错或 UI 视觉问题，请贴报错文本和截图，我按 Windows 真机结果继续修。

## 测试

```bash
# Rust core：35 单元 + 26 集成（自动拉起本地 vuln_lab 随机端口；含 Plan 预算/优先级/重跑/求解器/LLM mock/AI chat mock server + 7 条本地文件链）
# Rust：36 unit + 26 invariants = 62 passed
cd v2/core && PATH="$HOME/.cargo/bin:$PATH" cargo test -- --test-threads=1

# 前端：25 logic + 3 settings + 6 DOM/布局 + 10 视图/靶场/插件/rc1 对话框回归（views.test.ts）+ 4 AI 助手/AI Security（ai-views.test.ts）+ 10 Reverse/Pwn/Crypto/Misc/Traffic 文件链（rev-pwn.test.ts）= 58 passed + 类型检查 + 生产构建
cd v2/app && npm run check && npx vitest run && npm run build

# VulnLab 相关回归：7 + 6 + 4 + 4 + 4 = 25 passed
python3 tests/test_r29_lab.py && python3 tests/test_r30_lab_story_stages.py && python3 tests/test_r32_flag_submit_progress.py && python3 tests/test_r45_academy_arena.py && python3 tests/test_r46_arena_crypto_pwn.py

# 1.x 回归（验证 1.x 未破）：7 + 9 passed
python3 tests/test_r29_lab.py && python3 tests/test_manifest.py
```

## 版本与发布规则

- 当前版本：**2.1.0-rc1（候选版 rc，预发布）**（rc1 系统巡检修复：`unicode_extract` 编码归一与 GBK 多字节抽取修复、`capstone_dump` 架构校验、遗留单短横线参数不再拼成 `---n`、`flag_hunt` 契约清理、select 自定义输入框与数字输入 `.trim()` 修复；功能冻结，仍 363 工具 / 115 契约 / 14 包 / 30 题回归；Python 37 passed / Rust 84 passed / 前端 75 passed；Windows MSI + 14 包已发布）。
- 推进节奏：`2.0.0-beta1 → beta2 → beta3 → beta5 → 2.0.0-canary1 → 2.0.0-canary2 → 2.0.0-canary3 → 2.0.0-rc1 → 2.0.0-rc2 → 2.0.0 → 2.0.1 → 2.1.0-beta1 → 2.1.0-beta2 → 2.1.0-beta2.1（补丁版 patch） → 2.1.0-beta3（D Reverse 深度 + Pwn 堆） → 2.1.0-beta4（D 内核 QEMU + 整合） → 2.1.0-beta4.1（补丁版 patch：beta4 巡检修复） → 2.1.0-beta5（次版本 minor：内核利用路线与 exp 模板增强） → 2.1.0-rc1（当前，候选版 rc：巡检修复与收口） → 2.1.0`。
- 已在关键节点打标签并发布安装包；**`v2` 分支已发布 `v2.1.0-rc1` GitHub 预发布（rc，Windows MSI `CTFkit-2.1.0-rc1-x64.msi` + 14 个 zip + SHA256SUMS.txt），未动 main**；beta1 / beta2 / beta2.1 / beta3 / beta4 / beta4.1 / beta5 与 2.0.1 / 2.0.0 及 rc1 / rc2 历史发布记录保留在下方。
- 补丁沿用「累计修满 3 个 bug 再统一升 patch 并发布」；预发布链中的补丁使用 SemVer 预发布补丁号（如 `2.1.0-beta2.1` / `2.1.0-beta4.1`）；新增工具/新功能与 beta/canary/rc 节点升 minor 或按关键节点发布。
- 如需复现 2.1.0-rc1 发布件：`python v2\packaging\build_release_packages.py --out releases_v2.1.0-rc1 --write-manifest-hashes` → `python v2\manifest\build_manifest_v2.py` → `python v2\packaging\stage_msi_resources.py` → `cd v2\app && npm run tauri build -- --bundles msi`；发布目录内 `SHA256SUMS.txt` 覆盖 MSI 与 14 个 zip。预发布版 WiX 版本需为数字（`2.1.0`），应用/manifest 版本保持 `2.1.0-rc1`。

## 已知限制

- `src-tauri` 未在 VM 编译（缺 WebKitGTK/GTK 系统库）；Tauri 新增 `plan_*` / `solver_*` 命令与高 DPI UI 需 Windows 真机验收。
- Windows 本地 clone `beta5\ctfkit-beta5` 已同步 `2.1.0-beta1` 并完成安装验收：安装版窗口标题 `CTFkit 2.0`、ARP `2.1.0`、安装目录 manifest（`version=2.1.0-beta1 / 347 工具 / 99 契约 / 14 包 / 0 空哈希`，SHA-256 `26793e5e…cad908`）与仓库一致；真实点击第 6 tab「档案」、1.x 导入向导扫描/确认导入合成数据并落盘 3 条档案；2.0.1 / 2.0.0 历史验收记录保留在 `screenshots_v2.0.1_accept/`、`screenshots_v2.0.0_accept/REPORT.md`，beta1 验收日志/截图见 `screenshots_v2.1.0-beta1_accept/REPORT.md`。rc1 / rc2 的安装与验收记录保留在「2.0.0-rc1 / 2.0.0-rc2 打包与发布」及 `screenshots_rc1_msi/REPORT.md`、`screenshots_rc2_accept/REPORT.md`；2.1.0-rc1 验收日志/截图见 `screenshots_v2.1.0-rc1_accept/REPORT.md`。旧 beta1 clone `ctfkit_v2_local\ctfkit` 保留为历史副本；开发调试可用 `beta5\ctfkit-beta5\v2\app\src-tauri\target\debug\ctfkit-app.exe`（配合 `v2\app` 的 `npm run dev` 1420 端口），日常使用请安装发布页的 MSI。
- 靶场历史进度文件按旧 LabManager 约定位于 `scripts/web/lab_progress.json`，新 Tauri `lab_start` 使用相同 cwd（`scripts/web`）；若从仓库根手动运行 `vuln_lab.py`，进度/错题文件会落在当前 cwd，请注意保持同一工作目录。
- LLM 反思默认关闭，真实远端 LLM 仅按 OpenAI 兼容协议对接（VM 用本地 mock 验证）；本机未装 sympy，仅验证缺失提示。
- 时间盲注加速已随 `2.1.0-beta1` 落地：`time_engine --workers` 默认 3 并行 + `sleep<0.5s` reliable 3 中位数；本机默认 Plan `/vuln/time?id=1` 全链 38.75s（time_calibrate 2.4s + time_engine 35.56s），旧串行约 90–100s。`sqli_time` 默认预算 180s，余量充足；更小延迟仍建议显式调整 `sleep`/`workers` 并用演示靶场验证。
- 插件包下载 / SHA-256 校验 / 本地缓存 / 离线导入 / 卸载已接入；`2.1.0-beta1` 的 `manifest.v2.json` 14 个包 `sha256` 已全部回填并与 `releases_v2.1.0-beta1` 内 14 个 zip 实测一致，下载/离线导入后均走同一校验流程；`sha256` 缺失时仍会禁用下载并提示手动提供校验值（便于后续节点/自定义包）。当前 363 个工具仍随仓库内置，按需包缓存用于离线分发与后续扩展加载。
- 原生保存 / 打开对话框、报错注入链 `sqli_err` 与反射型 XSS 链 `xss` 已随 `2.0.0-rc1` 接入；NoSQL / CRLF / HDR 三条链、AI 助手 / AI Security 攻防工作台、Reverse/Pwn/Crypto/Misc/Traffic 本地文件 Plan 编排与 20 题真题回归集（含 3 个真题修复）随 `2.0.0-rc2` 纳入并随 **`2.0.0` 正式版**发布（347 工具 / 98 契约 / 15 条 Web 链 + 7 条文件链）；**`2.1.0-beta1`** 已接入旧 1.x 数据只读导入/做题档案/工具收藏、`auto_scan` 纳入 Plan 前置体检与 `time_engine` 并发提速，真题回归扩到 30 题、契约 99；XSS 链的盲打/管理员外带场景需通过 `--payload` 自定义回调载荷，默认全自动面向反射型/响应含 flag 的题；代码签名/自动更新仍为后续范围；环境探测与更新（beta2）、Reverse 深度与 Pwn 堆（beta3）、内核 QEMU 编排与整合（beta4）均已完成；beta4 自动巡检 7 个内核 QEMU / Plan 问题已随补丁版 `2.1.0-beta4.1` 修复并发布；内核利用路线评分与 `exp.c` / `notes.md` 模板增强随 `2.1.0-beta5` 发布（5 路线 + `--vuln` + `kernel.route_reason`）；`2.1.0-rc1` 完成功能冻结前巡检修复（`unicode_extract` 编码、`capstone_dump` 架构校验、遗留单短横线参数、`flag_hunt` 契约、数字输入 `.trim()`）并发布预发布；本机未装真实 QEMU 与 capstone，分别用 dry-run / stub capstone 验证，`exp.c` 未做 gcc 编译验证。