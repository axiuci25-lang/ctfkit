# CTFkit 2.0.0-beta1 范围与已知限制

> beta1 定位：**可运行原型**（beta = 很不完善）。验收重点 = SQLi 端到端闭环 + 三栏工作区真实可点（黑板 / 动作流 / 产物脚本 / 导出 writeup 都能演示），不是纯视觉 mock。

## 已实现（beta1 交付范围）

### 1. 分支与工程骨架
- 独立分支 `v2`；`main` 保持在 `8d7f077`（v1.14.0）未做任何修改；1.x Kotlin/Compose/Miuix 源码、脚本库、历史全部保留。
- `v2/core`：crate `ctfkit-core` 2.0.0-beta1（库 + CLI `ctfkit-core`）。
- `v2/sidecar/ctfkit_sidecar.py`：Python sidecar（exec / run-script / probe）。
- `v2/manifest/build_manifest_v2.py` + `manifest.v2.json`（schema=2，331 工具，13 个 SQLi 契约，14 个插件包元数据）。
- `v2/app`：Tauri 2 + SvelteKit（Svelte 5 + TypeScript + Vite + adapter-static）。

### 2. 新外壳（Tauri 2 + SvelteKit）
- Linear 风格视觉：近黑画布、1px hairline、靛蓝→青渐变点缀、克制微动效；暗色默认 + 浅色主题。
- 三栏可折叠工作区：事实黑板 | 动作流 | 产物与脚本；1080p/2K 三栏、1366×768 自动折叠右栏（抽屉/双栏）、更窄单栏。
- `Ctrl+K` 命令面板（10 个命令、键盘导航）。
- 授权白名单弹窗（首次授权 / 越界二次确认）、运行时探测与安装引导展示、插件包面板（14 个包 + 分发元数据）。
- 内置代码编辑器（文本域 + 等宽字体）：打开产物 / 编辑 / 保存 / 运行（Python/JS）/ 未保存提示。
- 浏览器环境自动回退 Mock 后端（顶栏有明确标识），便于无 Tauri 时演示与单测。

### 3. Workspace / FactStore / Runner v2 / manifest v2
- 临时工作区（默认）：`close()`、`Drop`、应用退出事件三处清理；持久工作区保留现场。
- 事实黑板：可改（来源=user）、可删、`facts_written` 回写、缺失提示（`SQLI_EXPECTED_FACTS`）。
- Runner v2：cwd=工作区、自动 `--json`、sidecar 提取带日志 stdout 中的 JSON、produces 映射（含 `when`/`transform`）、flag 正则、产物登记、动作记录持久化。
- 白名单：首次授权写入工作区 `policy.json`；公网扫描二次确认；被拦截时写 `blocked` 动作且不执行脚本；`run_tool` 直接调用同样拦截。
- SQLi 13 个工具契约（consumes/produces/next/branches）；6 个关键示例事实均被消费：`target.url/param/quote/comment`、`sqli.columns`、`sqli.echo_col`，并产出 `sqli.tables`、`sqli.columns.users`、`flag` 等。

### 4. SQLi 一把梭闭环（真实可跑）
- 对 `scripts/web/lab/vuln_lab.py` 的 `/vuln/get?id=1` 实测：
  `orderby_probe → union_probe → union_extract(tables) → union_extract(columns users) → union_extract(data users.flag) → flag{l4b_union_1s_e4sy}`，5 步全部 ok。
- 失败/无回显/无 flag 时停在决策点，给 2–3 个方案（数字型重试 / UNION 自动扫列 / 布尔盲注；err_payload / bool_compare / time_calibrate；err_extract / bool_engine / flag_hunt）；方案可点执行并续跑。
- 导出 `exp.py`：独立标准库脚本，针对靶场实测能复现 flag；可在内置编辑器修改、保存、运行并回写黑板。
- 导出 `writeup.md`（事实 + 每步命令 + stdout/stderr + flag + 白名单 + 产物）与做题包 zip（writeup.md + .ctfkit 状态 + scripts/exp.py + artifacts）。

### 5. 测试与验证（VM 实测）
- Rust：9 个单元测试 + 6 个集成测试全部通过（临时工作区清理 ×3、白名单拦截 ×1、SQLi 端到端 ×1、分支 2–3 方案 ×1、manifest 契约 ×1、sidecar JSON 提取 ×1）。
- 前端：`vitest` 10 个测试通过；`svelte-check` 0 errors / 0 warnings；`vite build`（adapter-static）成功。
- Python sidecar：`py_compile` 通过；真实 lab 调用验证。
- CLI 端到端：`ctfkit-core sqli --authorize --export-exp --writeup --zip` 对本地 lab 返回 0 并输出 flag；导出的 exp.py 独立运行复现 flag；zip 内含 writeup.md / facts.json / scripts/exp.py 且 writeup 含 flag。

### 6. 文档
- `v2/README.md`、`v2/docs/ARCHITECTURE.md`、`v2/docs/BETA1_SCOPE.md`（本文件）、`v2/progress.md`。
- 版本号：`ctfkit-core`、`src-tauri`、`app/package.json`、manifest `app.version` 统一为 `2.0.0-beta1`。

## 未完成 / 后续 beta 范围（按已确认规划）

| 项 | 状态 | 计划 |
|---|---|---|
| 方向包 / 离线全量扩展包下载 + SHA-256 校验 + 本地缓存（GitHub Releases 附件） | 仅元数据（`packages[]` 含 asset/url_template，sha256 待发布回填） | beta2 接入下载器、哈希清单、缓存目录、离线安装 |
| 旧数据首次启动可选导入（1.x 收藏 / runs；学院靶场按需包后导入进度） | 未实现 | beta2/beta3 |
| 原生保存对话框（writeup / zip / 打开做题包） | 未接（手动路径或工作区默认） | beta2（`tauri-plugin-dialog`） |
| Windows 本机 Tauri 编译与运行验证 | VM 缺 WebKitGTK/GTK 开发包、无 sudo，未能编译 `src-tauri`；`ctfkit-core`/sidecar/前端已实测 | 在 Windows 本机执行 README 的 `npm run tauri dev` 验证并修 API 差异 |
| 运行时探测 Windows `python3 → python → py -3` 回退 | 仅调用 `python3` | beta2 |
| 插件/打包链：MSI、图标、bundle 资源打包（当前 `bundle.active=false`，原型需 `CTFKIT_REPO`） | 未做 | 关键节点发布前按 beta→canary→rc→2.0.0 补齐 |
| AI 助手（自备 API Key OpenAI/DeepSeek + 本地 Ollama/llama.cpp，默认关闭） | 仅 Key 存储后端（Windows Credential Manager / 环境变量，支持清除）+ 探测信息；对话功能未接 | beta2/beta3 |
| AI Security 攻防双模式（防御自查 + 攻击端工作台：提示注入/文档投毒/Tokenizer/黑箱后门/模型文件/MCP 审计；真实 LLM 端点 + 本地模拟靶） | 仅方向包元数据与 1.x 既有脚本可被 Runner 调用 | 专项 beta |
| Reverse：Ghidra headless 编排 + 多载体 triage（Wasm/Flutter/Godot/Android 等） | 未做 | 专项 beta |
| Pwn：经典栈堆 + 内核 QEMU 编排（不做 V8/KVM 首版） | 未做 | 专项 beta |
| 外部能力探测：WSL / Docker / SSH 弹窗选择并记住；缺依赖只给安装命令 | 仅 Python/Node 探测 | beta2 |
| 非 SQLi（报错/布尔/时间盲注）完整一把梭自动化 | 分支可执行，但未做全自动逐位提取闭环（沿用现有工具的参数） | beta2 |
| 每方向 2–3 道轻量公开真题回归集（≤100MB 随包内置） | 未内置 | beta2（复用调研报告中的真题线索） |
| Pwn/Crypto/Reverse/Misc/Traffic 工作台与方向化 manifest 契约 | 工具可经 `run_tool` 通用执行；仅 SQLi 13 工具带完整契约 | 按方向逐步补 |
| 沙箱/签名/安全加固、自动更新 | 未做 | 发布前 |

## 已知限制（beta1 使用须知）

1. **仅 SQLi 闭环做了端到端验收**；其他方向目前只能通过通用 `run_tool`（无事实绑定契约）运行现有脚本。
2. **Tauri 壳未在 VM 编译**：`v2/app/src-tauri` 依据 Tauri 2 API 编写，需在 Windows 本机（或装有 webkit2gtk-4.1/gtk+-3.0 的 Linux）首次编译验证；`bundle.active=false`，不产出安装包。
3. **原型运行依赖仓库布局**：`scripts/` 与 `v2/` 同仓；桌面原型需设置 `CTFKIT_REPO`（后续打包时改为内置资源）。
4. **Windows 上 Python 可执行名**：当前 Runner 固定 `python3`；若 Windows 无 `python3` 命令，需先加别名或等 beta2 自动回退。
5. **浏览器模式是 Mock**：`npm run dev` 直接开浏览器看到的是演示数据，不会真正请求靶场；真实执行请用 Tauri 或 `ctfkit-core` CLI。
6. `src-tauri` 的 AI Key 存储仅在 Windows 编译启用 `keyring`（Credential Manager）；非 Windows 为进程内存 + 环境变量，不落盘。
7. 未做真实网络下载 / 自动更新 / 代码签名；对公网目标执行扫描必须经过二次确认，但无速率限制与审计日志。