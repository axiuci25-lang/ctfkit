# CTFkit 2.0 — `v2` 分支（2.0.0-beta1 原型）

> 本目录（`v2/`）是 CTFkit 2.0 的**原型**，位于独立分支 `v2`。
> `main` 分支保持 1.14.x 稳定版完全不动；1.x 的 Kotlin Compose/Miuix 界面、脚本库、历史均未删除、未修改，随时可回退。
> 按用户确认：旧 Kotlin 界面采用「先做 Tauri 原型再决定」——等 beta1 原型验收后再决定是否彻底切换。

## beta1 做了什么（验收重点：SQLi 端到端闭环 + 三栏工作区真实可点）

- **新桌面壳**：Tauri 2 + **SvelteKit（Svelte 5 + TypeScript + Vite，adapter-static 静态适配器）**。
  - Linear 风格：近黑画布 `#0a0b0d`、1px hairline、单一强调色（靛蓝 → 青渐变点缀）、克制微动效。
  - 暗色默认 + 高质量浅色双主题（顶栏一键切换）。
  - 三栏可折叠工作区：左「事实黑板」｜中「动作流」｜右「产物与脚本（内置代码编辑器）」。
    1080p/2K 自动三栏；1366×768 自动折叠右栏为抽屉（双栏）；更窄折叠为单栏。
  - `Ctrl+K` 命令面板；授权目标白名单确认弹窗（首次授权 / 越界二次确认）。
- **Rust core**（`v2/core`，crate `ctfkit-core` 2.0.0-beta1）
  - 临时工作区（默认，关闭应用或关闭工作区即清理）、持久工作区；
  - 事实黑板 `FactStore`（键值 + 来源 + 时间 + 缺失提示，可手动改/删）；
  - 授权目标白名单 `Policy`（首次确认后 host 入当前工作区白名单；公网扫描二次确认；扫描类默认限本机/私网靶场；被拦截不执行）；
  - manifest v2（331 工具，SQLi 13 个工具补齐 `consumes/produces/next/branches` 契约）；
  - Runner v2（白名单校验 → Python sidecar 执行，cwd=工作区 → 解析 `--json` 写回事实 → flag 正则 → 产物登记）；
  - SQLi 一把梭状态机 `Session`（探测 → orderby → union_probe → union_extract tables/columns/data → flag；失败/无回显/无 flag 时停下给 2–3 个方案）；
  - 导出 `writeup.md`（事实+命令+输出+flag）、做题包 `zip`、独立可运行的 `exp.py`。
- **Python sidecar**（`v2/sidecar/ctfkit_sidecar.py`）：只负责执行现有 Python 工具与用户 Python/JavaScript 脚本；从带日志的 stdout 中提取最后一个顶层 JSON；探测 Python/Node 运行时并给出安装命令（不内置便携 Python）。
- **manifest v2 构建脚本**（`v2/manifest/build_manifest_v2.py`）：从 1.x `scripts/manifest.json` 生成 `manifest.v2.json`，声明插件包元数据（核心 + Web/Pwn/Crypto/Reverse/Misc/Traffic/AI Security 七大默认方向 + 学院/云/链/移动/运维按需包 + 离线全量扩展包，统一走 **GitHub Releases 附件**分发，应用内下载+SHA-256 校验在 beta2 接入）。
- **真实可跑的 SQLi 一把梭闭环**：对本地靶场 `scripts/web/lab/vuln_lab.py`（`/vuln/get?id=1`）实测跑通：
  `orderby_probe → union_probe → union_extract tables → columns(users) → data(users.flag) → flag{l4b_union_1s_e4sy}`，
  事实自动带入下一工具，命中 flag 写回黑板并弹出横幅，可导出 `exp.py`、在内置编辑器修改/运行，导出 `writeup.md` 与做题包 zip。

## 目录结构

```
v2/
├── README.md                  # 本文件
├── progress.md                # beta1 进度与验证记录
├── docs/
│   ├── ARCHITECTURE.md        # 架构说明（组件/数据流/IPC/契约/策略/状态机）
│   └── BETA1_SCOPE.md         # beta1 范围、已知限制与未完成项
├── manifest/
│   ├── build_manifest_v2.py   # 1.x manifest → manifest.v2.json 生成器
│   └── manifest.v2.json       # schema=2，331 工具 / 13 个 SQLi 契约 / 14 个插件包
├── core/                      # Rust core（ctfkit-core 2.0.0-beta1，库 + CLI）
│   ├── src/{lib,facts,flags,policy,manifest,runner,workspace,solver,main}.rs
│   └── tests/invariants.rs    # 6 个集成不变量测试（含真实 vuln_lab 端到端）
├── sidecar/
│   └── ctfkit_sidecar.py      # Python sidecar（exec / run-script / probe）
└── app/                       # Tauri 2 + SvelteKit（Svelte 5 + TS + Vite）
    ├── src/                   # 路由、组件、store、mock 后端、单测
    └── src-tauri/             # Tauri 2 Rust 壳（IPC 命令、退出清理、AI Key 凭据存储）
```

## 本地运行 / 构建

### 0. 前置

- Python 3.10+（必需，运行工具脚本；
  - Windows 安装：`winget install Python.Python.3.12`
  - macOS：`brew install python@3.12`
  - Linux：`sudo apt install python3`）
- Node.js 20+（仅前端构建 / JavaScript 用户脚本需要）：
  - Windows：`winget install OpenJS.NodeJS.LTS` ｜ macOS：`brew install node` ｜ Linux：`sudo apt install nodejs`
- Rust stable（构建 `ctfkit-core` 与 Tauri 壳）：<https://rustup.rs>
- Windows 构建 Tauri 需要 WebView2（Win10/11 通常已自带）与 MSVC Build Tools；Linux 需要 `webkit2gtk-4.1`、`gtk+-3.0` 开发包。

> 应用**不随包内置便携 Python**：启动时系统探测 Python/Node，缺失时弹窗/提示给出安装命令。

### 1. 无 GUI 跑核心 + SQLi 一把梭（任何平台，VM 已验证）

```bash
# 仓库根目录执行；启动本地靶场（默认 127.0.0.1:8899）
python3 scripts/web/lab/vuln_lab.py --port 8899 &

cd v2/core
cargo build
./target/debug/ctfkit-core --repo ../.. manifest-check
./target/debug/ctfkit-core --repo ../.. probe

# 一把梭（--authorize 模拟用户在首次授权弹窗上点确认）
./target/debug/ctfkit-core --repo ../.. sqli \
  --url "http://127.0.0.1:8899/vuln/get?id=1" \
  --authorize --export-exp --writeup --zip /tmp/ctfkit-pack.zip --out /tmp/ctfkit-demo-ws
# 退出码：0=命中 flag；3=需要授权；4=需要选择分支；1=失败
```

也可以不带 `--out`（默认临时工作区，退出即清理），或加 `--json` 输出最终快照 JSON。

### 2. 前端独立开发 / 浏览器演示（VM 已验证）

```bash
cd v2/app
npm install
npm run dev        # http://127.0.0.1:1420
```

在普通浏览器里打开时，`src/lib/api.ts` 会回退到 `MockBackend`（顶栏显示「浏览器演示模式（Mock）」），可完整演示三栏工作区、授权弹窗、一把梭、分支选择、导出 writeup、编辑器等 UI 流程（**不发送真实请求**）。真实执行在 Tauri 内进行。

```bash
npm run check      # svelte-check：0 errors / 0 warnings
npm test           # vitest：10 个前端单测
npm run build      # adapter-static 产出 v2/app/build
```

### 3. Tauri 桌面原型（Windows 本机 / 有 WebKitGTK 的 Linux）

> VM 环境无 `webkit2gtk-4.1`/`gtk+-3.0` 开发包、无 sudo，因此 `src-tauri` 未能在 VM 内编译；`ctfkit-core`、sidecar、前端已在 VM 内构建并测试通过。Tauri 壳代码按 Tauri 2 标准写法提供，首次在 Windows 本机编译时如遇 API 小差异请按报错微调。

```powershell
# Windows PowerShell（仓库根目录）
cd v2\app
npm install
# 原型阶段尚未打包资源：设置 CTFKIT_REPO 指向仓库根目录（含 scripts/ 与 v2/）
$env:CTFKIT_REPO = (Resolve-Path ..\..).Path
npm run tauri dev            # 开发运行（Vite 1420 + Tauri 2）
# 或只构建前端 + Tauri 可执行（beta1 bundle.active=false，不产出 MSI）
npm run tauri build -- --no-bundle
```

Linux（具备依赖时）：

```bash
# Debian/Ubuntu: sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev patchelf
cd v2/app && npm install && CTFKIT_REPO=$(realpath ../..) npm run tauri dev
```

Windows 上默认 python 命令可能叫 `python` 而不是 `python3`；若 `probe` 显示找不到 Python，可先创建 `python3` 别名或把 Python 安装目录加入 PATH（beta2 将做 `python3 → python → py -3` 自动回退）。

## beta1 验收演示脚本（桌面原型 / 浏览器 Mock 均可走查）

1. 确认本地靶场已启动：`python3 scripts/web/lab/vuln_lab.py --port 8899`。
2. 左栏事实黑板为空 → 中栏输入 `http://127.0.0.1:8899/vuln/get?id=1` → 点「⚡ 一把梭」。
3. 弹出「首次授权」确认框（目标 host `127.0.0.1`、类型本机回环）→ 点「确认授权并加入白名单」。
4. 动作流依次出现 5 步（orderby_probe / union_probe / union_extract×3），事实黑板实时出现 `sqli.columns=3`、`sqli.echo_col=1`、`sqli.tables=users,secrets`、`sqli.columns.users=...`、`flag=flag{l4b_union_1s_e4sy}`；顶部出现 FLAG 横幅。
5. 点横幅「导出 exp.py」→ 右栏产物列表出现 `scripts/exp.py`，内置编辑器打开；可修改脚本 → 保存 → ▶ 运行（输出回填动作流，命中 flag 写回黑板）。
6. 点「导出 writeup」→ 打开 `writeup.md`（事实 + 命令 + 输出 + flag）；右栏 zip 输入框填路径 → 「保存 zip」。
7. 换一个不可注入地址（如 `http://127.0.0.1:8899/easy/comment?x=1`）再点一把梭 → 停在「列数探测失败」，展示 3 个可选方案卡片（数字型重试 / UNION 自动扫列 / 改用布尔盲注）；点任一项继续执行。
8. `Ctrl+K` 打开命令面板；顶栏「◇ 插件包」查看 14 个插件包与运行时探测结果；顶栏切换暗/浅主题；顶栏「关闭清理」删除临时工作区。

## 测试

```bash
# Rust core：9 单测 + 6 集成测试（自动拉起本地 vuln_lab，占用随机端口）
cd v2/core && PATH="$HOME/.cargo/bin:$PATH" cargo test -- --test-threads=1

# 前端：10 单测 + 类型检查 + 生产构建
cd v2/app && npm test && npm run check && npm run build

# Python sidecar 自检（可选）
python3 -c "import sys; sys.path.insert(0,'v2/sidecar'); import ctfkit_sidecar as s; print(s.extract_last_json_object('[+] log\n{\"a\":1}\n'))"
```

## 版本与发布规则

- 当前版本：**2.0.0-beta1**（beta：很不完善的原型）。
- 推进节奏：`2.0.0-beta1 → beta2 → beta3 → beta5 → 2.0.0-canary1 → rc1 → 2.0.0 → 2.1.0-beta1`。
- 仅在关键节点打预发布标签并发布安装包；**本次未提交 main、未发 Release / MSI**。
- 2.0.x 正式版的 bug 修复沿用「累计 3 个 bug 再统一升 patch 并发布」；beta/canary/rc 与关键功能节点例外。
- 方向包 / 离线全量扩展包统一通过 GitHub Releases 附件分发（`https://github.com/axiuci25-lang/ctfkit/releases/download/v{version}/{asset}`），应用内下载并校验 SHA-256（beta2 接入下载器与哈希清单）。

## 已知限制（详见 `docs/BETA1_SCOPE.md`）

- 插件包下载 / 哈希校验 / 本地缓存尚未接入（beta1 仅展示元数据与分发约定）。
- 原生保存对话框未接（zip / writeup 路径用手动输入或工作区默认路径）。
- `src-tauri` 未在 VM 编译（缺 WebKitGTK/GTK 系统库）；Windows 本机构建需按上文验证。
- 仅 Web SQLi（UNION 主链 + 报错/布尔/时间分支选项）做了完整闭环；Pwn/Crypto/Reverse/Misc/Traffic/AI Security 逻辑（Ghidra headless、QEMU 编排、AI 攻防工作台、LLM 对话助手）及学院/靶场进度导入、真题回归集为后续 beta 范围。