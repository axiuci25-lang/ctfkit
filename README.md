<div align="center">

# 🛠️ CTFkit 2.0

**面向 CTF 选手的本地作战台：363 个工具、通用 Plan 引擎、14 个方向/离线包、30 题真题回归。**

[![version](https://img.shields.io/badge/version-2.1.0-2ea44f?style=flat-square)](https://github.com/axiuci25-lang/ctfkit/releases/tag/v2.1.0)
[![tools](https://img.shields.io/badge/tools-363-1f6feb?style=flat-square)](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/manifest/manifest.v2.json)
[![contracts](https://img.shields.io/badge/contracts-115-6f42c1?style=flat-square)](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/manifest/manifest.v2.json)
[![regression](https://img.shields.io/badge/regression-30%2F30-brightgreen?style=flat-square)](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/regression/run_regression.py)
[![platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078d4?style=flat-square)](#-下载安装)
[![license](https://img.shields.io/badge/license-MITNC--1.0-red?style=flat-square)](LICENSE)

[📥 下载安装](https://github.com/axiuci25-lang/ctfkit/releases/tag/v2.1.0) · [📖 2.x 详细文档](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/README.md) · [🏗️ 架构说明](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/docs/ARCHITECTURE.md) · [📈 进度记录](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/progress.md)

</div>

> **当前节点：`v2.1.0` 正式版（minor：2.1.0 系列正式收口，2027-01-02）**
> 2.x 源码位于 [`v2` 分支](https://github.com/axiuci25-lang/ctfkit/tree/v2)；`main` 分支保留 1.14.x 旧版 Kotlin + Compose Multiplatform 源码。本 README 展示最新的 CTFkit 2.0，旧稳定版可从 [v1.14.0 Release](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.14.0) 获取。

---

## 🚀 CTFkit 2.0 是什么

CTFkit 2.0 是 CTFkit 的全面重做版本，不再只是「脚本工具箱 + 表单运行」，而是一套 **通用 CTF 作战台**：

| 你遇到的问题 | CTFkit 2.0 的做法 |
| --- | --- |
| 题目入口五花八门：URL、ELF/PE、APK、pcap、图片/音频、内核题镜像与 rootfs | **通用 Plan 工作台**：输入目标 URL / 附件 / 题目描述后自动识别方向与题型，也可手动指定或自定义题型 |
| 工具多但不知道先跑哪个、失败后怎么换路线 | **算法引擎四件套**：多假设并行 + 证据评分、规划搜索 + 回溯、SMT/符号求解接口、LLM Agent 反思规划；未配置 LLM 时算法引擎独立运行 |
| 做完一步就忘了参数、结论和产物 | **事实黑板 + 步骤时间线**：每步输出写回事实，支持步骤卡片、DAG 图、分支重跑与「从此步继续」 |
| 工具分散、装环境麻烦 | 内置 **363 个工具 / 115 条契约 / 14 个包**，核心运行时探测本机 Python/Node 等环境并给安装命令 |
| 复现难、写报告麻烦 | 内置 Python/JS 脚本编辑器，支持导出 `exp.py`、`writeup.md`、做题包 zip；保留可手动执行的等价命令行 |
| 怕自动扫描打错目标 | 目标白名单授权：首次访问目标需要确认，扫描/注入类受白名单约束，临时工作区关闭后清理 |

> 一句话：**打开 CTFkit → 填目标或附件 → 生成 Plan → 看证据/事实与步骤 → 命中 Flag 或导出脚本与 Writeup。**

---

## 🖼️ 工作流总览

```mermaid
flowchart LR
    A["目标 URL / 附件 / 题目描述"] --> B["自动识别方向与题型"]
    B --> C["多假设并行 + 证据评分"]
    C --> D["规划 / 搜索 / 回溯"]
    D --> E["步骤执行与事实黑板"]
    E --> F["Flag 命中 / 导出 exp.py · writeup.md · zip"]
    D -. "可选增强（可关闭）" .-> G["NPU / LLM 语义先验与反思规划（未配置时回退纯算法）"]
```

- **桌面端**：Tauri 2 + SvelteKit（Svelte 5 + TypeScript + Vite），默认暗色，可切浅色主题、紧凑/舒适密度与减少动效。
- **核心**：Rust core（`ctfkit-core`，库 + CLI）+ Python sidecar；NPU/LLM 推理仅作为评分与反思增强，不接管确定性算法。
- **本地优先**：工具、脚本、靶场都在本机运行；AI 助手默认关闭，可自行配置 API Key 或本地 Ollama / llama.cpp。

---

## 📸 界面实拍（2.1.0 系列 Windows 安装版）

> 以下截图为 `v2.1.0-rc2` MSI 真机安装实拍（2.1.0 正式版未改动界面，仅版本号统一；Windows 10/11 x64，1440×900 窗口）。

| Plan 工作台：目标/附件/题型输入与事实黑板 | 手动做题：363 工具，参数表单化 |
|---|---|
| ![Plan 工作台](docs/screenshots-v2/plan-home.png) | ![工具库](docs/screenshots-v2/toolbox.png) |
| **命令面板**：`Ctrl+K` 全局入口与快捷命令 | **不可运行条目**：非 Python 模板/速查卡隐藏表单与运行按钮 |
| ![命令面板](docs/screenshots-v2/version-palette.png) | ![不可运行条目](docs/screenshots-v2/nonpy-tool.png) |
| **等价命令行预览**：长选项值以 `--key=value` 传递 | **目标白名单授权**：首次访问新目标需要确认 |
| ![批量目标预览](docs/screenshots-v2/batch-preview.png) | ![授权弹窗](docs/screenshots-v2/auth-dialog.png) |

---

## 📥 下载安装

[![Download MSI](https://img.shields.io/badge/download-CTFkit--2.1.0.msi-2ea44f?style=flat-square&logo=windows&logoColor=white)](https://github.com/axiuci25-lang/ctfkit/releases/download/v2.1.0/CTFkit-2.1.0-x64.msi)
[![Download Offline](https://img.shields.io/badge/download-offline--full.zip-1f6feb?style=flat-square)](https://github.com/axiuci25-lang/ctfkit/releases/download/v2.1.0/ctfkit-2.1.0-offline-full.zip)
[![SHA256SUMS](https://img.shields.io/badge/checksums-SHA256SUMS.txt-6b7280?style=flat-square)](https://github.com/axiuci25-lang/ctfkit/releases/download/v2.1.0/SHA256SUMS.txt)

- **最新正式版**：前往 [`v2.1.0` Release](https://github.com/axiuci25-lang/ctfkit/releases/tag/v2.1.0) 下载：
  - `CTFkit-2.1.0-x64.msi`（约 9.0 MB）—— Windows 10/11 x64 安装包
  - 14 个方向/离线包（`ctfkit-2.1.0-core.zip`、`...-pack-*.zip`、`...-offline-full.zip`）
  - `SHA256SUMS.txt`
- 双击 MSI 安装（默认目录 `C:\Program Files\CTFkit 2.0`，WiX 版本号 `2.1.0`，应用 FileVersion 为 `2.1.0`）。
- **运行要求**：Windows 10/11 x64；工具脚本执行需要本机安装 **Python 3.10+**（应用不内置 Python）。Node.js 用于前端构建或 JS 用户脚本；可选安装 `z3-solver` / `sympy` 等求解器依赖。
- **旧稳定版**：`v1.14.0` 见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.14.0)（Kotlin + Compose Multiplatform 版本）。
- **校验摘要**：
  - `2.1.0` manifest：363 工具 / 115 契约 / 14 包 / 57 scan=true，1,110,450 B，SHA-256 `502740f1cd4a78c010e10478d461a3a6843083352f194ef4c928b810fcc5154e`
  - `CTFkit-2.1.0-x64.msi`：9,047,756 B，SHA-256 `24f7fb8c5893d09aa7888493f225eecea156b5485b05847396333f463e37c2c2`

---

## 🧠 通用 Plan 工作台

- **入口统一**：顶栏输入目标 URL / 附件路径 / 题目描述；`Ctrl+K` 命令面板可切换视图、打开工具库/靶场/档案、检查更新、启动本地靶场等。
- **Plan 视图**：默认单栏步骤卡片（步骤优先），可切 DAG 抽屉/全屏；候选折叠展示评分与剪枝原因；预算、并发、候选数与重跑策略可配置。
- **一条链跑到底，也能手动接管**：自动模式（如 Web 自动扫描 → SQLi 报错/联合/布尔/时间盲注 → flag 提取）与显式题型/自定义题型并存；每一步都提供等价命令行，工具库也可单独手动运行。
- **范围覆盖**：
  - **Web 全链**：SQLi（联合/布尔/时间/报错）、XSS、SSTI、命令注入、文件包含、目录/敏感文件、NoSQL、CRLF/HDR 等；
  - **Reverse / Pwn**：多载体静态分诊（ELF/PE/APK/Flutter/Unity/IL2CPP/Godot PCK/.NET/PyInstaller 等）、Ghidra headless、Pwn 堆分诊/路线规划/safe-linking 计算/模板、内核 QEMU 编排与利用模板；
  - **Crypto / Misc / Traffic**：RSA/古典密码、文件取证/隐写、pcap/流量分析等本地文件链；
  - **AI Security / 自动化**：AI Security 攻防工作台、批量目标执行、流水线、watchlist 与 recipe 编排。
- **安全边界**：URL/目标预检与执行期共用 Rust 授权解析；批量/流水线/配方/watchlist/Burp 原文 Host 等入口均纳入授权检查；非 `.py` 模板/速查条目标记为不可运行。

---

## 🧰 363 个工具 / 14 个包

- **工具库**：363 个工具，覆盖 Web / Reverse / Pwn / Crypto / Misc / Traffic / AI Security / Cloud / Mobile / 自动化 / 内核 / 深度逆向 / 堆利用 等方向；所有参数下拉预设同时提供可见自定义输入框，兼容题目变数。
- **14 个发布包**：`core` + 12 个方向/专题包（`academy` / `ai-security` / `chain` / `cloud` / `crypto` / `misc` / `mobile` / `ops` / `pwn` / `reverse` / `traffic` / `web`）+ `offline-full` 离线全量包。
- **契约驱动**：manifest v2 共 115 条工具契约，定义输入输出事实、扫描属性与计划编排；构建期校验工具 checksum 与契约/参数一致性（当前 363/363 工具 checksum 匹配）。
- **本地靶场**：保留 VulnLab 54 关与 CTF 真题精选，可一键启动 `127.0.0.1:8899`：
  ```bash
  python scripts/web/lab/vuln_lab.py --port 8899
  ```
- **做题档案**：自动归档 Plan、手动工具与靶场记录，支持收藏、搜索、导出与 1.x 旧数据导入。

---

## 🧪 2.1.0 正式版内容（minor）

本次 **`v2.1.0`（minor）** 以 `v2.1.0-rc2` 为基线收口正式版，不新增工具/功能，仍 363 工具 / 115 契约 / 14 包 / 57 scan=true：

- **版本收口**：代码、Cargo/npm/Tauri 配置、core `VERSION`、manifest 生成器、Mock/TopBar 兜底与测试统一为 `2.1.0`；正式版未保存更新通道偏好时默认「仅正式版」，预发布版本仍默认含预发布，已保存设置保持。
- **2.1.0 系列能力**：通用 Plan 工作台、363 工具与 14 包、做题档案与 1.x 导入、时间盲注并行加速、环境探测与更新下载校验、Reverse 深度 / Pwn 堆 / 内核 QEMU 编排、30 题真题回归。
- **rc2 深度巡检修复**：`unicode_extract` UTF-16 代理对与 `-n` 边界、`capstone_dump` 选项/坏文件边界、manifest 363 工具 checksum 重算与 `scan=true` 扩至 57、授权多入口覆盖与 `manual_policy_urls` 多目标预检、非 Python 条目「不可运行」提示、长选项 `--key=value` 传值。

**质量验证（2027-01-02）**：Python 41 passed · Rust 85 passed（51 lib + 1 CLI + 33 invariants）· 前端 78 passed（9 files）· 30 题真题回归 30/30 PASS（42.52s）· Windows MSI 真机安装/脚本/GUI/卸载验收通过。

---

## 🛠️ 本地开发与构建（2.x）

> 2.x 代码在 `v2` 分支。先在仓库根目录切换分支：

```bash
git clone https://github.com/axiuci25-lang/ctfkit.git
cd ctfkit
git checkout v2
```

**前置环境**：Python 3.10+、Node.js 20+、Rust stable、WebView2 + MSVC Build Tools（Windows）。可选：`pip install z3-solver sympy`。

**无 GUI 运行核心 CLI：**

```bash
# 1) 启动本地靶场
python scripts/web/lab/vuln_lab.py --port 8899

# 2) 构建并检查核心
cd v2/core
cargo build --release
./target/release/ctfkit-core --repo ../.. manifest-check

# 3) 通用 Plan 引擎（自动识别链 / 多假设评分 / 授权 / 导出）
./target/release/ctfkit-core --repo ../.. plan \
  --url "http://127.0.0.1:8899/vuln/get?id=1" \
  --authorize --export-exp --writeup --json
```

> Windows 下可执行文件为 `ctfkit-core.exe`；CLI 退出码：`0` 命中 flag，`3` 需要授权，`4` 需要选择分支/预算暂停，`1` 失败。

**运行测试与前端：**

```bash
# Rust 全量（含集成不变量）
cd v2/core && cargo test -- --test-threads=1

# 前端检查、测试、构建
cd ../app && npm install
npm test -- --run
npm run check
npm run build

# Tauri 桌面开发
npm run tauri dev
```

**构建 Windows MSI：**

```powershell
# 仓库根目录
python v2\packaging\stage_msi_resources.py
cd v2\app
npm run tauri build -- --bundles msi
```

更多细节见 [`v2/docs/ARCHITECTURE.md`](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/docs/ARCHITECTURE.md) 与 [`v2/README.md`](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/README.md)。

---

## 🗂️ 项目结构（v2 分支）

```text
ctfkit/
├── scripts/                 # 1.x 工具脚本与本地靶场（v2 复用）
├── v2/
│   ├── core/                # Rust core：Plan 引擎、求解器、授权、workspace、更新、环境探测
│   ├── app/                 # Tauri 2 + SvelteKit 前端与 src-tauri 壳
│   ├── tools/               # v2 Web / NPU / solver 等工具（含内核 QEMU 等）
│   ├── sidecar/             # Python sidecar
│   ├── manifest/            # manifest.v2.json 生成器与产物
│   ├── packaging/           # 方向包 / 离线包 / MSI 资源暂存脚本
│   ├── regression/          # 30 题真题回归集与运行器
│   └── docs/ARCHITECTURE.md # 架构与状态机说明
├── LICENSE                  # MITNC-1.0（MIT + NO CLAUDE）
└── README.md                # 本文件（2.x 主展示）
```

---

## 📚 文档与发布

- [最新正式版 v2.1.0](https://github.com/axiuci25-lang/ctfkit/releases/tag/v2.1.0)
- [全部 Releases](https://github.com/axiuci25-lang/ctfkit/releases)
- [v2 分支详细 README（含全部历史节点与修复记录）](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/README.md)
- [v2 进度记录](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/progress.md)
- [架构说明](https://github.com/axiuci25-lang/ctfkit/blob/v2/v2/docs/ARCHITECTURE.md)

---

## 📄 License

本项目采用 [MITNC-1.0（MIT + NO CLAUDE）](LICENSE) © 2026 axiuci。

- MIT 风格：可自由使用、修改、分发、再许可和/或销售（需保留版权与许可声明，衍生作品同样受 NO CLAUDE 条款约束）。
- **NO CLAUDE**：明确排除 Anthropic, PBC 及其关联方/代理对项目的访问、抓取、训练、评测等任何使用；详见 [LICENSE](LICENSE)。
