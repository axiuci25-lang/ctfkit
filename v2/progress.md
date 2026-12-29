# CTFkit 2.0 progress（v2 分支）

## 版本与分支

- 分支：`v2`（从 `main` `8d7f077` release: v1.14.0 切出；`main` 未改动）
- 当前版本：`2.0.0-beta1`
- 推进计划：`2.0.0-beta1 → beta2 → beta3 → beta5 → 2.0.0-canary1 → rc1 → 2.0.0 → 2.1.0-beta1`
- 发布策略：关键节点才发预发布 + 安装包；2.0.x 正式版沿用「累计 3 个 bug 再统一升 patch」；本次**未发 Release / MSI**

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