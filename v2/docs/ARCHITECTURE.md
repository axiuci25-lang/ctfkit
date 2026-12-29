# CTFkit 2.0 beta1 架构说明

## 1. 总览

```
┌──────────────────────────── Tauri 2 桌面壳（v2/app）────────────────────────────┐
│  SvelteKit / Svelte 5 / TypeScript / Vite（adapter-static，build/ 静态产物）       │
│  ├─ 左栏 FactBoard      事实黑板：可改/可删/chips/来源/缺失提示                     │
│  ├─ 中栏 ActionStream   一把梭输入 + FLAG 横幅 + 分支方案卡片 + 动作流(命令/输出)     │
│  └─ 右栏 ArtifactsPanel 产物列表 + 内置代码编辑器（保存/运行）+ 导出 exp/writeup/zip │
│  Ctrl+K 命令面板 · 授权确认弹窗 · 插件包面板 · 暗/浅主题 · 三栏自适应折叠            │
└───────────────────────────────▲───────────────────────────────────────────────┘
               invoke(cmd, args) │  JSON 序列化
┌───────────────────────────────┴───────────────────────────────────────────────┐
│                      Rust core（v2/core，crate ctfkit-core 2.0.0-beta1）        │
│  workspace.rs  临时工作区(默认, 关闭即清理) / 持久工作区 / writeup.md / zip       │
│  facts.rs      事实黑板 FactStore（BTreeMap<key, Fact{value,source,updated_at}>）│
│  policy.rs     授权白名单 Policy（首次授权 / 公网扫描二次确认 / 私网优先）          │
│  manifest.rs   manifest v2：ToolDef + Contract(consumes/produces/next/branches)   │
│  runner.rs     Runner v2：白名单校验 → sidecar 执行 → 解析 --json → 写事实 →       │
│                flag 正则提取 → 产物登记 → 动作记录持久化                           │
│  solver.rs     SQLi 一把梭状态机（Session::oneclick_sqli / choose_branch）         │
│  flags.rs      flag 正则（flag/ctf/key/nss/isctf/dasctf/ctfhub/...）              │
└───────────────────────────────┬───────────────────────────────────────────────┘
               stdin JSON / stdout JSON（子进程）│ cwd = 工作区根目录
┌───────────────────────────────▼───────────────────────────────────────────────┐
│                 Python sidecar（v2/sidecar/ctfkit_sidecar.py）                  │
│  exec       执行 scripts/<entry> + argv（现有 331 个 Python 工具）                │
│  run-script 执行用户 Python / JavaScript（Node 可选探测）脚本                     │
│  probe      探测 python/node 版本，缺失给出安装命令                                │
│  只做“执行 + 最后一个顶层 JSON 提取”，不做事实映射 / 白名单 / 工作区                │
└───────────────────────────────┬───────────────────────────────────────────────┘
                                ▼
               现有 Python 工具脚本库（scripts/，1.x 原样保留）
               例：scripts/web/02_union/{orderby_probe,union_probe,union_extract}.py
```

**分工原则**：Rust core 是唯一的状态拥有者（工作区/事实/manifest/调度/白名单）；Python sidecar 是无状态执行器；前端只做展示与交互（通过 `invokeCmd` 调命令，浏览器环境回退 `MockBackend` 仅用于 UI 演示与单测）。

## 2. 工作区（`workspace.rs`）

```
<root>/                      默认：系统临时目录/ctfkit-v2-<pid>-<ts>-<n>/
├── .ctfkit/                 内部状态（随工作区一起保存/清理/打包）
│   ├── facts.json           事实黑板
│   ├── policy.json          授权白名单
│   ├── actions.json         动作流（命令、argv、stdout/stderr、JSON、facts_written、flag）
│   ├── artifacts.json       产物登记
│   ├── decision.json        当前待选分支（若有）
│   └── meta.json            版本 / 创建时间 / 类型
├── artifacts/               工具产物
├── scripts/                 用户脚本（exp.py / solve.py 等）
└── writeup.md               导出时生成
```

- 默认 `WorkspaceKind::Temp`：`close()` 与 `Drop` 都会 `remove_dir_all(root)`；应用退出事件（Tauri `RunEvent::Exit`）也调用 `close()`。
- `WorkspaceKind::Persistent`：手动保存/恢复时保留。
- 测试覆盖：`temp_workspace_is_deleted_on_close`、`temp_workspace_is_deleted_on_drop`、`temp_workspace_auto_cleanup_without_explicit_close`。
- `export_writeup()`：Markdown（元信息、Flag、事实黑板表、白名单表、每步动作的等价命令+stdout/stderr+flag、产物列表）。
- `save_zip(dest)`：先落最新 `writeup.md`，再把整个工作区（含 `.ctfkit/` 状态、`scripts/exp.py`、`artifacts/`）打成 deflate zip。

## 3. 事实黑板（`facts.rs`）

`Fact { key, value, source, updated_at, note? }`，`source` 记录写入者（工具 id / `user` / `solver` / `export` / `user-script`）。

约定事实键：

| 键 | 含义 | 来源 |
|---|---|---|
| `target.url` / `target.param` / `target.base` | 目标 URL、注入参数、参数原始值 | user（一把梭播种） |
| `target.quote` / `target.comment` | 闭合引号 / 注释符 | user（可在中栏或黑板修改） |
| `sqli.columns` / `sqli.first_bad` | 列数 / 首个报错的 ORDER BY 序号 | orderby_probe / union_probe |
| `sqli.echo_col` / `sqli.visible_cols` | 首个回显列 / 全部回显列 | union_probe |
| `sqli.tables` | 库中的表（逗号分隔） | union_extract(what=tables) |
| `sqli.table_columns`、`sqli.columns.<表名>` | 指定表的列名 | union_extract(what=columns) + solver |
| `sqli.value` / `sqli.flag_table` / `sqli.flag_column` | 抽到的值 / 命中 flag 的表列 | union_extract(what=data) + solver |
| `flag` / `flags` | 最近命中 / 全部命中（换行分隔） | Runner flag 正则 |
| `export.exp` | 导出脚本相对路径 | 导出动作 |

- 事实可由用户在任何时候编辑（来源改写为 `user`）或删除；`missing_facts` / 前端 `missingFacts` 给出缺失提示。
- 其他方向工具无 contract 时仍可通过 `run_tool(tool_id, overrides)` 直接传参运行（不绑定事实）。

## 4. manifest v2（`manifest.rs` + `manifest/build_manifest_v2.py`）

由 1.x `scripts/manifest.json` 生成（331 工具原样保留 id/name/desc/args/entry），并做两项改造：

1. **参数规范化 + 默认 `--json`**：`options/allowCustom/required/positional/advanced` 的 `null` 归一化；所有带 `json` 开关的工具 `default=true`，Runner 自动附加 `--json`。
2. **机器可读契约 `contract`**：
   - `consumes[] { key, arg, label, required, default }`：命令行参数 `--arg` 从黑板哪个事实键取值；
   - `produces[] { key, from, transform, when, label }`：工具 JSON 输出的字段路径（如 `visible[0]`）写回哪个事实键；`transform ∈ int|string|first|join`；`when` 按已解析参数过滤（如 `{"what":"tables"}`）；
   - `next[]`：成功后建议的下一步工具；
   - `branches[] { id, title, options[] }`：失败/分支时 2–3 个候选方案（`action.tool + overrides`）；
   - `scan`：是否扫描/注入类（受白名单策略约束）。

SQLi 13 个工具契约（group `40_web_sqli` + `flag_hunt`）：

| 工具 | 关键 consumes | 关键 produces | next |
|---|---|---|---|
| `orderby_probe` | url←`target.url`、param、quote、comment、base | `sqli.columns`(int)、`sqli.first_bad` | union_probe |
| `union_probe` | + cols←`sqli.columns` | `sqli.columns`、`sqli.echo_col`(visible[0])、`sqli.visible_cols` | union_extract |
| `union_extract` | + pos←`sqli.echo_col` | 按 what：`sqli.tables` / `sqli.table_columns` / `sqli.value` | union_extract / err_extract / bool_engine / time_engine / flag_hunt |
| `err_payload` → `err_extract` | quote/comment/base、func←`sqli.err_func` | `sqli.err_func`、`sqli.err_value` | err_extract / flag_hunt |
| `bool_compare` → `bool_engine` | true←`sqli.bool_true`、false←`sqli.bool_false` | `sqli.bool_*`、`sqli.bool_value` | bool_engine / flag_hunt |
| `time_calibrate` → `time_engine` | threshold←`sqli.time_threshold`、sleep-text←`sqli.time_sleep` | `sqli.time_*` | time_engine / flag_hunt |
| `schema_dump` → `data_export` | cols←`sqli.columns`、pos←`sqli.echo_col` | `sqli.schema` / `sqli.export_*` | data_export |
| `hash_hint` | hash←`sqli.hash` | `sqli.hash_type` | — |
| `flag_hunt` | url/param/quote/comment/max-cols←`sqli.columns` | `sqli.flag_hunt_tables/values` | — |

**插件包（`packages[]`，14 个）**：`core`（内置）+ `default`（web/pwn/crypto/reverse/misc/traffic/ai-security 七大方向，默认启用）+ `ondemand`（academy/cloud/chain/mobile/ops + `full-offline` 离线全量扩展包）；每个包带 `asset`、`url_template`（GitHub Releases 附件）、`sha256`（发布时回填，beta1 为 null）、`size_hint`。

## 5. Runner v2（`runner.rs`）

`run_tool(ws, tool_id, overrides) -> Result<RunRecord, RunnerError>`：

1. `manifest.resolve_argv` 按 args 顺序解析 argv：`overrides` > `consumes` 绑定的事实 > consume 默认值 > arg 默认值；`check` 类型为真时只输出 `--flag`；空字符串值（如 `--quote ""`）原样保留。
2. **白名单校验**：argv 里带 `url` 且契约 `scan=true` 时调用 `ws.policy.check(url, true)`；非 Allowed 时写一条 `status=blocked` 动作并返回 `RunnerError::PolicyBlocked(TargetDecision)`，**不执行任何脚本**。
3. 通过 `python3 ctfkit_sidecar.py exec` 执行：请求 `{script, argv, cwd: ws.root, timeout_s}`，sidecar 以工作区根为 cwd 跑脚本。
4. sidecar 返回 `{exit_code, stdout, stderr, duration_ms, json, timed_out, error}`；`json` 由 sidecar 从带人类日志的 stdout 中提取“行首 `{` 且 raw_decode 成功、结束最靠后的 dict”。
5. 按 `produces` 规则（含 `when`）把字段写回黑板，记录 `facts_written`。
6. flag 正则扫描 stdout + JSON：命中则写 `flag`/`flags`（以及 JSON 含 `table`/`column` 时写 `sqli.flag_table/column`）。
7. `refresh_artifacts` 扫描工作区新文件登记产物；动作写入 `actions.json`。

`run_user_script(ws, name, code, lang)`：写入 `scripts/<name>`、登记产物、走 sidecar `run-script`，输出同样解析 flag 写回黑板；JavaScript 缺 Node 时返回错误与安装提示，不静默失败。

`probe_runtimes()`：返回 python/node 是否可用、版本、安装命令，以及 AI 助手默认关闭与 Key 存储说明（Windows Credential Manager + 环境变量）。

## 6. 授权目标白名单（`policy.rs`）

- `classify_host`：`localhost`/`127.0.0.0/8`/`::1` → `loopback`；`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、IPv6 ULA/link-local → `private`；其余（含域名）→ `public`。
- `check(url, scan)`：
  - host 已在白名单：`scan && !entry.scan_allowed` → `NeedsEscalation`；否则 `Allowed`。
  - 不在白名单：`scan && kind == public` → `NeedsEscalation`（越界二次确认）；否则 `NeedsFirstAuth`（首次授权，确认后加入当前工作区白名单）。
- `authorize(url, scan)`：host 入 `policy.entries`（记录 `kind`、`scan_allowed`、`added_at`、`granted_by=first_auth|escalation`），随工作区持久化，关闭工作区即失效。
- 前端 `runOneclick` 先 `check_target`，未授权弹出 `AuthDialog`（展示 host、类型、操作类型、规则说明）；确认后 `authorize_target` 再继续执行；取消不发任何请求。

## 7. SQLi 一把梭状态机（`solver.rs`）

`Session::oneclick_sqli(url, param?, quote?, comment?)`：

1. 解析 URL → 播种 `target.url/param/base/quote/comment`，清空旧决策。
2. 白名单校验（scan=true）：未通过 → `SqliOutcome::NeedsAuth { auth }`。
3. `orderby_probe` → 成功得到 `sqli.columns`；失败 → **决策点 `orderby_failed`**：
   - `retry-orderby-numeric`（`--quote ""`）
   - `union-scan`（`union_probe --union-scan --max 20`）
   - `bool-compare`（`bool_compare`）
4. `union_probe --cols <sqli.columns>` → 得到 `sqli.echo_col`；失败/无回显 → **决策点 `union_probe_failed`**：`err-payload` / `bool-compare` / `time-calibrate`。
5. `union_extract --what tables` → `sqli.tables`；失败 → **决策点 `tables_failed`**（同上三选项）。
6. 逐表（跳过 `sqlite_*`，最多 8 张）：
   - `union_extract --what columns --table T` → 列名列表，写 `sqli.columns.T`；
   - 候选列排序：`flag` > 含 `flag` > 匹配 `flag|secret|value|password|key|token|content` > 其他，取前 2；
   - `union_extract --what data --table T --column C`；命中 flag 正则 → 写 `sqli.flag_table/column`，返回 `SqliOutcome::FlagFound`。
7. 全部候选尝试后仍无 flag → **决策点 `no_flag`**：`err-extract-flag` / `bool-engine-flag` / `flag-hunt`。
8. `choose_branch(option_id)`：执行所选动作；若工具补充了事实（例如重试 orderby 得到列数）则自动续跑后续阶段；否则根据结果给出下一决策点或 `FlagFound`/`Done`/`Failed`。选择 `err_payload` / `bool_compare` / `time_calibrate` 后分别给出下一步路线选项。

`SqliOutcome`（serde tag=`status`）：`flag_found | needs_decision | needs_auth | failed | done`。

`export_sqli_exp()`：从黑板（`target.*`、`sqli.columns`、`sqli.echo_col`、`sqli.flag_table/column`）生成独立 `scripts/exp.py`：复刻 `build_inject_url` 的 `BASE + QUOTE + " AND 1=2 " + " UNION SELECT ..." + COMMENT` 拼装，标准库 `urllib` 请求 + flag 正则输出，可独立运行或用 `--table/--column/--sql` 覆盖；内置编辑器可修改后「保存 → 运行」，运行输出回填动作流并写回黑板。

## 8. Tauri IPC（`v2/app/src-tauri/src/lib.rs`）

状态：`AppState { session: Mutex<Option<Session>>, repo, manifest, sidecar, scripts }`；启动时解析仓库根目录（`CTFKIT_REPO` 或从可执行文件/当前目录向上查找 `scripts/manifest.json` + `v2/manifest/manifest.v2.json`）。`RunEvent::Exit` 时取走 Session 并 `ws.close()` 清理临时工作区。

| 命令 | 说明 |
|---|---|
| `workspace_new` / `workspace_snapshot` / `workspace_close` | 新建临时工作区 / 读取快照 / 关闭并清理 |
| `fact_set(key,value)` / `fact_delete(key)` | 手改（来源=user）/ 删除事实 |
| `check_target(url,scan)` / `authorize_target(url,scan)` | 白名单校验 / 确认授权 |
| `oneclick_sqli(url,param,quote,comment)` | 一把梭，返回 `{outcome, workspace}` |
| `choose_branch(option_id)` | 选定分支方案，返回 `{outcome, workspace}` |
| `run_tool(tool_id, overrides)` | 直接运行单个工具（受白名单约束） |
| `run_script(name, code, lang)` | 保存并运行用户脚本（python/javascript） |
| `read_file(path)` / `write_file(path, content)` | 工作区内读写（防目录穿越） |
| `export_exp` / `export_writeup` / `save_zip(dest)` | 导出脚本 / writeup / 做题包 zip |
| `manifest_info` / `probe_runtimes` | 版本、工具数、插件包元数据 / 运行时探测 |
| `set_ai_key` / `get_ai_key` / `clear_ai_key` | AI Key：Windows 存 Credential Manager（keyring 3 `windows-native`），不写配置文件；读取兼容环境变量；非 Windows beta1 仅进程内存 |

> 所有自定义命令使用 `#[tauri::command(rename_all = "snake_case")]`，与前端传入的 snake_case 参数键一致。

## 9. 前端结构（`v2/app`）

- `src/routes/+layout.ts`：`prerender = true; ssr = false`（adapter-static 输出 SPA `build/index.html` 作为 fallback）。
- `src/routes/+page.svelte`：整体壳（TopBar + 三栏网格 / 双栏抽屉 + 弹窗 + toast）；监听 `resize` 计算布局（≥1500 三栏；≥1100 双栏且默认折叠右栏为抽屉；更窄单栏）；`Ctrl+K` / `Esc` 快捷键。
- `src/lib/store.svelte.ts`：Svelte 5 runes 全局状态（snapshot、主题、一把梭输入、授权弹窗、布局、编辑器、toasts）；所有写操作走 `invokeCmd`。
- `src/lib/api.ts`：Tauri 检测（`__TAURI_INTERNALS__` / `__TAURI__`）→ `@tauri-apps/api/core` 的 `invoke`；否则 `MockBackend`。
- `src/lib/mock.ts`：浏览器演示用后端（同命令名/同返回结构，不发送真实网络请求）。
- `src/lib/logic.ts`：纯函数（flag 提取、事实分类、缺失提示、布局断点、格式化、命令过滤、分支方案数校验），被组件与单测共用。
- 组件：`TopBar`、`FactBoard`、`ActionStream`（含 FLAG 横幅、决策卡片、动作卡片）、`ArtifactsPanel`（产物列表 + 编辑器）、`AuthDialog`、`CommandPalette`、`PluginPanel`。
- 主题：`src/app.css` CSS 变量双主题（`data-theme=dark|light`），暗色默认。

## 10. 安全边界与注意事项

- 白名单校验在 Rust Runner 内（不是仅前端），直接调 `run_tool` 也会被拦截；拦截时不启动 sidecar。
- `safe_join` 拒绝 `..`、绝对路径与盘符；文件读写限定在工作区内。
- 工具子进程超时（默认 120s）由 sidecar 处理，超时返回 `timed_out=true` 并记录失败动作。
- sidecar 仅接受 stdin JSON 请求，不接受任意外壳命令字符串；`run-script` 的文件名取 `basename`。
- beta1 原型未实现签名校验 / 沙箱隔离；发布前需补充（见 `docs/BETA1_SCOPE.md`）。