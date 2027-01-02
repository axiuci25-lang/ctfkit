# CTFkit 2.0 beta2 架构说明（beta1 基础 + Web/Reverse/Pwn/Crypto/Misc/Traffic 全链 + 通用 Plan 算法引擎 + Raycast GUI）

## 1. 总览

```
┌──────────────────────────── Tauri 2 桌面壳（v2/app）────────────────────────────┐
│  SvelteKit / Svelte 5 / TypeScript / Vite（adapter-static，build/ 静态产物）       │
│  ├─ 左栏 FactBoard      事实黑板：分组/可改/可删/chips/缺失/空状态                  │
│  ├─ 中栏 PlanView       通用目标/附件/题型输入 + 候选假设卡 + 单栏时间线步骤卡 +       │
│  │                      FLAG 横幅 + 分支方案 + 换策略重跑/从此步继续 + DAG 抽屉/全屏    │
│  └─ 右栏 ArtifactsPanel 产物列表 + 内置代码编辑器（保存/运行）+ 导出 exp/writeup/zip │
│  Raycast 顶栏(居中全局输入+右侧图标按钮) · Ctrl+K 命令面板 · 授权/插件/设置弹窗 ·     │
│  暗/浅主题 · 紧凑/舒适密度 · 减少动效 · 三栏/双栏/单栏响应式                          │
└───────────────────────────────▲───────────────────────────────────────────────┘
               invoke(cmd, args) │  JSON 序列化
┌───────────────────────────────┴───────────────────────────────────────────────┐
│                      Rust core（v2/core，crate ctfkit-core 2.0.0）        │
│  workspace.rs  临时工作区(默认, 关闭即清理) / 持久工作区 / writeup.md / zip       │
│  facts.rs      事实黑板 FactStore（BTreeMap<key, Fact{value,source,updated_at}>）│
│  policy.rs     授权白名单 Policy（首次授权 / 公网扫描二次确认 / 私网优先）          │
│  packages.rs   插件包缓存：curl 下载 / SHA-256 / 安全解压 zip / 状态 / 离线导入 / 卸载 │
│  manifest.rs   manifest v2：ToolDef + Contract(consumes/produces/next/branches)   │
│  runner.rs     Runner v2：白名单校验 → sidecar 执行 → 解析 --json → 写事实 →       │
│                flag 正则提取 → 产物登记 → 动作记录持久化；Plan 预算钩子             │
│  solver.rs     Session：旧一元一把梭 + Plan 引擎 Session 方法（plan_* / solver_*）  │
│  plan.rs       通用 Plan DAG：多假设/评分/剪枝/最佳优先/失败回溯/预算/LLM 反思       │
│  flags.rs      flag 正则（flag/ctf/key/nss/isctf/dasctf/ctfhub/...）              │
└───────────────────────────────┬───────────────────────────────────────────────┘
               stdin JSON / stdout JSON（子进程）│ cwd = 工作区根目录
┌───────────────────────────────▼───────────────────────────────────────────────┐
│                 Python sidecar（v2/sidecar/ctfkit_sidecar.py）                  │
│  exec       执行 scripts/<entry>（1.x 331 个）+ v2/tools/web（beta2 9 个新增）                │
│  run-script 执行用户 Python / JavaScript（Node 可选探测）脚本                     │
│  probe      探测 python/node 版本，缺失给出安装命令                                │
│  llm        可选 OpenAI 兼容 /chat/completions 反思调用（默认不启用）               │
│  只做“执行 + 最后一个顶层 JSON 提取”，不做事实映射 / 白名单 / 工作区                │
└───────────────────────────────┬───────────────────────────────────────────────┘
                                ▼
               现有 Python 工具脚本库（scripts/，1.x 原样保留）
               v2/tools/web（20 个 .py：Web 链脚本 + wc.py + ssti_scan 副本 + noalnum_common.py；rc1 新增 13_xss/xss_exploit.py，rc1 后续新增 09_nosql 与 19_hdr 共 6 个工具）
               v2/tools/solver/solver_iface.py（z3 / sympy 求解接口）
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

由 1.x `scripts/manifest.json` 生成（331 工具原样保留 id/name/desc/args/entry，另加 beta2/rc1/rc2 新增 16 个 Web 链工具 → 当前 347 工具；`v2.0.0-rc2` 附件为 347 工具构建，`v2.0.0-rc1` 历史附件为 341 工具构建），并做改造：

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

**插件包（`packages[]`，14 个）**：`core`（内置）+ `default`（web/pwn/crypto/reverse/misc/traffic/ai-security 七大方向，默认启用）+ `ondemand`（academy/cloud/chain/mobile/ops + `full-offline` 离线全量扩展包）；每个包带 `asset`、`url_template`（GitHub Releases 附件，支持 `{version}` / `{asset}` 占位）、`sha256`（rc1 发布时已由 `package_sha256.json` 回填全部 14 个附件哈希）、`size_hint`。

**插件包管理（`core/src/packages.rs`）**：
- 缓存目录 `<app_local_data_dir>/packages/`（可用环境变量 `CTFKIT_PACKAGE_DIR` 覆盖）：`<id>/` 解压内容 + `<id>.meta.json` 记录 `version/asset/sha256/verified/source/file_count/bytes/installed_at`。
- `status_all()` 返回内置（core/default）、按需已安装 / 未安装 / 可更新 / 损坏状态，并给出缓存路径与校验信息。
- `install_from_url()`：默认按 `url_template` 渲染 GitHub Releases 下载地址，也支持显式镜像 URL；通过系统 `curl`（参数数组、不经过 shell）下载到临时文件；校验 64 位 SHA-256（显式覆盖 > manifest 回填；都没有则拒绝安装），通过后安全解压到 staging 再原子替换旧目录。
- `install_from_file()`：离线 zip 导入，走同一 SHA-256 校验 / 安全解压 / 落盘流程；`remove_package()` 只允许卸载 ondemand 包并清理目录与记录。
- 安全：仅允许 http/https 且拒绝空白/引号/反斜杠/控制字符；zip 拒绝绝对路径、`..`、盘符冒号、符号链接，限制 20000 文件 / 1GiB 解压体积 / 512MiB 下载体积；校验失败或解压异常不破坏已安装旧版本。
- 前端 `PluginPanel.svelte`：展示按需包状态（版本/来源/文件数/大小/SHA-256 前缀）、下载安装 / 更新 / 重新下载 / 卸载按钮，以及「离线包 / 镜像安装」卡片（目标包下拉 + 本地 zip 路径 + 自定义 URL + 手动 SHA-256）；rc1 `manifest.sha256` 已回填，一键下载可用；若未来包缺 SHA-256 仍禁用下载并提示可用离线/镜像安装。
- 当前 all 347 工具仍随仓库内置；按需包缓存用于离线分发与后续扩展加载，安装目录路径由 `package_status` 返回。rc1 已用安装目录 manifest + 发布 zip 对 6 个 ondemand 包逐一走 `install_from_file` → `remove_package` 冒烟通过（rc1 后续新增工具尚未重新打包，14 包哈希仍指向已发布 rc1 构建）。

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

状态：`AppState { session: Mutex<Option<Session>>, lab: Mutex<Option<LabProcess>>, repo, manifest, sidecar, scripts, pkg_dir }`；启动时解析仓库根目录（`CTFKIT_REPO` 或从可执行文件/当前目录向上查找 `scripts/manifest.json` + `v2/manifest/manifest.v2.json`），`pkg_dir` 取 `CTFKIT_PACKAGE_DIR` 或 `app_local_data_dir()/packages`。`RunEvent::Exit` 时停止内置靶场、取走 Session 并 `ws.close()` 清理临时工作区。

| 命令 | 说明 |
|---|---|
| `workspace_new` / `workspace_snapshot` / `workspace_close` | 新建临时工作区 / 读取快照 / 关闭并清理 |
| `fact_set(key,value)` / `fact_delete(key)` | 手改（来源=user）/ 删除事实 |
| `check_target(url,scan)` / `authorize_target(url,scan)` | 白名单校验 / 确认授权 |
| `oneclick_sqli(url,param,quote,comment)` | SQLi 一把梭（兼容 beta1），返回 `{outcome, workspace}` |
| `oneclick_web(chain,url,param,quote,comment,options)` | beta2 Web 全链一把梭（当前 15 条链；rc1 新增 `sqli_err` 与 `xss`，rc1 后续新增 `nosql`、`crlf`、`hdr`），返回 `{outcome, workspace}` |
| `plan_start(input, budget?)` | 通用 Plan 引擎入口：自动识别链/生成候选假设/DAG/预算；返回 `{outcome, workspace}` |
| `plan_resume` / `plan_choose(option_id)` | 授权后继续 / 选择预算或耗尽决策选项 |
| `plan_select_hypothesis(id)` | 手动选择候选假设并执行 |
| `plan_resume_node(node_id)` / `plan_rerun_node(node_id, overrides)` | 从步骤继续 / 换策略重跑（overrides 如 `quote=""`） |
| `plan_adjust_priority(id, delta)` / `plan_set_budget(...)` / `plan_llm_config(config, api_key?)` | 调优先级 / 热更新预算 / 配置可选 LLM 反思 |
| `solver_probe` / `solver_solve(spec)` | z3/sympy 探测与求解 |
| `choose_branch(option_id)` | 选定旧版分支方案，返回 `{outcome, workspace}` |
| `run_tool(tool_id, overrides)` | 直接运行单个工具（受白名单约束） |
| `run_script(name, code, lang)` | 保存并运行用户脚本（python/javascript） |
| `read_file(path)` / `write_file(path, content)` | 工作区内读写（防目录穿越） |
| `export_exp` / `export_writeup` / `save_zip(dest)` | 导出脚本（按当前链分派 UNION/布尔盲注/时间盲注/Web 请求重放）/ writeup / 做题包 zip |
| `manifest_info` / `manifest_tools` / `probe_runtimes` | 版本、工具数、插件包元数据 / 全部工具定义 / 运行时探测 |
| `package_status` / `package_install(id,url?,sha256?)` / `package_import(id,path,sha256?)` / `package_remove(id)` / `open_package_dir` | 插件包状态 / GitHub 或镜像下载（async + spawn_blocking）/ 离线 zip 导入 / 卸载 / 打开本地缓存目录 |
| `lab_status` / `lab_start(port?)` / `lab_stop` / `open_external(url)` | 本地 VulnLab 起停与状态 / 打开 http(s) 外部链接 |
| `set_ai_key` / `get_ai_key` / `clear_ai_key` / `resolve_key` | AI Key：Windows 存 Credential Manager（keyring 3 `windows-native`），不写配置文件；读取兼容环境变量；`resolve_key` 在 Rust 内解析（显式环境变量 → Provider 环境变量 → 凭据管理器），Key 不经过前端回传 |
| `ai_chat(provider, endpoint, model, messages, temperature, timeout_s, api_key_env)` | AI 助手对话：`core/src/ai.rs` 调用 sidecar `cmd_llm`（OpenAI 兼容 `/chat/completions`，超时上限 180s，本地端点免 Key），返回 `{content, model, usage, elapsed_ms}`；错误以中文串返回且不泄漏 Key |

> 所有自定义命令使用 `#[tauri::command(rename_all = "snake_case")]`，与前端传入的 snake_case 参数键一致。

## 9. 前端结构（`v2/app`，Raycast 风重做）

- `src/routes/+layout.ts`：`prerender = true; ssr = false`（adapter-static 输出 SPA `build/index.html` 作为 fallback）。
- `src/routes/+page.svelte`：整体壳（Raycast TopBar + 三栏/双栏/单栏 + side-drawer/backdrop + 弹窗 + toast stack）；`handleLayout`：`>=1400` 三栏、`>=760` 左+中（右抽屉）、`<760` 仅中（左右抽屉）；`Ctrl+K` 打开命令面板；`Esc` 分层关闭 palette/弹窗/抽屉。
- `src/lib/store.svelte.ts`：Svelte 5 runes 全局状态（snapshot、Plan 输入 `planTarget/planAttachment/planType/planCustomType/globalInput`、预算字段、LLM 字段、`theme/density/reduceMotion` 持久化到 localStorage 并写 `<html data-*>`、`dagOpen/dagFullscreen/settingsOpen/settingsTab`、授权/插件/编辑器/toast）；`startPlan/startPlanFromGlobal/resumePlan/choosePlanOption/selectHypothesis/adjustPriority/resumeNode/rerunNode/applyBudget/applyLlmConfig/refreshRuntimes/solverProbe`；授权后 `confirmAuth` 调 `plan_resume`。
- `src/lib/api.ts`：Tauri 检测（`__TAURI_INTERNALS__` / `__TAURI__`）→ `@tauri-apps/api/core` 的 `invoke`；否则 `MockBackend`。
- `src/lib/mock.ts`：浏览器演示用后端（同命令名/同返回结构，不触发真实网络）；完整 mock Plan 状态机（未授权只建 Plan、授权后 resume、优先级/预算/LLM、非注入目标 `plan_exhausted` 3 选项、rerun/select、solver probe）。
- `src/lib/logic.ts`：纯函数（flag 提取、事实分类/分组、缺失提示、`resolveLayout`、`parseGlobalInput`、`PLAN_TYPE_OPTIONS`、评分/状态/stagger 辅助、DAG `computeNodeDepths`/`buildDagLayout` 8px 整数坐标、命令过滤）。
- 组件：`TopBar`（居中全局 pill + 右侧纯图标按钮 tooltip）、`PlanView`（通用输入、候选假设卡、单栏 `.timeline` 步骤卡、分支决策、FLAG、LLM 反思、覆盖参数重跑/继续、内嵌 DAG）、`DagView`（抽屉/全屏 SVG DAG）、`FactBoard`（分组/缺失/空状态/增删改）、`ArtifactsPanel`（Lucide 文件图标、编辑器、zip）、`AuthDialog`、`CommandPalette`、`PluginPanel`、`SettingsDialog`（外观/算法预算/LLM 反思/求解器与运行时/工作区）。旧 `ActionStream.svelte` 已删除。
- 设计系统：`src/app.css` 重写 Raycast 风（见 §14）。
- 测试：`src/lib/logic.test.ts` 24；`src/lib/components/layout.test.ts` 6（jsdom DOM/断点）；`vite.config.ts` 仅 `mode==='test'` 时 `resolve.conditions=['browser']` 让 Svelte5 组件可 mount。

## 10. 安全边界与注意事项

- 白名单校验在 Rust Runner 内（不是仅前端），直接调 `run_tool` 也会被拦截；拦截时不启动 sidecar。
- `safe_join` 拒绝 `..`、绝对路径与盘符；文件读写限定在工作区内。
- 工具子进程超时（默认 120s）由 sidecar 处理，超时返回 `timed_out=true` 并记录失败动作。
- sidecar 仅接受 stdin JSON 请求，不接受任意外壳命令字符串；`run-script` 的文件名取 `basename`。
- beta1 原型未实现签名校验 / 沙箱隔离；发布前需补充（见 `docs/BETA1_SCOPE.md`）。

## 11. beta2 Web 全链状态机与契约

### 11.1 Runner：`--json <文件>` 输出模式
- manifest v2 契约新增 `json_file_arg: Option<String>`（如 `"json"`）与 `timeout_s: Option<u64>`。
- `Runner::run_tool` 对声明了 `json_file_arg` 的工具：在 resolve 前把该 arg 覆盖成工作区 `.ctfkit/out/<action_id>.json`（并清理旧文件）；执行后若文件存在则读入解析：数组 → `{"rows":[...]}`（适配 41_web_inject 扫描的 `rows[{level,cat,name,param,payload,evidence}]`），对象原样；stdout 追加一行解析记录；后续 `produces` 按 JSON path 取值（`rows[0].param` / `payload` / `evidence` / `flag` / `final_url` …）。
- 脚本路径：`entry` 以 `v2/` 开头时相对仓库根解析（`v2/tools/web/...`），否则相对 `scripts/`；等价命令显示 `python3 v2/tools/...` 或 `python3 scripts/...`。
- `detect_python()`：按 `python3 → python → py` 实际执行 `-c` 输出 `ctfkit-py3` 探测（规避 Windows App Execution Alias）。

### 11.2 契约（347 工具 / 35 Web+SQLi 契约）
- SQLi 13 契约（修正）：`bool_compare` 产出 `target.quote`（数字型可为空）；`bool_engine` 移除 `--true/--false` 强制 consume（让脚本自动校准），`max` 默认 120；`time_calibrate` 的 `sqli.time_sleep` 取 `workable[0].payload`（如 `sleep(1.0)`）；`time_engine` 增加 `max=120` 与 `timeout_s=900`。
- Web 扫描（`ssti_scan`/`cmd_inject`/`traversal_scan`/`ssrf_scan`/`xxe_scan`/`upload_scan`/`noalnum_scan` + rc1 `xss_scan`/`err_payload` + rc1 后续 `nosql_scan`/`crlf_scan`/`hdr_scan`）：`direction="web"`、`scan=true`、`json_file_arg="json"`，消费 `target.url/target.param`，产出 `web.param` / `web.scan_name` / `web.scan_payload` / `web.scan_evidence`（或 `web.payload`/`web.evidence`），`next=[对应 exploit]`，分支 `scan_no_hit` 给 2–3 方案。
- Web 利用（`ssti_exploit`/`cmd_exploit`/`lfi_exploit`/`ssrf_exploit`/`xxe_exploit`/`upload_exploit`/`noalnum_exploit` + rc1 `xss_exploit` + rc1 后续 `nosql_exploit`/`crlf_exploit`/`hdr_exploit`）：`json_file_arg="json"`，产出 `web.kind/web.payload/web.evidence/web.flag/web.final_url`（upload 额外 `web.uploaded_url`），分支 `exploit_no_flag` 给 2–3 方案；`ssti_exploit` 额外 consume `web.scan_payload → syntax`。rc1 后续新增扫描/利用均先取基线响应，只认相对基线新增的 flag/成功态/注入标记。

### 11.3 Solver 状态机（`Session::oneclick_web`）
- 输入：`chain`、`url`、`param`、`quote`（显式空串=数字型）、`comment`、`options: Map<String,Value>`（按工具已知参数过滤，如 `cmd=cat /flag`、`file=/flag`、`target=...`、`payload=...`、`sql=...`、`seconds=0.05`、`repeat=1`、`delay=0`）。
- 固定链：`stage_web_scan` 跑扫描 → `scan_hit`（rows 非空或对象 `ok/payload`）→ 把 `web.param` 写回 `target.param` → `stage_web_exploit` 自动跑利用（注入用户 options + 链默认值）→ Runner flag 正则命中返回 `FlagFound`；失败进 `decision_web_scan_no_hit` / `decision_web_no_flag`。
- 分支续跑 `continue_chain_branch`：扫描/利用结果决定继续、再决策或 `Done`（`tried_options` 去重，方案数保持 2–3）。
- 布尔全自动：`stage_bool_compare` → 无判据且 quote 非空时自动置空 quote 重试一次（数字型）→ `stage_bool_engine` 默认 `sql=(SELECT flag FROM users LIMIT 1)` → 无 flag 进 `decision_bool_no_flag`（时间盲注 / 报错注入 / flag_hunt）。
- 时间全自动：`stage_time_calibrate` 无阈值/无 sleep 时自动数字型重试 → `stage_time_engine`（`what=flag`、threshold/sleep 由事实带入）；空值且 quote 非空自动数字型重试一次；失败进 `decision_time_no_flag` / `decision_time_calibrate_failed`。
- `choose_branch`：执行选项工具；若 override 带 `quote` 同步写回 `target.quote` 事实；命中 flag → `FlagFound`；否则按 `active_chain` 分派续跑。

### 11.4 导出（`Session::export_exp`）
- `sqli` → 既有 `export_sqli_exp`。
- `sqli_bool` → 独立布尔盲注复现脚本（`BASE+QUOTE+" AND "+cond+COMMENT`、真/假响应指纹、二分 length/substr，JSON 字符串常量嵌入）。
- `sqli_time` → 独立时间盲注复现脚本（`... AND cond AND sleep(...)`，`threshold` 来自 `sqli.time_threshold`，`sleep` 来自 `sqli.time_sleep`）。
- 其他 Web 链 → 从最近成功动作的 JSON `steps` 生成请求重放脚本（支持 GET/POST、headers、body、上传两步），跑完统一 flag 正则输出。
- `writeup.md` / zip 保持既有格式，含 `web.*` 事实与动作流。

### 11.5 前端（旧版说明，当前由 PlanView 承载）
- `WEB_CHAINS`（`logic.ts`）保留 15 条链元数据（label/short/hint/labUrl/expectedFacts），用于 Plan 题型选项、识别 chips 与缺失提示；`PlanView` 以通用目标/附件/题型输入 + `input.custom-type` 自定义输入取代旧 `ActionStream` 的链下拉大表单（自定义非空优先）；旧 `oneclick_web` / `choose_branch` 后端命令仍保留兼容。
- 当前界面与 PlanView 说明见 §9、§13、§14。

### 11.6 VulnLab 新增靶位
- `POST /vuln/upload`（multipart 任意文件上传，内存 `UPLOAD_STORE`）+ `GET /uploads/<name>`（`.php` 带 `?cmd=` 模拟 `system`，`cat /flag` 返回 `flag{s2_upload_webshell}`）。
- `GET /vuln/noalnum?code=`：WAF 拦 `[A-Za-z0-9]`；无字母数字表达式用 `~'...'`（percent 编码非 ASCII 字节）绕过，模拟解码位运算取反；解码含 `phpinfo` 返回 PHP 版本页，含 `system/highlight_file/...` + `/flag` 返回 `flag{s2_noalnum_rce}`。
- `GET /vuln/ldap?user=`（rc1 后续 HDR 链）：`user` 含 `*` / `)(` / `|` 或 `admin/admin123` 时返回「登录成功：欢迎管理员」与 `flag{s2_hdr_ldap_bypass}`；`GET /vuln/xpath?user=`：去空格小写包含 `'or'1'='1` / `|//` / `or1=1` 时返回管理员与 `flag{s2_hdr_xpath_bypass}`。`GET /vuln/nosql?user=admin`（`$regex` 返回 `flag{s2_nosql_regex_drawer}`）与 `GET /vuln/crlf?next=/`（`%0d%0aX-Boss` 302 响应头返回 `X-Injected: W7XK` 与 `X-Stage2: flag{s2_crlf_boss_header}`）同步纳入 15 条 Web 链回归。


## 12. Windows 真机兼容（beta2）
- Tauri `Cargo.toml`：`ctfkit-core` 路径 `../../core`，桌面 `crate-type = ["staticlib","rlib"]`（避免 GNU PE cdylib ordinal >65535）。
- `icons/icon.ico` 随仓库提供；`tauri.conf.json` 默认窗口 840×500、最小 760×460；Rust setup 用 `fit_window_to_work_area` 读取当前 monitor `work_area`（按 scale_factor 转逻辑像素）clamp 初始尺寸并居中。
- 前端 `handleLayout`：`>=1400` 三栏；`>=760` 左 260（<1050 时 230）+ 中栏、右栏抽屉；`<760` 仅中栏、左右抽屉；抽屉 absolute 覆盖在 body 内容区，标题栏 `@media (max-width:980px)` 自动换行。

## 13. 通用 Plan 算法引擎（`v2/core/src/plan.rs`）

### 13.1 Schema（serde snake_case）
```
Plan {
  input: PlanInput { target, attachment, problem_type, description, options }
  budget: PlanBudget { max_parallel=3, max_candidates_per_round=8, max_requests=24,
                       max_duration_s=180, max_cost=40,
                       requests_used, elapsed_ms, cost_used, over_budget, over_budget_reason }
  status: PlanStatus = draft|running|needs_decision|needs_auth|flag_found|budget_exhausted|failed|done
  detected: DetectedInfo { chain?, url?, param?, quote?, comment?, confidence, evidence[] }
  hypotheses: Hypothesis[] {
    id, chain, title, description,
    status: candidate|running|supported|rejected|pruned|selected|failed,
    score, confidence, cost, response_diff, priority,
    score_detail: ScoreDetail { utility, response_diff, confidence, cost, priority, signals[], formula },
    probe_tool?, probe_done, overrides{}, evidence[], prune_reason?, source("algorithm"|"llm"), parallel_group?
  }
  nodes: PlanNode[] { id, title, tool?, hypothesis_id?, kind(probe|step|exploit|export|branch),
    status: pending|running|ok|failed|blocked|skipped|pruned, depends_on[], overrides{}, action_id?,
    score?, confidence, cost, evidence[], prune_reason?, note?, attempts }
  edges: PlanEdge[] { from, to, kind(dependency|branch|fallback), label? }
  decision?, flag?, message, llm: LlmConfig, reflections: LlmReflection[],
  algorithm: AlgorithmMeta { name, search, heuristic, scoring_formula, ... }, ...
}
```

### 13.2 算法流程
1. `build_plan(input, budget)`：从题面/URL/路径/描述/题型提示识别主链（15 条 Web 链 + SQLi），`CHAIN_METAS` 给出每链 cost/priority/probe_tool；生成 3–8 个候选 `Hypothesis`（初始 `response_diff=0`、评分按置信度/代价），建根节点与 probe 节点；`validate_dag` 保证无环且边/依赖引用存在。
2. `plan_start_with_budget`：白名单校验（未授权只建 Plan 返回 `needs_auth`，不执行工具、不写事实/flag）；应用 `llm_pending`；数字型参数盲注默认 `quote=""`；进入 `plan_execute_frontier`。
3. `plan_execute_frontier` 循环：
   - `best_next_candidate` 按 utility 排序取前 `max_candidates_per_round` 个未探测候选并行探测（同一时间最多 `max_parallel`）；
   - 每个 probe 结果由 `plan_probe_evidence` 计算响应差异/置信度/signals，写回节点与假设；
   - 无 Supported 时继续下一轮；候选耗尽则（若启用 LLM 且未反思）`plan_maybe_reflect("exhausted")`，产生 LLM 候选则可继续探测，否则 `plan_exhausted_decision`（`plan-retry-best` / `plan-switch-blind` / `plan-manual`）；
   - 有 Supported 时 `pick_winner`（主链分数距最高 ≤0.15 优先主链）→ `prune_losers` 给落选/被拒假设计算并写 `prune_reason` → `plan_select_and_execute` → `plan_execute_selected` 执行链步骤；
   - 当前假设执行失败无 Supported 回溯时，若存在 `source="llm"` 未探测候选，加 `fallback` 边并继续循环探测。
4. 评分：`utility = clamp(0.45×response_diff + 0.40×confidence + 0.15×(1 - cost/(cost+5)) + 0.05×priority, 0, 1)`；`priority ∈ [-5,5]`；`plan_adjust_priority` 重算并排序。
5. 预算：Runner `run_step` 前后调用 `plan_before_request/plan_after_request` 累计请求/耗时/代价；`plan_budget_pause_if_needed` 在超预算时置 `budget_exhausted` 并返回 3 选项 `budget-continue`（自动追加预算）/`budget-narrow`/`budget-stop`；`plan_set_budget` 热更新并解除暂停。
6. 手动控制：`plan_select_hypothesis`（强制候选并执行，其余置 pruned）、`plan_resume_node`、`plan_rerun_node(node, overrides)`（如 `quote=""` 写回 `target.quote`，可触发后续阶段）。
7. LLM 反思：`LlmConfig{enabled, endpoint, model, api_key_env, temperature}`；仅 `enabled && endpoint` 才调用 sidecar `llm`；输出解析 `summary/suggestions`（chain/title/tool/rationale/confidence/overrides），有效建议加 `source="llm"` 假设并记录 `LlmReflection{stage,status,summary,suggestions,error}`；失败记录 error 并继续算法。默认关闭，测试用本地 OpenAI 兼容 mock 验证。
8. 求解器：`solver_script_path` → `v2/tools/solver/solver_iface.py`；`solver_probe` 返回各 backend 可用性/版本/install_hint；`solver_solve` 支持 z3 SMT-LIB2（`check-sat/get-model` 解析 `solution`）与 sympy；缺依赖 `ok=false`。
9. 持久化/导出：`plan_sync_from_actions` 把 Runner 动作回填节点/假设；`.ctfkit/plan.json`；writeup 增「通用 Plan（算法引擎）」段（状态/识别/预算/算法/公式/候选假设表/步骤/反思）；runner/CLI/Tauri 共用同一 `Session` API。

### 13.3 CLI 与 Tauri 对应
- CLI：`ctfkit-core [--repo DIR] plan --url URL [--attachment FILE，别名 --attach] [--type auto|web|链名|本地文件链] [--desc TEXT] [--authorize | --authorize-scan] [--budget-requests N] [--budget-seconds N] [--parallel N] [--candidates N] [--opt key=value ...] [--choose option_id ...] [--export-exp] [--writeup] [--zip PATH] [--out DIR] [--json]`；`solver --probe | --spec JSON | --json JSON`。
- Tauri：`plan_start/plan_resume/plan_choose/plan_select_hypothesis/plan_resume_node/plan_rerun_node/plan_adjust_priority/plan_set_budget/plan_llm_config/solver_probe/solver_solve`（均为 `rename_all="snake_case"`）。

## 14. Raycast 风 GUI 设计系统（`v2/app`）

### 14.1 设计 tokens（`src/app.css`）
- 主题：默认暗色暖炭（背景 `--bg`/面板 `--panel`/浮层 `--elevated` 分层，暖光晕 `--glow`，轻玻璃 `backdrop-filter: blur`，1px hairline `--line`）；`html[data-theme='light']` 暖纸浅色主题全面重算 tokens；顶栏或设置切换，localStorage 持久化。
- 强调色：单一珊瑚 `--accent:#ff6a4d`（hover/active/焦点环/评分条统一使用，不混用多强调色）。
- 间距/圆角/字号：8px 网格 tokens（`--sp-1..` 8/16/24 等）、统一圆角与控件高度；紧凑/舒适两档通过 `html[data-density='comfortable']` 放大行高与点击区（默认紧凑 Raycast 风，点击区仍 ≥32px）。
- 动效：`--ease-spring` 与 150–300ms 过渡；hover 光晕/焦点环、drawer 滑入、弹窗/命令面板入场、候选评分条 width 动画、步骤卡 stagger（`staggerDelay`）/展开、toast 入场；`html[data-reduce-motion='1']` 与 `@media (prefers-reduced-motion: reduce)` 全局禁用/缩短动效。
- Primitives：`.btn/.btn-primary/.btn-ghost/.icon-btn/.input/.select/.chip/.card/.tabs/.tab/.dialog/.dialog-head/.dialog-body/.dialog-foot/.drawer/.palette-dialog/.switch/.seg-card/.toast/.score-fill/.step-card/.hyp-card/.branch-card/.fact-item/.empty-state/.kbd/.code-block/.side-drawer/.drawer-backdrop`。
- 图标：`lucide-svelte`（Shield/Sparkles/Folder/FileCode/Settings/Sun/Moon/Terminal/Play 等），flag 保留 emoji；纯图标按钮带 `data-tip` tooltip 与 `aria-label`。

### 14.2 布局与四区域
- 顶栏：左侧面板开关/工作区信息/品牌+版本；中间 `.global-trigger` 全局输入 pill（点击或 Ctrl+K 打开命令面板）；右侧纯图标按钮（新建、关闭清理、主题、插件、设置）；断点处 CSS 隐藏次级文字，禁止换行裁切。
- 三栏边界：`resolveLayout` 阈值 `>=1400 three / >=760 two / else compact`；`three` 左栏/中栏/右栏 grid 固定间距与 hairline；`two` 右栏为 `.side-drawer.right-drawer`；`compact` 左右均为 side-drawer + backdrop。
- 中栏 PlanView：通用输入卡（目标/附件/题型 14 项预设 + 同屏 `input.custom-type` 自定义输入优先）；识别/预算 chips；状态 banner；FLAG banner；2–3 方案分支卡；候选假设卡（评分/置信度/代价条 + signals + 剪枝原因 + 选假设/优先级 ±）；单栏 `.timeline` 步骤卡（展开/收起、命令行/stdout/stderr/flag、评分公式、依赖 chips、`rerunText` 覆盖参数 + 换策略重跑/从此步继续）；LLM reflections；算法 details；DAG 抽屉/全屏。
- 左栏 FactBoard：`groupFactsByCategory` 分组（target/flag/sqli/web/export/other）、缺失 `.missing-box`、空状态、添加/编辑/删除。
- 右栏 ArtifactsPanel：Lucide 文件类型图标、产物列表、zip 输入、编辑器 textarea（重载/保存/运行/导出）。
- 弹窗：AuthDialog / PluginPanel / SettingsDialog（5 tabs：外观、算法预算、LLM 反思、求解器与运行时、工作区）统一 `.scrim/.dialog/.dialog-head/.dialog-body/.dialog-foot`；toast-stack 带 Lucide 图标。
- 命令面板：空查询列全部命令；非空首项「用此输入生成 Plan（一把梭）」+ 已有 Plan 加「用此输入重新规划（换策略）」；`.palette-parse` 显示 `目标：/附件：/描述：` chips；键盘 ↑↓/Enter/Esc。

### 14.3 前端回归测试
- `src/lib/logic.test.ts`（24）：布局断点、全局输入解析、Plan 题型/状态/事实分组、DAG 分层（含悬空边过滤/环兜底）、Mock Plan 状态机（未授权/授权/预算/LLM/优先级/非注入三选项/10 链识别）、solver probe。
- `src/lib/components/layout.test.ts`（6，`@vitest-environment jsdom`）：TopBar（居中全局入口+纯图标+品牌版本+打开 palette）；CommandPalette（URL/附件解析+空查询命令）；PlanView（通用输入、14 项下拉与 custom-type 同屏、无 SQLi 专属大表单、hyp 评分/剪枝/优先级、单栏 timeline、展开/重跑、flag banner、DAG 抽屉节点边、全屏）；FactBoard（分组/缺失/添加）；ArtifactsPanel+SettingsDialog（Lucide 图标、appearance/budget/llm/solver 页签）；断点 1920/1366/853/759 + 页面 `.layout-*`/side-drawer/backdrop。
- `vite.config.ts`：`defineConfig(({mode}) => ...)`；`mode==='test'` 时 `resolve.conditions=['browser']`，解决 Svelte 5 组件 mount 走 server 入口报错。
- 结果：`svelte-check` 0 errors / 10 warnings（仅 `{@const}` deprecation）；`vitest 30 passed`；`vite build` 成功。

## 15. rc1 打包与发布（2026-12-31）

- **Manifest 哈希回填**：`manifest/build_manifest_v2.py` 读取可选 `manifest/package_sha256.json`（`version` + `assets` 映射），生成 `manifest.v2.json` 时把 14 个 `packages[].sha256` 从 `None` 回填为发布附件 SHA-256；不改包映射/工具定义。
- **发布包生成（`v2/packaging/build_release_packages.py`）**：按固定的包 → 目录文件映射收集运行文件（core=`scripts/manifest.json,scripts/_dicts.py,scripts/dicts,v2/sidecar/ctfkit_sidecar.py,v2/tools/npu/npu_backend.py,v2/tools/solver/solver_iface.py,recipes,README.md,LICENSE`；web=`scripts/web,v2/tools/web`；pwn=`scripts/pwn,scripts/kernel`；crypto/reverse/misc/traffic/ai-security/academy/cloud/chain/mobile/ops 按各自脚本目录；misc 含 `scripts/forensics`；academy 含 `scripts/academy,scripts/web/lab`；ops=`scripts/automation`；full-offline=`scripts,v2/tools,v2/sidecar,recipes,README.md,LICENSE`）。生成确定性 zip（固定 `2026-12-31 00:00:00` 时间戳、路径排序、deflate 9），每个 zip 内置 `pack.json`；不把 `manifest.v2.json` 放进 zip（避免自哈希循环）。`--write-manifest-hashes` 写出 `package_sha256.json` 供 manifest 回填。
- **MSI 资源暂存（`v2/packaging/stage_msi_resources.py`）**：把 `recipes`、`v2/sidecar`、`v2/tools`、`v2/manifest/manifest.v2.json`、`scripts`（排除任意 `docs` 子目录，规避历史乱码文件名在 WiX 936 代码页下的 `LGHT0311`）复制到 gitignore 的 `v2/packaging/msi_resources/`（392 文件）；`tauri.conf.json` 的 `bundle.resources` 指向该 staging 目录。
- **MSI 配置**：Tauri `productName=CTFkit 2.0`、`version=2.0.0-rc1`、`identifier=com.better.ctfkit`、窗口标题 `CTFkit 2.0 rc1`、`bundle.active=true`、`targets=["msi"]`、`publisher=axiuci`、WiX `version=2.0.0` / `language=zh-CN` / `upgradeCode=F5403F12-EFFE-4D4E-B6C9-7BF157222132`；安装二进制 `ctfkit-app.exe`，安装目录 `C:\Program Files\CTFkit 2.0`（与 1.x 的 `%LOCALAPPDATA%\Programs\CTFkit` 并存）。
- **产品包**：`releases_v2.0.0-rc1/CTFkit-2.0.0-rc1-x64.msi`（8,462,099 B，SHA-256 `b8984ab2bd8a0670cac026522bdbf31a399e3c2706adcdd3edd9016861ca9a53`）+ 14 个 `ctfkit-2.0.0-rc1-*.zip` + `SHA256SUMS.txt`；附件哈希同时写入 `manifest.v2.json` 与 `package_sha256.json`，随 `v2.0.0-rc1` GitHub 预发布。
- **安装件验证路径**：核心 CLI/Plan 可用 `ctfkit-core --repo "<安装目录>"` 直接以安装目录的 manifest/sidecar/scripts/v2/tools 为根运行；安装目录与仓库 manifest 字节一致，rc1 真机已凭此跑通 `xss` / `sqli_err` 从安装目录资源命中 flag。已安装 exe 的 WebView2 会覆盖 `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`，无法用环境变量启 CDP，GUI 冒烟使用真实桌面截图 + 后端全链路。

## 16. AI 助手与 AI Security 攻防工作台（rc1 后续工作区，2026-12-31）

### 16.1 AI 助手（默认关闭）
- **后端**：`v2/sidecar/ctfkit_sidecar.py` 的 `cmd_llm` 扩展为 OpenAI 兼容 `/chat/completions` 调用（endpoint 支持根地址 / `/v1` / 完整 `/chat/completions`，本地 loopback 免 Key，timeout 上限 180s，返回 `model/usage`）；`v2/core/src/ai.rs` 通过 sidecar 调用并结构化解析；Tauri `ai_chat` 为 async 命令，使用 `secrets::resolve_key` 解析 Key 后经 stdin payload 传给 sidecar，Key 不出现在命令行或日志。
- **前端**：`aiProviders.ts`（Provider 预设 OpenAI / DeepSeek / Ollama / llama.cpp / 自定义、配置规范化与持久化 `ctfkit.ai.v1`、工作区摘要构造、系统提示、代码块切分 `parseMessageSegments`、金丝雀生成）；`AiAssistantView.svelte` 提供默认关闭空状态、快捷问题、多轮消息、代码块安全渲染与复制、错误卡重试、右侧连接配置（Endpoint / Model / 环境变量 / Key 保存与清除 / Temperature / Timeout / 附带上下文开关）与隐私说明；仅用户点击发送时才请求，不读本地文件、不自动执行工具。

### 16.2 AI Security 攻防工作台
- **元数据与摘要**：`aiSecurity.ts` 收录 1.x 全部 20 个 `ai_security` 工具（防御 12 + 攻击 8）：`AiSecMode`、`AI_SECURITY_TOOLS`、`AI_SECURITY_TOOL_IDS`、`AI_SECURITY_CATEGORIES`、`aiSecurityMeta`、`aiSecurityToolsForMode`、`defaultsForAiTool`、`summarizeAiSecResult`；`summarizeAiSecResult` 将各脚本 JSON 归一为结论 / 指标 / 发现与证据 / 建议，无法解析时回退原始输出摘要。
- **工作台 UI**：`AiSecurityView.svelte` 防御 / 攻击双模式、分类筛选、搜索、工具列表、详情表单（sample 预填、select 参数同时渲染下拉与可见自定义输入框、自定义非空优先并进入等价命令行预览、文件浏览、必填校验）、运行结果中文摘要、「让 AI 助手分析」、「在手动做题中打开」。
- **真实 LLM 端点探针**：攻击模式特殊入口 `__endpoint_probe__`；复用 AI 助手 Provider，构造含模拟系统提示与随机金丝雀标记的两次消息请求（仅 1 次发送），提供 4 个预设载荷 + 可见自定义载荷（非空优先、切换预设不清空自定义），预览实际请求 URL，结果区分泄露 / 未泄露 / 失败三态并显示端点回复与耗时。
- **安全边界**：AI 助手与探针只在显式开启且用户点击发送时请求配置的端点；Key 仅保存到系统凭据管理器或环境变量；探针使用非敏感金丝雀标记，不携带真实秘密；AI Security 工具运行仍走 Rust Runner 白名单与授权流程。

### 16.3 验证与入口
- 入口：顶栏新增「AI 助手」「AI 安全」tab，`Ctrl+K` 命令面板新增打开 AI 助手与 AI Security 工作台命令，`+page.svelte` 全宽视图承载。
- 测试：`ai-views.test.ts`（4 个 jsdom 视图测试：AI 助手默认关闭 / Key / 开关 / 对话 / 代码块 / 清空 / 切换 Provider / 清 Key；AI Security 防御运行 / 攻击模式 / select 自定义优先 / 端点探针三态 / 金丝雀轮换；20 工具元数据与 Mock 摘要覆盖）；`core/tests/invariants.rs` 新增 `ai_chat_sidecar_openai_compatible_roundtrip_and_errors`（本地 mock OpenAI server 验证请求路径、Bearer、messages、model 与错误分支）。全量结果：前端 5 files / 48 passed；Rust core 32 unit + 16 invariants = 48 passed；`manifest-check` 347 tools / 14 packages / 2.0.0-rc1 OK；Windows 真机 CDP 复验 AI 助手对话 / 错误重试 / 凭据保存清除 / AI Security 工具 / 端点探针 / 暗浅主题（截图 `screenshots_rc1_ai/`）。

## 17. Reverse / Pwn 本地文件 Plan 编排（rc1 后续工作区，2026-12-31）

### 17.1 目标与范围
只面向**本地可读文件型题目**（非 HTTP URL），在同一个 Plan DAG / 评分 / 预算 / 步骤时间线 / 事实黑板 / 产物面板框架内跑通 Reverse 与 Pwn 的自动编排；Web/URL 路径保持原行为。支持 4 条文件链：

| chain | 角色 | probe / 主阶段 | 终止 |
|---|---|---|---|
| `reverse_flag_hunt` | Reverse · 敏感串/flag 猎取 | `secret_scan` → `strings_scan --grep flag` | 命中即 FlagFound；未命中 Done |
| `reverse_format` | Reverse · 文件格式识别与静态分流 | `magic_sniff` / `rev_compiler_id` → 按类型 follow-up | 命中 FlagFound；否则 Done（写 `rev.kind/compiler/followups`） |
| `reverse_pack` | Reverse · 编译器/壳与熵值 | `rev_compiler_id` / `packer_id` / `entropy_map` → `upx_helper` | 命中 FlagFound；否则 Done |
| `pwn_triage` | Pwn · 保护检查/泄露/ROP 编排 | `pwn_elf_checksec` → `secret_scan` → `pwn_elf_got_symbols` → `pwn_rop_find` → `pwn_pie_leak_plan` → `pwn_rop_planner` | 内嵌 flag → FlagFound；否则停在 `pwn_strategy` 决策卡 |
| `crypto_triage` | Crypto · 本地文件密码自动编排 | `crypto_unicode_escape` → 自动判别 RSA/哈希/XOR/编码古典 → 对应子链 | 命中即 FlagFound；否则 Done（写 `crypto.kind/followups` 等） |
| `misc_triage` | Misc · 隐写/媒体/归档分诊 | `misc_file_magic` → 按 PNG/WAV/JPEG/MP3/MP4/ZIP/PDF/TEXT 分流 | 命中即 FlagFound；否则 Done（写 `misc.kind/magic/followups`） |
| `traffic_triage` | Traffic · PCAP 流量分析与取证 | `traffic_pcap_summary` → `traffic_service_map` → `traffic_secret_leak_scan` → 协议展开/通用会话分析 | 命中即 FlagFound；否则 Done（写 `traffic.*` 事实） |

### 17.2 Manifest 文件契约
- `build_manifest_v2.py` 新增 `file_contract()`：为本地文件工具生成 `consumes: [{"fact":"target.file","arg":"--file","required":true}]` 与各工具 `--json` 的 `produces`；Reverse/Pwn 之后扩展 `CRYPTO_FILE_TOOLS`（1）、`MISC_FILE_TOOLS`（18）、`TRAFFIC_FILE_TOOLS`（20）。
- 当前 manifest：**347 工具 / 98 契约（Web 35 + Reverse 17 + Pwn 7 + Crypto 1 + Misc 18 + Traffic 20）/ 14 包 / `2.0.0-rc1`**；重新构建后 `manifest-check` 通过（校验 98 个契约工具均确有 `--file` 参数）。Runner 执行 Plan 节点时按契约把 `target.file` 映射成 `--file <path>`，解决旧 manifest 缺 consumes 导致真机全跑成 usage error 的问题（Tauri debug 资源副本需在 `cargo build` 后手动同步 `v2\manifest\manifest.v2.json` 到 `target\debug\v2\manifest\`）。

### 17.3 引擎实现（`plan.rs` + `plan_rev_pwn.rs`）
- **识别与校验**：`plan_start_with_budget` 对非 http(s) 目标按文件路径处理：要求 `looks_like_file_path` 且文件存在，跳过 URL 解析与 `policy.check` 白名单；`target.file` 写入事实；`PlanInput.attachment` 在 target 为空时兜底。题型显式 `pwn`/`reverse` 走别名归一化；显式 `pwn` 只保留 `pwn_triage` 候选（避免 ELF 含 flag 串时 `reverse_flag_hunt` 以 0.94+ 抢跑）。
- **分发**：`plan_execute_selected` 在 `reverse_*` → `stage_reverse_chain`，`pwn_triage` → `stage_pwn_triage_then_decide`。Reverse/Pwn 阶段通过 `rp_do` 执行工具（写 workspaces actions/facts/artifacts，受预算统计），阶段返回后统一 `plan_sync_from_actions` 把动作挂到 Plan 节点。
- **Pwn 决策卡**：`pwn_strategy` 决策包含 3 个 `BranchOption`：`pwn-use-ret2libc` / `pwn-use-ret2text` / `pwn-manual`。前两者在 `plan_choose_pwn_strategy` 写 `pwn.tpl_style` / `pwn.strategy` 后调 `pwn_overflow_template`，把返回的模板写入 `<workspace>/scripts/exp.py`，`refresh_artifacts` 登记产物并写 `pwn.exp_path / pwn.exp_style`，追加第 8 步节点并 Done；manual 不执行任何动作、保留现场并 Done。
- **同工作区重跑隔离**：`Plan` 新增 `action_baseline` / `flag_baseline`（`#[serde(default)]`）；`plan_start_with_budget` 在建 Plan 后记录基线，并清理上一轮链事实（`rev.*` / `pwn.*` / `web.chain` / 不适用的 `target.*`），`flag_baseline>0` 时同时删 `flag` 事实。`plan_sync_from_actions` 只同步 `idx >= action_baseline` 的动作；`rp_latest_json/stdout` 与 Reverse 阶段判断同样按基线过滤；`has_flag/new_flag` 只认本 Plan 新动作的 `action.flag` 或本 Plan 写的 `flag` 事实，不按 `ws.flags.len()` 差值（同一 flag 字符串再次命中会被去重）。
- **Done 收尾**：`plan_execute_selected` 在设置 `PlanStatus::Done` 后再执行一次 `plan_sync_from_actions`，此时 Done 条件把未执行的 pending probe/骨架节点标记为 `Skipped`（原因「流程在分支点/终止处停止，本步骤未执行」），保证静态分流完成时步骤时间线为 7/7 100%。
- **文件模式耗尽分支**：`plan_exhausted_decision` 对 reverse/pwn 使用本地文件语义：重试最佳探测不再清 `target.quote`，备选切换在 `reverse_flag_hunt / reverse_format` 间给出可切换候选，不再出现 SQLi 的「改走时间盲注」文案。
- **Writeup**：`workspace.rs` 生成 writeup 时目标/命令支持 `target.file` 路径。

### 17.4 前端（`types.ts / logic.ts / store.svelte.ts / PlanView.svelte / mock.ts / rev-pwn.test.ts`）
- `WebChain` 联合类型追加 4 条文件链；`FILE_CHAINS` / `ALL_CHAINS` / `isFileChain` 与 `chainInfo / planChainLabel / planChainShort` 统一查全部 19 条链；`FACT_HINTS` 补 `target.file` 及 `rev.* / pwn.*` 提示；`expectedFactsForChain` 对四条文件链给出关键事实集合；`selectKeyFacts` priority 优先展示 `target.file / rev.kind / pwn.exp_path / pwn.strategy / pwn.protections / pwn.arch`。
- `looksLikeLocalFilePath()`（本地路径/常见二进制扩展名/反斜杠，排除 scheme URL）与共享 `parseGlobalInput()`（本地路径含 `C:/`、pyc/pyo/wasm/class/dex/jar/dll/dylib/apk/png 等）；`PLAN_TYPE_OPTIONS` 追加 `reverse` / `pwn` 两项（17 → 19），仍展示自定义题型输入框。
- `store.setPlanType` 切到 reverse/pwn 时清空默认靶场 URL；`startPlanFromGlobal` 解析到附件清空 target、解析到 target 清空 attachment；`startPlan` 本地文件目标跳过 `validateHttpUrl` 与 `check_target` 白名单预检，且新 Plan 开始前清空旧 toast；`PlanView` 目标标签改「目标 URL / 本地文件」、附件提示 ELF/PYC/APK，Done 显示「流程已完成」，`continue` 按钮只在 `running / needs_auth / budget_exhausted` 时显示，flag 横幅仅认当前 Plan 的 `plan.flag` 或 `flag_found` 状态。
- `MockBackend` 增加 `mockPlanTarget()` 与 `buildMockLocalPlan()`：Reverse mock 4 假设/flag_found；Pwn mock 生成 checksec/secret_scan/got/rop_find/pie_leak_plan/rop_planner 步骤与 `pwn_strategy` 决策，选择模板后写 `scripts/exp.py`、登记产物并 Done，manual 不新增动作。`rev-pwn.test.ts` 覆盖题型预设/文件链标签与 expectedFacts/路径解析/Mock Reverse/Mock Pwn ret2libc 与 manual。

### 17.5 验证
- Rust 全量：`cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **34 unit + 22 invariants = 56 passed / 0 failed**；文件链集成测试：`plan_engine_reverse_flag_hunt_end_to_end`、`plan_engine_reverse_format_pyc_triage_runs_followups`（含 Done 后无 pending 节点）、`plan_engine_reverse_rerun_same_workspace_ignores_previous_actions_and_flags`、`plan_engine_pwn_triage_ret2libc_decision_and_template`、`plan_engine_pwn_weak_nx_off_recommends_ret2text_and_manual_branch`、`plan_engine_pwn_template_ignores_previous_workspace_flag_and_stale_rev_facts`；`manifest-check` 347 tools / 14 packages / 2.0.0-rc1 OK。
- 前端：`npm test -- --run` → **54 passed / 6 files**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功。
- Windows 真机（Tauri debug + 生产构建 `vite preview` 1420 + CDP）：Reverse sample.bin 命中 `flag{rev_pwn_fixture_9a2c}`（5/5）；同工作区 `nflag.pyc` 静态分流 Done（7/7、100%）；Pwn `elf_hard_clean.elf` 7/7 停在 `pwn_strategy` 决策卡（推荐 ret2libc），选择推荐后生成 `scripts/exp.py`、8/8、status=done、flag=null、artifacts 含 `scripts/exp.py`；PYC → Pwn 切换后旧 `rev.kind` 已清理。截图 `screenshots_rc1_rev_pwn/`（6 张）+ `REPORT.md`。

### 17.6 rc1 后续工作区 — Crypto / Misc / Traffic 本地文件 Plan 编排
- **引擎**：新增 `v2/core/src/plan_directions.rs`（`stage_crypto_triage` / `stage_misc_triage` / `stage_traffic_triage`），`plan.rs` `CHAIN_METAS` 扩到 22 条、新增 `is_file_family()` 与 `crypto/misc/traffic` 别名、`LOCAL_FILE_EXTS` 扩到音频/视频/文档/归档/证书等。`build_plan` 增加扩展名方向先验（traffic .32、misc .30、crypto .14/证书 .24），文件自动识别时对非扩展名主方向候选 `*0.45` 降权，避免 PNG/WAV/ZIP 被通用 `reverse_format` 抢跑；显式题型只保留对应 triage 候选。新 Plan 清理 `crypto.* / misc.* / traffic.*` 旧事实并沿用 action/flag 基线。
- **Crypto**：读文件 → 识别（RSA 参数哈希/XOR/哈希/编码古典）→ RSA `crypto_rsa_basic --action auto`（后备 wiener / shared_prime，写 `crypto.rsa.*`）→ 哈希 `crypto_hash_id`（已破解 Done，否则 `crypto_hash_crack`）→ XOR `crypto_xor_brute` single→repeating → 编码 `crypto_encoding_tool auto`→`crypto_base_variants auto`→`crypto_classical_cipher railfence auto`→`crypto_affine_playfair affine brute`→条件 `bacon decode`；写 `crypto.kind/encoding_chain/followups` 等。
- **Misc**：`misc_file_magic` 识别载体（png/jpg/gif/bmp/wav/mp3/mp4/zip/pdf/pcap/text/unknown），按载体执行去重静态分诊（PNG：`png_chunk --lsb`→`stego_bits bit0`→`eof_scan`→`strings_entropy`→`bin_grep`；WAV：`wav_lsb extract bits1`→`morse_audio`→EOF/strings；ZIP/JPEG/MP3/MP4/PDF/TEXT 对应 probe/隐写/strings/条件 brainfuck），命中即 FlagFound，否则 Done。
- **Traffic**：`traffic_pcap_summary` → `traffic_service_map` → `traffic_secret_leak_scan`（命中即 FlagFound）；未命中按端口/协议展开 HTTP（`http_extract/http_pairs/webshell_analyze/http_replay/http_blob_list`）、DNS、ICMP、FTP、TLS SNI/证书、ARP，再通用会话统计/TCP 流/扫描/心跳检测，Done 写 `traffic.followups`。
- **前端与 Mock**：`types.ts` 共 22 条链、`FILE_CHAINS` 7 条；`logic.ts` 补 `crypto/misc/traffic` FACT_HINTS / expectedFacts / 路径扩展名 / `isLocalFilePlanType`，`PLAN_TYPE_OPTIONS` 19→22 且保留自定义输入；`store.setPlanType` 切本地文件题型时清空非本地 URL；`PlanView` 目标/附件/空状态提示更新；`mock.ts` 新增三条 mock 文件链及对应 flow；`rev-pwn.test.ts` / `logic.test.ts` 更新到 58 tests。
- **验证**：Rust 全量 `cargo test --manifest-path v2\core\Cargo.toml -- --test-threads=1` → **35 unit + 26 invariants = 61 passed / 0 failed**；新增 4 条端到端：`plan_engine_crypto_encoding_affine_and_hash_end_to_end`、`plan_engine_crypto_rsa_and_xor_end_to_end`、`plan_engine_misc_png_wav_zip_text_end_to_end`、`plan_engine_traffic_http_flag_and_no_flag_deep_pipeline`（编码链/base64、affine、hash Done、180bit RSA、XOR 0x42、PNG tEXt、WAV LSB、ZIP 注释、纯文本、HTTP flag 与无 flag 深链 Done；均断言 DAG 无环、无 pending、重建 Plan 清旧事实/旧 flag）。`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc1 OK`。前端 `npm test -- --run` → **58 passed / 6 files**；`npm run check` → **0 errors / 24 warnings**；`npm run build` 成功。
- **Windows 真机验收（Tauri debug + `vite preview` 1420 + 临时 CDP，2026-12-31）**：Crypto 显式 `crypto_rsa_big.txt` → `flag{crypto_rsa_demo}`（3/3，`crypto.kind=RSA`、`crypto.rsa.n_bits=180`）；同工作区切 Misc `misc_stego.png` → `flag{misc_png_text_demo}`（3/3，旧 `crypto.*` 已清理）；切 Traffic `traffic_http.pcap` → `flag{traffic_http_demo}`（4/4，旧 `misc.*/crypto.*` 已清理）；自动识别 `crypto_classical_affine.txt` → `flag{hello_affine_demo}`（12/12 多步链）；自动识别 `misc_audio.wav` → `flag{misc_wav_lsb_demo}`（9/9）。截图 6 张 + `REPORT.md` 存 `screenshots_rc1_cmt/`。
- **状态**：保持 `2.0.0-rc1`，未升版、未重新打包 MSI/zip、未发新 Release；`v2` 分支提交推送，未动 `main`。

### 17.7 rc1 后续工作区 — 真题回归集（20 题 / 5.15 MB）
- **目录**：`v2/regression/` 包含 `manifest.json`（schema 1：来源 URL/commit、sha256、size、mode、expected、notes）、`run_regression.py`（stdlib-only）、`challenges/<direction>/<slug>/`、`README.md`、`RESULTS.md` 与 `THIRD_PARTY_LICENSES/SunshineCTF-2021-MIT.txt`。资产 20 题 / 26 文件 / 5,395,998 B；Crypto 5 / Misc 3 / Reverse 4 / Pwn 3 / Traffic 3 / Web 2，覆盖 picoCTF 2019/2023 与 SunshineCTF 2021。
- **Runner 设计**：启动校验 manifest 全部文件 sha256/大小/总字节 ≤100 MiB；每题调用 `ctfkit-core --repo <repo> plan ... --json` 并从 stdout 提取首个 JSON（允许前缀日志），断言 `plan.status / detected.chain / flag`、`workspace.facts_map` 精确值与子串、`workspace.actions` 中工具状态、`workspace.artifacts` 路径；Pwn `decision` 模式先断言 `needs_decision` + `pwn_strategy` 三个选项，再带 `--choose` 重跑断言 `done` + `scripts/exp.py`；Web `target` 模式选择回环空闲端口启动本地 stdlib `harness.py`（`/emoji?file=` LFI 或 `/login.php` SQLi SQLite 回放），传入 `--target ... --type ... --authorize --budget-*`，结束强制 terminate；支持 `--filter/--list/--report/--md/--timeout`，退出码 0/1/2。
- **Web 口径**：`Irish-Name-Repo 1` 原题为动态 flag 的 PHP/MySQL 服务且无公开源码，harness 用 SQLite 复刻脆弱查询并固定公开 writeup flag（admin 行在前以适配 `union_extract LIMIT 1`）；`emoji-browser` 保留上游 MIT 源码/robots/README/flag，harness 使用查询参数复刻同一文件读取原语与真实 `sun{...}` flag；两者仅监听 `127.0.0.1` 临时端口。
- **flag 前缀修复**：`flags.rs`、`solver.rs`（5 处内嵌正则）、`v2/tools/web/wc.py`、`v2/app/src/lib/logic.ts`、`scripts/traffic/secret_leak_scan.py` 增加 `picoctf|sun` 长前缀优先；Rust/前端单测覆盖完整提取。
- **3 个真题问题修复**：① miniRSA：参数提取支持 `ciphertext (c):` / `密文:` 标签，`plan_source_flag` 逻辑支持密文回显过滤；`rsa_basic.py` `pollard_rho` 增加 100,000 步总预算，auto 小指数秒解 `picoCTF{n33d_a_lArg3r_e_ccaa7776}`；② caesar：`crypto_triage` 对整文件单个 flag 形态 token 先视为密文待解码，`encoding_tool.py` 保留 flag 外壳做凯撒移位爆破（英文三元组评分择优），输出 `picoCTF{crossingtherubiconzaqjsscr}`；`flags.rs` / `secret_scan.py` / `secret_leak_scan.py` 拒绝花括号内嵌套 `{` 的伪 flag；③ reverse_cipher/rev_this：不再被 `secret_scan` / 统一 flag 正则误判，走正常 reverse triage 返回 `done` 无 flag。对应新增回归题 `crypto-picoctf2019-caesar`、`crypto-picoctf2019-minirsa`、`reverse-picoctf2019-reverse-cipher`。
- **验证**：`python v2/regression/run_regression.py --report ... --md v2/regression/RESULTS.md` → **20/20 PASS，约 21s**（完整 flag 命中：crypto `13`/`caesar`/`miniRSA`、misc 三题、traffic `PcapPoisoning`、Web SQLi/LFI；Pwn 三题决策→模板产物；其余 triage 事实基线通过，`reverse_cipher` 断言不误报）；Windows Rust 全量 `cargo test -- --test-threads=1` 37 unit + 26 invariants = 63 passed、前端 `vitest` 58 passed、`svelte-check` 0 errors / 24 warnings、`vite build`/`py_compile` 通过。
- **状态**：`2.0.0-rc2` 已统一版本并打包发布（见 §17.8）；`v2` 分支提交推送，未动 `main`。

### 17.8 2.0.0-rc2 — 3 个真题修复、20 题回归集与完整打包发布
- **版本统一**：前端、Tauri、Rust core、manifest 生成器/包脚本与单测断言统一 `2.0.0-rc2`，窗口标题/页面标题为 `CTFkit 2.0 rc2`；`manifest.v2.json` 为 **347 工具 / 98 契约 / 15 条 Web 链 + 7 条本地文件链 / 22 题型 / 14 包 / `2.0.0-rc2`**，14 包 `sha256` 全部回填非空。
- **验证（Windows 本机，2026-12-31）**：真题回归 20/20 PASS（22.66s）；Rust 全量 **37 unit + 26 invariants = 63 passed / 0 failed**（invariants 122.99s）；前端 `vitest` **58 passed（6 files）**、`svelte-check` 0 errors / 24 warnings、`vite build` 成功；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0-rc2 OK`。
- **打包产物**：`releases_v2.0.0-rc2/CTFkit-2.0.0-rc2-x64.msi`（8,651,408 B，SHA-256 `32a845203819b8d8a5fb306741468e4038728bce009b01cc2435d624749cb368`）+ 14 个 `ctfkit-2.0.0-rc2-*.zip`（总 2,605,566 B）+ `SHA256SUMS.txt`；`package_sha256.json` 与 `manifest.v2.json` 一致回填。
- **真机冒烟**：MSI 静默安装 exit 0（401 files / 30,024,701 B，安装至 `C:\Program Files\CTFkit 2.0`，与 1.13.4 并存）；安装目录 manifest 与仓库字节一致；启动安装版窗口标题 `CTFkit 2.0 rc2`、进程正常响应；用 release `ctfkit-core` 指向安装目录跑 miniRSA Plan 命中 `picoCTF{n33d_a_lArg3r_e_ccaa7776}`；静默卸载 exit 0，安装目录与 CTFkit 2.0 ARP 移除，1.13.4 保留。
- **发布**：推送 `v2` 分支并发布 GitHub 预发布 `v2.0.0-rc2`（MSI + 14 zip + SHA256SUMS.txt）；未动 `main`。

### 17.9 2.0.0 正式版 — 首个 2.0 正式版收口
- **版本统一**：前端（`package.json` / `package-lock.json` / `mock.ts` / `TopBar` / `layout.test.ts` / `app.html`）、Tauri（`Cargo.toml` / `Cargo.lock` / `tauri.conf.json` / `lib.rs`）、Rust core（`Cargo.toml` / `Cargo.lock` / `lib.rs` / `invariants.rs`）与 manifest/打包脚本全部统一为 `2.0.0`，窗口/页面标题统一 `CTFkit 2.0`；`ctfkit-core version` → `2.0.0`，`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.0 OK`。
- **验证（Windows 本机，2026-12-31）**：真题回归 20/20 PASS（26 文件 / 5,395,998 B，24.47s）；Rust 全量 **37 unit + 26 invariants = 63 passed / 0 failed**（invariants 166.68s）；前端 `vitest` **58 passed（6 files）**、`svelte-check` **0 errors / 24 warnings**、`vite build` 成功；`manifest.v2.json` SHA-256 = `6E02B4F07AF1B3A8748D8FB5EA0DD2448722F0B52EF12072D49F7CE7BB3C8277`（14 个包 sha256 全部回填，与 `releases_v2.0.0` 逐包一致）。
- **打包产物**：`releases_v2.0.0/CTFkit-2.0.0-x64.msi`（8,647,312 B，SHA-256 `8032f512e435acfec85d90b7463bc43c5835a281615c3b2317d5f7b11446ffc6`）+ 14 个 `ctfkit-2.0.0-*.zip`（总 2,605,511 B）+ `SHA256SUMS.txt`（15 行）。
- **真机验收（PC-20261228QECA，2026-12-31）**：MSI 静默安装 exit 0（401 files / 30,023,130 B，安装至 `C:\Program Files\CTFkit 2.0`，与 `CTFkit 1.13.4` 并存）；ARP `CTFkit 2.0 / 2.0.0 / axiuci`、ProductCode `{E356F773-6D28-4A35-B579-237140782ABE}`；安装目录 manifest 与仓库字节一致；干净 PATH 启动安装版，窗口标题 `CTFkit 2.0`、正常响应；真实鼠标点击复验 Plan / 手动做题（347 工具）/ 靶场（54 关 + 7 真题精选，未启动态）/ AI 安全（20 工具）；用 release `ctfkit-core --repo "C:\Program Files\CTFkit 2.0"` 跑安装目录资源端到端 **7/7 PASS**（miniRSA `picoCTF{n33d_a_lArg3r_e_ccaa7776}`、caesar `picoCTF{crossingtherubiconzaqjsscr}`、reverse_cipher `done` 无 flag、NoSQL `flag{s2_nosql_regex_drawer}`、CRLF `flag{s2_crlf_boss_header}`、LDAP `flag{s2_hdr_ldap_bypass}`、XPath `flag{s2_hdr_xpath_bypass}`）；静默卸载 exit 0，安装目录/CTFkit 2.0 ARP/快捷方式移除，8899 无监听，1.13.4 保留。验收截图与报告：项目目录 `screenshots_v2.0.0_accept/REPORT.md`。
- **发布**：推送 `v2` 分支并打 `v2.0.0` tag，发布 GitHub Release `v2.0.0` 正式版（`prerelease=false`，MSI + 14 zip + SHA256SUMS.txt 共 16 附件）；未动 `main`。2.0.x 后续沿用修满 3 个 bug 再统一升 patch。

### 17.10 2.0.1 补丁版 — 3 个真实 bug 修复
- **全局输入纯描述清旧目标/附件**：`store.svelte.ts` `startPlanFromGlobal` 在解析结果既无 target 也无 attachment（纯题目描述）时清空 `planTarget` 与 `planAttachment`，防止默认 `http://127.0.0.1:8899/vuln/get?id=1` 或上次附件残留触发 `check_target` 授权/请求；`regression-201.test.ts` 锁定 `plan_start` 输入与不调用 `check_target`。
- **语义先验权重 0 合法值**：`normalizeNpuConfig` 改为有限数判断 + 钳制，权重 0 保留并落盘、NaN/空值回退 0.05、上限 0.05；`llmTimeout` 空值回退 30、数值钳制 3–300。保留 `0` 与 `0.2`、NaN 三组回归测试。
- **CLI 帮助与别名**：`main.rs` `usage_text()` 补齐 `plan` / `solver` 子命令与参数说明，`plan` 支持 `--attach` 别名；`ARCHITECTURE.md` §13.3 同步；新增二进制单测 `usage_lists_all_subcommands_and_plan_aliases`。
- **版本/发布**：全部版本号、manifest/打包脚本统一 `2.0.1`，`manifest.v2.json` 为 347 工具 / 98 契约 / 22 题型 / 14 包（14 个包 SHA-256 回填，manifest SHA-256 `3D0F4F13…AD13F3C5`）；`releases_v2.0.1/CTFkit-2.0.1-x64.msi`（8,647,312 B，SHA-256 `17c88355aeba678d43d27cadf502487f231588fb7f8052a13d762b7ff0a4bcd2`）+ 14 个 zip（总 2,605,511 B）+ `SHA256SUMS.txt`（15 行）。
- **验证（Windows 本机，2027-01-01）**：真题回归 20/20 PASS（23.06s）；Rust 全量 **37 lib unit + 1 CLI unit + 26 invariants = 64 passed / 0 failed**（invariants 130.22s）；前端 `vitest` **61 passed（7 files）**、`svelte-check` **0 errors / 24 warnings**、`vite build` 成功；`manifest-check` → `schema=2 tools=347 packages=14 version=2.0.1 OK`；MSI 静默安装 exit 0（401 files / 30,021,303 B，ARP `2.0.1`），安装目录 manifest 与仓库一致，安装版启动窗口标题 `CTFkit 2.0`，安装目录资源 `manifest-check` 通过；发布 GitHub Release `v2.0.1` 补丁版，未动 `main`。

### 17.11 2.1.0-beta1 次版本预发布 — 做题档案/1.x 导入 + 自动化提速 + 30 题真题回归
- **A 做题档案与 1.x 迁移**：
  - `v2/core/src/archive.rs`：`ArchiveStore` 在 `<root>/entries/<fnv64(id)>.json` 原子写并维护 `favorites.json`；`archive_from_session` 汇总 Plan 输入/摘要/事实/动作/产物/writeup/flag；`archive_manual_run`、`archive_lab_result` 分别归档手动工具运行与靶场通关；`scan_legacy_dir` 只读容错扫描 1.x `tool_favorites.json`、`runs/*/meta.json`+`stdout.txt`、`academy_progress.json`、`lab_progress.json`，`import_legacy` 幂等导入（稳定 id 前缀 `legacy-run-` / `legacy-academy-progress` / `legacy-lab-progress`，不覆盖已有收藏）；`render_archive_markdown` / `export_entry` 支持 MD/JSON；3 单测。
  - `v2/app/src-tauri/src/lib.rs`：`AppState.archive_dir` 按 `CTFKIT_ARCHIVE_DIR` → app_local_data_dir/archive → repo/v2/.archive 解析；`run_tool`/`run_script` 与 `plan_start`/`plan_resume`/`plan_choose`/`plan_select_hypothesis`/`plan_resume_node`/`plan_rerun_node` 自动归档；注册 10 个命令 `archive_list/get/delete/toggle_favorite/export/scan_legacy/import_legacy/favorites/toggle_tool_favorite/save_lab`。
  - 前端：`ArchiveView.svelte`（统计/搜索/来源筛选/仅收藏/列表+详情/收藏/按原输入重开 Plan/打开工具/定位靶场/导出 MD/JSON/二次确认删除/1.x 导入弹窗）、TopBar 第 6 tab「档案」、`CommandPalette` 档案/导入命令、`ToolboxView` 星标+仅收藏筛选、`LabView` `labFocusId` 定位、`store.svelte.ts` 归档/迁移/收藏状态与自动归档钩子、`mock.ts` 内存实现与演示数据；新增 `archive.test.ts` 6 测试；`svelte-check` 0 errors / 27 warnings。
- **B1 时间盲注并行**：`scripts/web/05_time/time_engine.py` 新增 `--workers`（1–8 默认 3，按字符位置并发、长度阶段串行）；`sleep_secs < 0.5` reliable 模式强制 `workers=1` 且每次提问取 3 次耗时中位数判定；`scripts/manifest.json` / `build_manifest_v2.py` 增 `workers` 参数与 `web.time_workers` 消费。本机默认 Plan `/vuln/time?id=1` 实测 38.75s 命中 `flag{l4b_union_1s_e4sy}`（time_engine 35.56s，旧串行约 90–100s）。
- **B2 auto_scan 纳入 Plan**：`auto_scan.py` 修正 `json_out(dict, path)` 顺序；`build_manifest_v2.py` 增 auto_scan contract（scan=true/timeout 90/消费 target.url+target.param）；`plan.rs` 实现 `auto_scan_chain_for`、`plan_apply_auto_scan_hits`（确认 +0.22 conf/+0.30 diff、疑似 +0.12/+0.15，已有 Hypothesis 追加 `auto_scan` 证据并重算 score，缺失候选补入 `source="auto_scan"`，裁剪并清悬空边）、`plan_run_auto_scan_if_auto`（仅 auto/空 + HTTP URL，在节点 1 插入 kind=probe/tool=auto_scan depends n-root，预算 +1 请求/+1 cost，facts `web.auto_scan_hits`/`web.auto_scan_note`，失败降级）；`plan_start_with_budget` 与 `plan_resume` 无 active_hypothesis 分支调用；探针结算保留 `auto_scan` 证据/信号；显式链跳过。新增不变量 `plan_engine_auto_scan_precheck_weights_hypotheses_and_respects_explicit_chain` 5.23s 通过。
- **B3 真题回归 20→30**：`v2/regression/manifest.json` v1.1.0 新增 Mr-Worldwide、The Numbers、Flags、asm1、asm2、Forky、vault-door-3、vault-door-training、unzip、Irish-Name-Repo 2（含独立 `OR` WAF 过滤 SQLite harness，公开 writeup flag `picoCTF{m0R3_SQL_plz_4273553e}`）；分布 Crypto 8 / Misc 4 / Reverse 9 / Pwn 3 / Traffic 3 / Web 3，30 题 / 36 文件 / 5,576,613 B；30/30 PASS（47.89s）。
- **flag 正则修正**：`nss` 前缀收紧为 `nssctf`（`flags.rs`、`solver.rs` 5 处内嵌 `FLAG_RE`、`v2/tools/web/wc.py`、`v2/app/src/lib/logic.ts`），拒绝长随机密文 `nss{o}` 误报，保留 `NSSCTF{...}`；Rust/前端单测补正反例。
- **版本/打包/验收**：全版本统一 `2.1.0-beta1`（WiX 版本用数字 `2.1.0`）；manifest **347 工具 / 99 契约 / 14 包 / `2.1.0-beta1`**（14 包 SHA-256 全回填，SHA-256 `26793E5EC2F21133783A2DBF5A3E14FA2A6253F24D43762D6797AB3EF5CAD908`）；`releases_v2.1.0-beta1/CTFkit-2.1.0-beta1-x64.msi`（8,786,576 B，SHA-256 `4fc627206a75a1c3f8e274f6c909c83c336e55aafbe77768c42e51deb19b56c9`）+ 14 zip（总 2,608,014 B）+ `SHA256SUMS.txt`。真机静默安装 exit 0（401 files / 30,538,888 B，ARP `2.1.0`，ProductCode `{0A230938-8FC1-4021-9AB3-96B9B73D8082}`）；安装目录 manifest 与仓库一致；点击第 6 tab「档案」、1.x 导入向导真实 Rust 后端扫描合成 1.x 目录（2 收藏/1 运行/2 学院/1 靶场）并确认导入（3 条档案、1 flag、收藏 +2，archive 落盘 4 文件）；卸载 exit 0 并清理测试数据。验证：真题回归 **30/30 PASS**（47.89s）；Rust **41 lib + 1 CLI + 27 invariants = 69 passed**（invariants 195.55s）；前端 **67 passed（8 files）**、`svelte-check` **0 errors / 27 warnings**、`vite build` 成功；`manifest-check` → `schema=2 tools=347 packages=14 version=2.1.0-beta1 OK`；发布 `v2.1.0-beta1` 预发布（16 附件），未动 `main`。

### 17.13 2.1.0-beta2.1 补丁版预发布 — beta2 环境/更新面板打磨（patch）
- **`envprobe.rs`**：核心 Python 依赖（z3-solver / sympy / pwntools / capstone / pycryptodome）`required=true`，缺失计入 `EnvSummary.required_missing` 并使 `all_required_ok=false`；可选 Python 依赖仍 `required=false`；单测断言每个 Python 包 `required == is_core` 且 `required_missing` 与 items 统计一致。
- **`EnvironmentPanel.svelte`**：徽标按 `required` 区分「核心 · 未安装」（Python）与「必需 · 未安装」；新增 `corePythonMissing`（只统计核心 Python 缺项）驱动「Python 核心依赖待补齐 N 项」与聚合 pip 命令显示条件；新增 `osSummary` 去重系统名、`fmtIsoTime` 本地时间格式化；`fmtTime` 复用 `fmtDate`。
- **`TopBar.svelte` / `app.css`**：更新「新」与环境缺项徽标改为独立显示；`topbar dual-status` 标记双徽标状态，≤1280px 收紧顶栏间距/视图导航、≤1365px 双徽标时信息密度按钮收成图标，避免品牌与导航被挤压。
- **`mock.ts` / 测试**：Mock 核心 Python 包 `required=true`，`required_missing=2`、`all_required_ok=false`；前端测试断言摘要「缺失必需项 2」、环境摘要 `Windows 11 (mock)` 与本地时间、核心/可选徽标、聚合命令只含核心缺项、TopBar 双徽标并存与 `dual-status` 类；`update.rs` 补 `2.1.0-beta2.1` 预发布排序/判定测试。
- **版本/验证**：全版本统一 `2.1.0-beta2.1`（WiX `version=2.1.0`）；manifest 347 工具 / 99 契约 / 14 包 / `2.1.0-beta2.1`，SHA-256 `5ad33e3c895ec4129cddfca3769090d9608587dd84ef5ee0b9ea64a9bc5862c9`，14 包 SHA-256 全回填（总 2,608,341 B）；Rust 79 passed（invariants 177.87s）、前端 71 passed（9 files）、svelte-check 0 errors / 27 warnings；`CTFkit-2.1.0-beta2.1-x64.msi` 8,884,880 B / SHA-256 `aa17a431cedcca693a09145d483f949b3700af276996a78310e4f95df4f373fc`；真机安装 exit 0（ARP 单条 `2.1.0`，ProductCode `{D571C3FA-22F5-42BD-8D53-A4EF86552E49}`）、`manifest-check` OK、环境页与双徽标 GUI 实测通过、卸载 exit 0（保留 `CTFkit 1.13.4`）；发布 `v2.1.0-beta2.1` 预发布（补丁版 patch，16 附件），未动 `main`。

### 17.12 2.1.0-beta2 次版本预发布 — 环境探测与更新（C）
- **`v2/core/src/envprobe.rs`**：`probe_environment(python)` 返回 `EnvReport { app_version, generated_at, os, os_version, arch, python, items, categories, summary, pip_bundle_command }`；`EnvItem { id, name, category(runtime/toolchain/python), required, found, version, binary, install_command, install_hint }`。工具链探测执行 `--version`（Windows `CREATE_NO_WINDOW`），Python 依赖由一个子进程 `find_spec` + `importlib.metadata.version` 批量输出 JSON；缺失安装命令按 OS 映射（Windows winget Python.Python.3.12 / OpenJS.NodeJS.LTS / cURL.cURL / WinLibs UCRT / Temurin 21 JDK / Git.Git；macOS brew / xcode-select；Linux apt / build-essential）；Windows 版本用 `cmd /U /C ver` 的 UTF-16LE 输出解码并提取 `Windows x.y.z.w`（中英文系统均正常）；二进制路径上限 512 字符不截断。5 单测。
- **`v2/core/src/update.rs`**：`SemVer` 自实现（2–3 段数字 + 可选 `-pre`，`compare_natural` 支持 beta2<beta10，正式版大于预发布）；`evaluate_releases` 遍历 GitHub Releases，跳过 draft，按 `include_prerelease` 过滤，取版本最大者，`update_available = latest > current`；`release_info` 截断 notes 6000 字符并挑选 MSI 资产，记录 `UpdateAsset { name, url, api_url, size, sha256 }`（只接受 `validate_update_asset_url` 通过的 https GitHub 官方域名，含 `api.github.com/repos/.../releases/assets/<id>`；x64 与 ctfkit 前缀加权）；`check_for_update` 6h TTL 缓存（`CacheFile { checked_at, include_prerelease, current_version, result }`，原子 `.json.tmp` 写入），网络失败回退旧缓存（`ok=false, cached=true, error=…（显示上次缓存结果）`）；`download_update(asset_url,dest_dir,file_name,sha256)` 校验 URL/文件名/摘要格式，已有目标哈希匹配复用，否则 curl 下载到 `.<name>.partial`（API 端点附带 `Accept: application/octet-stream`，前端优先传 `api_url` 以规避 `github.com` 直链超时）后 `finalize_download` 校验 SHA-256 并原子重命名，不匹配或格式无效均清理临时文件。6 单测 + 真实 API 资产下载冒烟。
- **CLI（`main.rs`）**：`env` 打印环境 JSON；`update-check [--include-prerelease|--stable] [--force] [--json]` 默认按当前版本是否 prerelease 选通道。
- **Tauri（`v2/app/src-tauri/src/lib.rs`）**：`AppState` 新增 `update_cache` 与 `download_dir`（env 覆盖 → app 目录 → repo 内 fallback）；新增命令 `env_probe`（spawn_blocking）、`update_check(force?, include_prerelease?)`、`update_download(url, file_name, sha256?)`、`reveal_update_file(path)`（目标规范化后必须位于下载目录内；Windows 打开所在文件夹、macOS `open -R`、Linux `xdg-open`），全部注册到 invoke_handler。
- **前端**：`types.ts` 新增 Env/Update 类型；`store.svelte.ts` 新增 `SettingsTab` 的 `'environment'`、`LS.updatePrerelease`（`ctfkit.updatePrerelease`）、`envReport/envProbing/envError/updateInfo/updateChecking/updateError/updateDownloading/updateDownloadResult/updateDownloadError/updateIncludePrerelease`，`init()` 末尾后台 `refreshEnv(false)` 与 `checkUpdate(false, true)`；`EnvironmentPanel.svelte` 接入 `SettingsDialog` 第 6 页签（应用更新卡：当前/最新版本、缓存标记、更新通道、检查更新、打开发布页、更新说明、下载 MSI、校验结果、打开所在文件夹、手动安装提示；本机环境卡：分类摘要、必需项状态、Python 核心依赖聚合命令、三组环境项、安装提示/命令逐项与分组复制、只读说明）；`TopBar.svelte` 更新「新」/环境缺项徽标点击调用 `openSettingsTab('environment')`；`CommandPalette.svelte` 新增打开 环境与更新 / 检查应用更新 / 重新探测本机环境 3 条命令；`mock.ts` 20 项环境报告与更新模拟；`environment.test.ts` 4 测试。
- **时间盲注稳健性**：`time_engine.py` 将小睡眠标志改为 `small_sleep = sleep_secs < 0.5`，小睡眠保持串行、`ask()` 先取 3 次中位数，若 3 次跨界（`min <= 阈值 < max`）再补 2 次取 5 次中位数；`invariants.rs` `sqli_time` 测试参数改为 `seconds=0.6, repeat=1` 走并发快路径。
- **版本/验证**：全版本统一 `2.1.0-beta2`；manifest 347 工具 / 99 契约 / 14 包 / `2.1.0-beta2`（14 包 SHA-256 全回填，总 2,608,328 B）；Rust 51 lib + 1 CLI + 27 invariants = 79 passed；前端 71 passed（9 files）、svelte-check 0 errors / 27 warnings、vite build 成功；`manifest-check` → `schema=2 tools=347 packages=14 version=2.1.0-beta2 OK`；`CTFkit-2.1.0-beta2-x64.msi` 8,880,784 B / SHA-256 `6d3897fca1b5719ea962bbf001030bb5bf5a1b363d806344b630ba7653635268`；真机覆盖安装 exit 0（ARP 单条 `2.1.0`，ProductCode `{BD17CFB7-9F17-4AC1-BFD2-9DBFE9CE95C6}`）、GUI 实拍环境页/更新通道/复制命令/模拟新版下载校验复用全部通过、卸载 exit 0（保留 `CTFkit 1.13.4`）；GitHub 预发布 `v2.1.0-beta2`（16 附件，`prerelease=true`），未动 `main`。

### 17.14 2.1.0-beta3 次版本预发布 — Reverse 深度 + Pwn 堆（D 前半包，minor）
- **Reverse 深度（`v2/tools/reverse/19_deep/`）**：`revdeep_common.py` 公共工具；`rev_deep_triage`（`deep_triage.py`）静态识别 ELF/PE/Mach-O/APK/Flutter、Godot PCK、Unity/IL2CPP、.NET、PyInstaller、WASM/JAR/DEX/PYC/ZIP/脚本等载体，输出 `primary/family/carriers/recommended_tools/flags/notes/hint`，原生二进制自动追加 `rev_ghidra_headless`；`rev_godot_pck`、`rev_unity_meta`、`rev_dotnet_meta`、`rev_pyinstaller_scan`、`rev_flutter_scan` 分载体解析；`rev_ghidra_headless` 可选查找本机 Ghidra 并通过 `analyzeHeadless` 调用 `ghidra_scripts/DumpDecomp.java` 导出反编译与函数统计，未安装时提示安装，离线静态、不执行目标；全部标准库、`--json`。
- **Pwn 堆（`v2/tools/pwn/82_pwn_heap/`）**：`heap_common.py`（flag 正则、glibc 版本解析/从 libc banner 或符号识别、`features_for_version` tcache/tcache_key/hooks/safe-linking）；`pwn_heap_triage`（复用 `elf_checksec.py`，动态符号堆/I/O/危险导入、菜单操作、7 种堆技术候选评分、`--libc` 或 ELF `GLIBC_2.xx` 下限、特性输出）；`pwn_heap_planner`（auto 及 7 种技术，按 ops/glibc 特性选路线与目标，输出 steps/pitfalls/summary）；`pwn_safe_link_calc`（encode/decode `target ^ (addr >> 12)`，32/64 位、on/off）；`pwn_heap_template`（按技术/glibc 版本生成可 compile 的 pwntools `scripts/exp.py` 骨架，含 `SAFE_LINKING/HOOKS_AVAILABLE`/`encode_fd`/`decode_fd`/`leak_libc_base` 等）。
- **Plan 引擎**：`plan.rs` `CHAIN_METAS` 22 → 24 新增 `reverse_deep`、`pwn_heap`；`normalize_chain_hint` 增中英文别名；文件模式 heap 强关键词加权 +0.30 并在显式 pwn 家族 retain 加 `pwn_heap`；`plan_probe_evidence` 新分支；`plan_execute_selected` 分发 `stage_reverse_chain`/`stage_pwn_heap`；`plan_rev_pwn.rs` 新增 `stage_reverse_deep`（复用/补跑 `rev_deep_triage` → flags 直接 FlagFound 或按白名单执行载体工具与 `rev_ghidra_headless`、`strings_scan` 兜底，写 `rev.deep_primary/kind/deep_confidence/carriers/recommended_tools/ghidra_available/ghidra_functions`）与 `stage_pwn_heap`（`pwn_heap_triage` → 写 pwn 事实 → 规划器 → 模板写 `scripts/exp.py` 并登记产物，写入 `pwn.heap_*/pwn.exp_*`）；`manifest.rs` `ArgDef.allow_custom` 增 `#[serde(rename = "allowCustom", alias = "allow_custom")]` 修复前端 manifest 字段读取。
- **Manifest/打包**：`build_manifest_v2.py` 版本 `2.1.0-beta3`、新增 11 工具及契约（Reverse 7 + Pwn 堆 4），资产名 `ctfkit-2.1.0-beta3-*`；`build_release_packages.py` pwn/reverse 包路径加入 `v2/tools/pwn`、`v2/tools/reverse`；产出 358 工具 / 110 契约 / 14 包，14 包 SHA-256 全回填（总 2,717,780 B），manifest SHA-256 `5a104cd0e031823d3b846c027ad40fc9179502e4f2d95b44889fed62378f6bc5`。
- **前端**：`types.ts`/`logic.ts` 增加两条本地文件链（`FILE_CHAINS` 7 → 9、`PLAN_TYPE_OPTIONS` 22 → 24、`expectedFactsForChain`、`isLocalFilePlanType`）；`mock.ts` 增加 Reverse 深度与 Pwn 堆 Mock Plan（载体映射、glibc 特性/技术/目标推断、`scripts/exp.py` 产物展示）；`rev-pwn.test.ts`/`logic.test.ts` 新增 2 测试，前端 73 passed；`svelte-check` 0 errors / 27 warnings。
- **测试与验证**：Python `test_beta3_reverse_tools.py` 12 passed + `test_beta3_pwn_heap_tools.py` 7 passed；Rust 51 lib + 1 CLI + 30 invariants = **82 passed / 0 failed**（新增 Reverse 深度 Godot/Flutter flag、Pwn 堆 2.31 端到端、Pwn 堆 2.35 stdout/FSOP 模板测试，manifest 断言 358 工具/110 契约/beta3 select allow_custom）；30 题真题回归 30/30 PASS（46.00s）；`ctfkit-core manifest-check` OK。
- **打包与真机验收**：`releases_v2.1.0-beta3/CTFkit-2.1.0-beta3-x64.msi` 8,964,883 B / SHA-256 `53f3582424f5a38f2710cc30fc62e6b1c346610b096237f746f2d4e3a3fed808` + 14 zip + `SHA256SUMS.txt`；静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{DAB85F7F-0CEE-49C1-84F2-A0B480D25866}`），安装目录 manifest 与仓库一致，GUI 实拍 358 工具、`pwn_heap_triage`/`rev_deep_triage` 新工具详情与等价命令行、真实生成 `pwn_heap` Plan 4/4 步完成并生成 `scripts/exp.py`；静默卸载 exit 0 并保留 `CTFkit 1.13.4`；发布 `v2.1.0-beta3` 预发布（次版本 minor，16 附件），未动 `main`。

### 17.15 2.1.0-beta4 次版本预发布 — 内核 QEMU 编排 + 整合（D 收尾包，minor）
- **内核 QEMU 工具链（`v2/tools/kernel/33_kernel_qemu/`）**：`kernel_common.py` 共用库（flag 提取、gzip/bzip2/xz 解压、newc cpio 解析 `data_start = off + _align4(110 + namesize)`、bzImage `HdrS@0x202` / ARM64 Image `ARM\x64@0x38` / vmlinux banner 识别并排除 `.ko`、rootfs newc/压缩 cpio/ext 魔数 `0xEF53@1080`、QEMU 查找与版本）；`kernel_triage.py` 目录/单文件内核题静态分诊（kind、kernel 版本/架构/镜像、rootfs 格式/压缩、assets images/rootfs/modules/configs/scripts/sources、config + run.sh `-append` 保护开关 protections、cmdline/script_hints、recommended_tools、flags/summary/hints，不执行目标）；`kernel_rootfs_scan.py` 解析 newc cpio 并输出 entries/init_files/suid_files/interesting_files/flags/extracted/summary，`--out` 安全解包拒绝 `../` 与绝对路径且不创建符号链接；`kernel_qemu_env.py` 探测 qemu-system-x86_64/i386/aarch64、版本与 KVM 建议，不启动虚拟机；`kernel_qemu_launch.py` 自动发现 bzImage/Image/vmlinux 与 cpio/压缩 cpio/ext 磁盘（ext 走 `-drive ...if=virtio`）并可继承同目录 run.sh，`--protections full|off|debug|no-kaslr,no-smep,...`，x86 CPU 默认 `kvm64,+smep,+smap`（关闭项省略），默认 dry-run 生成 `run.sh`/`run.ps1`/`launch.json`/`kernel.gdb` 到 `--out-dir`，`--run` 才启动并检测 boot/panic/flag，未装 QEMU 时 dry-run 仍 `ok` / `--run` exit 2 保留脚本，`--qemu` 可显式指定；`kernel_exp_template.py` 路线 `auto/modprobe_path/core_pattern/commit_creds/ret2usr`（auto：SMEP/SMAP 均 off → ret2usr，STATIC_USERMODEHELPER on → core_pattern，否则 modprobe_path），生成 `exp.c`/`Makefile`/`notes.md`。
- **Plan 引擎**：`plan.rs` `CHAIN_METAS` 24 → 25 新增 `kernel_qemu`（family pwn，probe `kernel_triage`，base 0.70，cost 3.5，关键词含 kernel/内核/qemu/bzImage/vmlinux/rootfs/initramfs/cpio/vmlinuz/.ko/内核模块/驱动/内核提权）；`normalize_chain_hint` 增中英文别名；`LOCAL_FILE_EXTS` 增 `.ko/.cpio/.vmlinuz/.ext4`，`looks_like_file_path` 接受文件或目录；文件模式关键词 +0.34 / 扩展名 +0.12；`plan_probe_evidence` 内核分支；本地文件校验对 `kernel_qemu` 放行目录；dispatch 接 `stage_kernel_qemu`。`plan_rev_pwn.rs` 新增 `pstate` 与 `stage_kernel_qemu`（复用/补跑 `kernel_triage` → flags 提前 FlagFound → 写 `kernel.kind/version/arch/image/rootfs/rootfs_format/kaslr/smep/smap/kpti/static_umh/recommended_tools` → rootfs 非空时 `kernel_rootfs_scan` 到 `scripts/kernel_rootfs`，命中 flag 立即 FlagFound → `kernel_qemu_env` → `kernel_qemu_launch` 到 `scripts/qemu`（按 triage 关闭项组合 `no-*` protections；写 `kernel.qemu_script/qemu_gdb/qemu_cmdline/qemu_command/qemu_arch/qemu_available/qemu_summary`，未找到镜像记 `kernel.qemu_error` 继续）→ `kernel_exp_template` 到 `scripts/kernel_exp`（route=auto，写 `kernel.route/exp_path/exp_summary`）→ `kernel.followups` 与 Done 汇总）。
- **Manifest/打包**：`build_manifest_v2.py` 版本 `2.1.0-beta4`、新增 5 个 `kernel` 分类工具（`kernel-qemu-kit`，select 全 `allow_custom=true` 带 options）与 5 个 pwn 方向契约，资产名 `ctfkit-2.1.0-beta4-*`；`build_release_packages.py` pwn 包路径加入 `v2/tools/kernel`，offline-full 自动包含；产出 **363 工具 / 115 契约 / 14 包**，14 包 SHA-256 全回填（总 2,776,246 B），manifest SHA-256 `87a1b1b38724eb89e6eba6436fe08a23775fa31beda215d9ded6890be228bdb0`。
- **前端**：`types.ts` `WebChain` 增 `kernel_qemu`；`logic.ts` `FILE_CHAINS` 9 → 10、`PLAN_TYPE_OPTIONS` 24 → 25、`expectedFactsForChain`（kernel.kind/version/rootfs/qemu_script/exp_path/route/followups）、`isLocalFilePlanType` 与本地文件扩展；`mock.ts` `buildMockLocalPlan` 增 `useKernel` 分支（5 工具 Mock 动作、按保护/关键词选路线、生成 `scripts/qemu/run.sh` 与 `scripts/kernel_exp/exp.c` 并登记 artifacts，状态 `done`）；`rev-pwn.test.ts`/`logic.test.ts` 新增内核测试，前端 74 passed；`svelte-check` 0 errors / 27 warnings。
- **测试与验证**：Python `test_beta4_kernel_tools.py` 6 passed + beta3 回归 12 + 7 passed（合计 25）；Rust 51 lib + 1 CLI + 31 invariants = **83 passed / 0 failed**（新增 `plan_engine_kernel_qemu_triage_rootfs_launch_template_end_to_end`：目录夹具走 5 工具 Done + 生成脚本/exp.c/facts，rootfs 含 flag → FlagFound；manifest 断言 363 工具/`2.1.0-beta4`/beta4 契约/select allow_custom）；30 题真题回归 30/30 PASS（59.19s）；`ctfkit-core version` → `2.1.0-beta4`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-beta4 OK`。
- **打包与真机验收**：`releases_2.1.0-beta4/CTFkit-2.1.0-beta4-x64.msi` 9,014,988 B / SHA-256 `7af29824f9ae141910b38e80930dae31a6fb14a31270b9c8c744f6d039ce9d39` + 14 zip + `SHA256SUMS.txt`（15 行）；静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{1664A1BB-0FD9-4032-B976-1C60DB69CA80}`），exe FileVersion/ProductVersion `2.1.0-beta4`，安装目录 manifest SHA-256 与仓库一致；GUI 实拍 363 工具、`kernel_triage` 详情与等价命令行、插件面板 beta4 资产与 Pwn 包更新描述、命令面板当前版本 `2.1.0-beta4`；真实输入合成内核题目录与自定义题型 `kernel_qemu` 生成 Plan 6/6 步完成、33 项事实，执行 5 工具链并生成 `scripts/qemu/run.sh`/`launch.json`/`kernel.gdb` 与 `scripts/kernel_exp/exp.c`（路线 modprobe_path），临时工作区实测写出 5 个文件；静默卸载 exit 0 并保留 `CTFkit 1.13.4`；发布 `v2.1.0-beta4` 预发布（次版本 minor，16 附件），未动 `main`。

### 17.16 2.1.0-beta4.1 补丁版预发布 — beta4 自动巡检 7 个内核 QEMU / Plan 问题修复（patch）
- **架构映射与 QEMU 参数**：`kernel_common.qemu_binary_name` 通用映射（amd64/x86_64/x64→x86_64、i386/x86/i686→i386、arm64/aarch64→aarch64，其它合法自定义架构→`qemu-system-<arch>`，Windows `.exe`，非法字符回退 x86_64）；`kernel_qemu_env` 归一化别名、自定义 arch 也探测/写入 `binaries[arch]`、未安装提示用实际 QEMU 名；`kernel_qemu_launch` 为 `riscv64/riscv32` 加 `-machine virt`（显式 `--cpu` 时加 `-cpu`）。
- **cpio 绝对路径**：`kernel_common.safe_rel_path` 拒绝开头 `/`、`\` 与 Windows 盘符路径，不再静默去根；`kernel_rootfs_scan --out` 计入 `skipped_unsafe`。
- **`kaslr=off` 解析**：`kernel_triage._apply_cmdline` 显式集合（`nokaslr/kaslr=0/kaslr=off/kaslr=false/kaslr=no`→False；`kaslr/kaslr=on/kaslr=1/kaslr=true/kaslr=yes`→True）。
- **嵌套目录与相对路径**：`kernel_qemu_launch._discover_files` 递归收集目录（最多 4 层/300 文件，跳过 `.git/.ctfkit/node_modules/__pycache__`）；脚本内相对 `-kernel`/`-initrd` 优先相对脚本目录解析再回退题目根；输出 JSON 补 `script`。
- **GDB 引号**：`kernel.gdb` `symbol-file` 用正斜杠并加双引号（转义内部引号）。
- **`--run` 失败状态**：panic/非零退出/无 boot/超时无 boot → `ok=false`、exit 1、准确 `error`/hints；保留 timeout+boot 正常、exit 0+boot 正常。
- **Rust Plan**：`plan_rev_pwn.rs::stage_kernel_qemu` 对 `ext_image` 跳过 cpio `kernel_rootfs_scan` 并写 notes（Done 说明 `-drive` 挂载）；`kernel_exp_template` 传 triage 真实 arch（空回退 `amd64`），arm64 Image 的 `exp.c` banner 为 `arch=arm64`。
- **测试与验证**：Python `test_beta4_kernel_tools.py` 6 → **12 passed**（新增 kaslr=off、cpio 绝对路径、自定义架构、嵌套目录、GDB 空格路径、`--run` panic 失败 6 个回归）+ beta3 12 + 7 = 31 passed；Rust 51 lib + 1 CLI + **32 invariants = 84 passed / 0 failed**（新增 `plan_engine_kernel_qemu_ext_rootfs_and_arm64_end_to_end`：ext rootfs 不执行 cpio 扫描/无 failed 节点/`-drive`/Done 说明；arm64 Image → `launch.json arch=arm64`、`qemu-system-aarch64`、`exp.c arch=arm64`）；前端 74 passed（9 files）、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；30 题真题回归 30/30 PASS（73.97s）；`ctfkit-core version` → `2.1.0-beta4.1`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-beta4.1 OK`。
- **Manifest/打包与真机验收**：`manifest.v2.json` 363 工具 / 115 契约 / 14 包 / `2.1.0-beta4.1`，SHA-256 `229164c5e23c32e4a244a1ad3301bbf4328cf2e041c88d43da17f4e5a80da46c`；`releases_v2.1.0-beta4.1/CTFkit-2.1.0-beta4.1-x64.msi` 9,014,988 B / SHA-256 `3008a1aa52f6b7eb3e9895eccb263fd30dbdedb5155004ba48597abe23ca62c9` + 14 zip（总 2,778,410 B，SHA-256 与 manifest 0 不匹配）+ `SHA256SUMS.txt`（15 行）；静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{4734FE86-B6F6-4206-906D-0954384DCFE1}`），exe FileVersion/ProductVersion `2.1.0-beta4.1`，安装目录 manifest 与 6 个内核脚本 SHA-256 与仓库一致；GUI 实拍 363 工具、`kernel_qemu_launch` 详情（`--arch` 下拉 + 可见自定义输入框）、命令面板「当前 2.1.0-beta4.1 · 最新 2.1.0-beta4」、插件面板 `ctfkit-2.1.0-beta4.1-*.zip`；真实输入 arm64 Image + rootfs.ext4 + `kaslr=off` 合成夹具与自定义题型 `kernel_qemu` 生成 Plan **5/5 步完成、29 项事实（878ms）**，消息确认跳过 cpio 解包并走 `-drive`，工作区写出 `run.sh`（650 B）/`run.ps1`（641 B）/`kernel.gdb`（369 B）/`launch.json`（2617 B）/`exp.c`（2368 B）/`Makefile`（182 B）/`notes.md`（1105 B），`launch.json arch=arm64`、`args[0]=qemu-system-aarch64.exe`、`disk=rootfs.ext4`，`exp.c` banner `arch=arm64 kaslr=off`；安装版脚本直接验证 `kernel_triage` 输出 `arch=arm64/kaslr=false/ext_image`、`launch` 输出 `arch=arm64/qemu-system-aarch64.exe`、假 QEMU panic 时 `--run` exit 1 且 `ok=false/error` 含 panic；静默卸载 exit 0，保留 `CTFkit 1.13.4`；发布 `v2.1.0-beta4.1` 预发布（补丁版 patch，16 附件），未动 `main`。

### 17.17 2.1.0-beta5 次版本预发布 — 内核利用路线评估与 exp 模板增强（minor）
- **`kernel_exp_template.py` 路线评估**：路线从 4 条扩为 5 条（`modprobe_path` / `core_pattern` / `cred_overwrite` / `commit_creds` / `ret2usr`），新增 `--vuln`（默认 `unknown`；支持 `arb-write`/`stack-overflow`/`uaf`/`double-free`/`oob-read`/`oob-write`/`null-deref` 与自定义，下划线归一）；按架构归一（amd64/i386/arm64/riscv64 等）、保护开关（KASLR/SMEP/SMAP/KPTI/STATIC_USERMODEHELPER）与漏洞类型逐路线输出 `feasible`（yes/unknown/no）/`score`/`reasons`/`blockers`，自动选择评分最高且未阻塞路线；arm64 的 `ret2usr` 为 `no`（非 x86 架构）且 `commit_creds` 带架构阻塞提示；显式 `--route` 保留并可提示与自动推荐差异。`--run` 保持 dry-run 脚本 + QEMU 启动检测 boot/panic/flag 的旧行为（未装 QEMU dry-run 仍 `ok`）。JSON 兼容旧字段并新增 `auto_route`/`recommended`/`route_reason`/`candidates`/`arch_normalized`/`vuln`/`required_symbols`/`warnings`。
- **模板增强**：`exp.c` 公共脚手架含 `write_text`、`try_read_flags`（扫描 `/flag`、`/flag.txt`、`/root/flag`、`/root/flag.txt`、`/home/ctf/flag`）、`get_shell`，`__linux__` 条件编译保护、12 个统一宏占位（`KERNEL_BASE`、`SYM_MODPROBE_PATH`/`CORE_PATTERN`/`COMMIT_CREDS`/`PREPARE_KERNEL_CRED`/`INIT_CRED`、`GADGET_POP_RDI`/`MOV_RDI_RAX`/`KPTI_TRAMPOLINE`/`SWAPGS_RET`/`IRETQ`、`ADDR_CURRENT_CRED`）及新增 `cred_overwrite_todo` 入口；modprobe/core 触发脚本汇总常见 flag 路径到 `/tmp/flag` 并 chmod 666；banner 写入 route_reason/arch/vuln/保护状态。`notes.md` 输出路线选择方式/理由/架构与漏洞类型、5 路线对比表（状态/评分/阻塞项/✅自动推荐）、必需符号/Gadget、步骤与 9 个真实工具引用（kernel_triage/kernel_rootfs_scan/kernel_protect_check/kernel_exploit_plan/kernel_elf_sections/kernel_gadget_scan/kernel_chain_plan/kernel_btf_dump/kernel_qemu_launch）。
- **Plan/Rust**：`plan_rev_pwn.rs::stage_kernel_qemu` 调 `kernel_exp_template` 时传 `vuln`（读 `kernel.vuln` 事实，缺省 `unknown`），成功时在 `kernel.route`/`kernel.exp_path`/`kernel.exp_summary` 之外写入 `kernel.route_reason`（非空时）。
- **Manifest/前端**：`build_manifest_v2.py` 更新 `kernel_exp_template` 描述、`route` 预设加 `cred_overwrite`、`arch` 预设加 `arm64`、新增可自定义 select 参数 `vuln`（options + allowCustom）；契约 consumes `kernel.vuln`→`vuln`、produces `kernel.route_reason`→`route_reason`；`logic.ts` 的 `kernel_qemu` hint/steps 与 `expectedFactsForChain` 增 `kernel.route_reason`；`mock.ts` 支持 5 路线判断与 `route_reason`，`rev-pwn.test.ts` 期望更新并新增 UAF → `cred_overwrite` 用例。
- **时间盲注伪 flag 修复**：`scripts/web/05_time/time_engine.py` 新增 `preview_slots(slots)`，进度预览把 `{`/`}` 替换为全角 `｛`/`｝`（`·` 仍为未完成占位），单线程/并发分支统一调用，仅最终结果行输出完整 flag；避免 Rust `flags.rs` 正则在并发 `\r` 进度行中误提取 `flag{...·}`。新增 `v2/tests/test_beta4_time_preview.py`（1 passed）。
- **测试与验证（Windows 本机，2027-01-01）**：Python `test_beta4_kernel_tools.py` 12 → **14 passed**（新增路线评分/候选/理由与全路线脚手架/notes 工具引用测试）+ beta3 12 + 7 + 时间预览 1 = **34 passed**；Rust `cargo test -- --test-threads=1` → **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**（manifest 断言 `cred_overwrite`/`arm64`/`vuln`，内核端到端断言 `kernel.route_reason`）；前端 **74 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；30 题真题回归 **30/30 PASS（50.95s）**，36 文件 / 5,576,613 B；`ctfkit-core version` → `2.1.0-beta5`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-beta5 OK`。
- **Manifest/打包与真机验收**：`manifest.v2.json` **363 工具 / 115 契约 / 14 包 / `2.1.0-beta5`**，1,107,728 B，SHA-256 `fbc38c374af6b51413d9cd86671a17331cac35b23e273a43664c86eef2a1901c`；14 包 SHA-256 全回填且与 `releases_v2.1.0-beta5` 0 不匹配（总 2,790,872 B）；`CTFkit-2.1.0-beta5-x64.msi` 9,023,180 B / SHA-256 `e489faef1a334becbc2d35eedeee7a50b753494c6ec5108e573f65c19a36d737` + 14 zip + `SHA256SUMS.txt`（15 行）。静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{0D522ABB-B95B-4092-B1C3-4020BC18F6F4}`），exe FileVersion/ProductVersion `2.1.0-beta5`（26,340,236 B），安装目录 manifest 与 6 个内核脚本 SHA-256 与仓库一致；GUI 实拍首页、363 工具、`kernel_exp_template` 详情（5 路线描述 + `--route`/`--arch`/`--vuln` 下拉 + 可见自定义输入框）、命令面板「当前 2.1.0-beta5 · 最新 2.1.0-beta4.1」、插件面板 `ctfkit-2.1.0-beta5-*.zip`；真实输入 arm64 Image + rootfs.ext4 + `kaslr=off` 合成夹具与自定义题型 `kernel_qemu` 生成 Plan **5/5 步完成、30 项事实（725ms）**，工作区写出 `run.sh`（644 B）/`run.ps1`（635 B）/`kernel.gdb`（366 B）/`launch.json`（2589 B）/`exp.c`（4635 B）/`Makefile`（182 B）/`notes.md`（3221 B），`kernel.route_reason` 写入事实（自动选择 modprobe_path，评分 85），`exp.c` banner 含 `arch=arm64 vuln=unknown kaslr=off` 与 route_reason，`notes.md` 含路线对比表与 9 个工具引用；`launch.json arch=arm64`、`args[0]=qemu-system-aarch64.exe`、`disk=rootfs.ext4`；安装版脚本直接验证 UAF+amd64 全保护 → `cred_overwrite` 97（ret2usr no 0）、栈溢出+全保护 → `commit_creds` 92、arm64 unknown → `modprobe_path` 85、arm64 显式 ret2usr 被阻塞并推荐 modprobe_path、STATIC_USERMODEHELPER=on + arb-write → `core_pattern` 95、假 QEMU panic `--run` exit 1/ok=false/panic_detected=true、`time_engine.preview_slots` 输出 `flag｛l4b_union_1s_e4s·｝` 不含原始 `flag{`；静默卸载 exit 0，保留 `CTFkit 1.13.4`；发布 `v2.1.0-beta5` 预发布（次版本 minor，16 附件，`prerelease=true`），未动 `main`。

### 17.18 2.1.0-rc1 候选版预发布 — 巡检修复与功能冻结（rc）
- **`unicode_extract` 编码修复**：`scripts/reverse/03_strings/unicode_extract.py` 新增 `normalize_enc()`（`both/all/空 → ["gbk","utf-16-le"]`，`utf16/utf16le/utf-16/utf-16-le → ["utf-16-le"]`，`utf16be/utf-16-be → ["utf-16-be"]`，其他自定义编码透传），`--enc` 缺值打印用法返回；修复 `scan()` 逐字节解码导致 GBK 多字节中文无法命中的 bug：非 UTF-16 按 1–4 字节尝试解码并按实际消耗长度前进，UTF-16 保持 2 字节双相位扫描；manifest `enc` select 预设改为 `both/gbk/utf16le`（标签 `编码：both / gbk / utf16le`）且 `allowCustom=True`。
- **`capstone_dump` 架构校验**：`scripts/reverse/07_disasm/capstone_dump.py` 的 `--arch` 缺值打印用法，未知架构打印「不支持的架构 xxx，可选: x86, x64, arm, thumb, arm64, mips」并 exit 2，不再静默回退 x64；manifest `arch` select 补全 `arm/thumb/mips` 共 6 选项且 `allowCustom=True`。
- **遗留单短横线参数**：Rust `v2/core/src/manifest.rs::resolve_argv` 新增 `cli_flag()`（key 以 `-` 开头保持原样，否则 `--` 前缀）；前端 `ToolboxView.svelte` 新增 `argFlag()`，`AiSecurityView.svelte` 与 `mock.ts::addAction` 同步；8 个工具 15 个 1.x 遗留参数（`fileheader_dump:-o,-n`、`strings_scan:-n`、`secret_scan:-o`、`unicode_extract:-n`、`entropy_map:-b`、`capstone_dump:-n`、`mem_scan:-s,-C`、`batch_run:-c,-e,-r,-j,-t,-o`）不再被拼成 `---n`。
- **数字输入 `.trim()` 崩溃修复**：`ToolboxView.svelte` 与 `AiSecurityView.svelte` 对 `values[a.key]` 统一 `String(... ?? '').trim()`，避免 Svelte `type="number"` 绑定产生 number 后调用 `.trim()` 抛 `trim is not a function`。
- **契约/构建期断言**：`v2/manifest/build_manifest_v2.py` 移除 `CONTRACTS["flag_hunt"]` 中无对应 args 的 `target.base` consume；新增构建期断言：所有 select 必须 `allowCustom` 且 options 非空、所有契约 consumes.arg 必须存在于 args；`v2/core/tests/invariants.rs` 追加全量 select/consume 断言与 `-n 4` 解析断言（argv 含 `-n 4` 且无 `---n`）；`views.test.ts` 新增 rc1 用例；`mock.ts` 补 `unicode_extract` / `capstone_dump` DEMO_TOOLS。
- **测试与验证（Windows 本机，2027-01-01）**：Python 新增 `v2/tests/test_rc1_audit.py` **3 passed**（manifest select/契约不变量、`unicode_extract` both/gbk/utf16le/gb18030、`capstone_dump` 未知/缺值架构用 stub capstone），全套 **37 passed**（内核 14 + Reverse 12 + Pwn 堆 7 + 时间预览 1 + rc1 3）；Rust `cargo test -- --test-threads=1` → **51 lib + 1 CLI + 32 invariants = 84 passed / 0 failed**（invariants 215.28s）；前端 **75 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；30 题真题回归 **30/30 PASS（40.58s）**，36 文件 / 5,576,613 B；`ctfkit-core version` → `2.1.0-rc1`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-rc1 OK`。
- **Manifest/打包与真机验收**：`manifest.v2.json` **363 工具 / 115 契约 / 14 包 / `2.1.0-rc1`**，1,107,844 B，SHA-256 `53413e3b8d971ff6727309fa40d4b7374f5a28da5b6b82ccce72b7e33a888e5f`；14 包 SHA-256 全回填且与 `releases_v2.1.0-rc1` 0 不匹配（总 2,791,629 B，离线全量 1,362,635 B，core 176,728 B）；`CTFkit-2.1.0-rc1-x64.msi` 9,027,276 B / SHA-256 `bc3d4a17201a424897330cc335aece7fd106762a04be122dba3345bc5df59b1a` + 14 zip + `SHA256SUMS.txt`（15 行）。静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{44CCE5CA-DF21-486B-9164-75B9201A2D25}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0-rc1`（26,341,799 B），安装目录 manifest + 2 个修复脚本 + 6 个内核脚本 SHA-256 与仓库一致；安装版 GUI 实拍首页、`unicode_extract` 详情（`-n`、`--enc` 三预设 + 可见自定义输入框）、填 `-n=4` 与自定义 `gb18030` 后命令行预览 `... -n 4 --enc gb18030`（无 `---n`）、点击运行成功（38ms / exit 0 / stdout 含 `中文测试样本`）、`capstone_dump` 架构 6 预设 + 自定义输入、命令面板「当前 2.1.0-rc1 · 最新 2.1.0-beta5」、插件面板 `ctfkit-2.1.0-rc1-*.zip`；真实输入 `kernel_fixture_rc1` + 自定义题型 `kernel_qemu` 生成 Plan **5/5 步完成、30 项事实（1160ms / 180s，plan-20270101-193449）**，工作区 `%TEMP%\ctfkit-v2-7744-20270101-193124.675-1` 写出 `run.sh`/`run.ps1`/`kernel.gdb`/`launch.json`/`exp.c`（4635 B）/`Makefile`（182 B）/`notes.md`（3221 B），`launch.json arch=arm64`、`args[0]=qemu-system-aarch64.exe`、`disk=rootfs.ext4`；安装版脚本直接验证：`unicode_extract` both/gbk/gb18030/utf16le/utf8、`capstone_dump` 缺库/未知架构/缺值、`kernel_triage` arm64_Image/ext_image/kaslr=False、`kernel_qemu_launch` dry-run、`kernel_exp_template` arm64 unknown → modprobe_path 85（exp.c 4635 B / notes.md 3221 B）；静默卸载 exit 0，保留 `CTFkit 1.13.4`；发布 `v2.1.0-rc1` 预发布（rc，16 附件，`prerelease=true`），未动 `main`。本机无真实 QEMU 与 capstone，分别用 dry-run 与 stub capstone 验证；`exp.c` 未做 gcc 编译验证。

### 17.19 2.1.0-rc1 后续深度巡检修复（工作区阶段；已随 2.1.0-rc2 发布）
- **脚本边界**：`unicode_extract.py` UTF-16 代理对 4 字节消费修复（LE/BE/非 BMP/奇偏移相位）；`-n` 缺值/非法/<1 明确报错 exit 2。`capstone_dump.py` 新增 `parse_int_opt()`，覆盖 `--rva/--off/-n` 缺值/非法/负值/`-n<1`、文件 OSError、截断 ELF/PE、raw 入口提示与入口兜底异常。
- **Manifest 生成器**：`build_manifest_v2.py` 新增 `hashlib` 重算全部 363 工具 SHA-256；`SCAN_EXTRA` 集合补齐 19 个主动扫描/注入/自动化编排工具（含 `auto_batch_targets`/`auto_pipeline`/`auto_recipe_run`），工作区 manifest 363 工具 / 115 契约 / 14 包 / **57 scan=true** / checksum 0 missing / 0 mismatch（1,110,510 B，SHA-256 `63c6f6a306cbc1390ff38b29d5cbd6bee161636174eb1e06f25c5af3183495ee`；已发布 rc1 旧 manifest 仍为 1,107,844 B / `53413e3b…`，两者不要混淆）。
- **授权覆盖与前端预检**：`runner.rs::policy_urls_for` 收集 `url`、`urls`（换行/分号/方法前缀）、`base`、`paths` 绝对 URL、`raw_replay --file`（Burp 原文 Host）、`auto_port_probe --host`、`auto_watch_run/auto_watch_loop --file`（watchlist JSON）、`auto_batch_targets`（`--targets` + `--args` 模板 URL）、`auto_pipeline --steps`、`auto_recipe_run --vars`；新增 `Runner::target_urls_for` 与 Tauri `manual_policy_urls` 命令，使前端手动运行预检与执行期共用同一套解析；`store.svelte.ts::runManualTool` 对多 URL 逐个 check_target，未授权时按 host 顺序弹框，`confirmAuth` 后重新走完整预检而非直接执行；`AuthDialog` 支持多目标顺序。`Runner::prepare_run` 对非 `.py` 条目返回 `RunnerError::NotExecutable`；`ToolboxView` 与 store 用 `isExecutableToolEntry` 拦截并展示不可运行提示。
- **长选项传值与结果展示**：`manifest.rs::resolve_argv` 与 `ToolboxView::previewArgv` 对值以 `-` 开头的长选项生成 `--key=value`（如 `--args=--url {target}`、`--comment="-- -"`），`Runner::resolve` 支持解析 `--key=value`，避免 argparse 把值误判为新选项；`ToolboxView` 手动结果按 `manualRecord.tool === selected.id` 过滤；`mock.ts` 新增 `manual_policy_urls` mock。
- **测试与验证（Windows 本机，2027-01-01）**：Python `v2/tests/test_rc1_audit.py` 3 → **7 passed**，全套 **41 passed / 0 failed**（内核 14 + Reverse 12 + Pwn 堆 7 + 时间预览 1）；Rust `cargo test -- --test-threads=1` → **51 lib + 1 CLI + 33 invariants = 85 passed / 0 failed**（新增 `policy_covers_batch_urls_base_paths_raw_replay_and_host`，覆盖多 URL/base/paths/raw_replay/host/watchlist/batch/pipeline/recipe/非 py 拒绝/`--args=...` 解析）；Tauri `cargo check` 通过；前端 **78 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功；30 题真题回归 **30/30 PASS（35.20s）**；`ctfkit-core version` → `2.1.0-rc1`，`manifest-check` OK。
- **边界说明**：`pwn_canary_bruteforce` 只输出 pwntools 模板文本，不发起网络连接；单个 `auto_watch_url/alert/diff` 等仍由通用 `url` 纳入白名单。自动化编排器可提取模板中的静态 URL，但 Python sidecar 内动态拼接目标仍是后续可评估的更强隔离边界，未在本轮做架构级沙箱改造。

### 17.20 2.1.0-rc2 候选版预发布（rc / patch：rc1 后深度巡检修复收口）
- **版本与产物**：`2.1.0-rc2`（不新增工具，仍 363 工具 / 115 契约 / 14 包 / 57 scan=true），manifest 1,110,510 B / SHA-256 `7fdff7ab7f4646707b3ddf2b80714cf29e67fd98576d0be1a1a29a8d6c83a26f`；14 包 SHA-256 全回填且与 `releases_v2.1.0-rc2` 0 不匹配（总 2,792,873 B，离线全量 1,363,257 B，core 176,728 B）；`CTFkit-2.1.0-rc2-x64.msi` 9,047,756 B / SHA-256 `0933fe6d96ae0a79e76708ee75ff723e23b713cd80309a6b93fa7c3525a2245a` + 14 zip + `SHA256SUMS.txt`（15 行）。
- **修复内容**：完全收口 §17.19 的深度巡检修复（`unicode_extract`/`capstone_dump` 边界、manifest checksum 与 scan 契约、授权 URL 多入口覆盖、`manual_policy_urls` 前端逐目标预检、非 `.py` 条目不可运行、`--key=value` 长选项值与结果按当前工具过滤），版本号与资源命名统一到 `2.1.0-rc2`。
- **验证**：Python **41 passed**、Rust **85 passed**（51 lib + 1 CLI + 33 invariants，invariants 182.89s）、前端 **78 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功、Tauri `cargo check` 通过、30 题真题回归 **30/30 PASS（35.20s）**；`ctfkit-core version` → `2.1.0-rc2`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0-rc2 OK`。
- **Windows 真机验收**：静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{86364995-B7EF-48B3-B23D-0F1212E24217}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0-rc2`（26,383,597 B）；安装目录 manifest 与仓库一致、363/363 工具 checksum 匹配（0 missing / 0 mismatch）、57 scan=true、14 包 SHA 非空；安装版脚本验收 29 项全过（`unicode_extract` both/gbk/utf16le/utf8/gb18030 + UTF-16 代理对 LE/BE/非 BMP/奇偏移 + `-n` 边界；`capstone_dump` stub 未知架构/缺值/非法/负值/截断 ELF/PE/缺文件/默认路径；`kernel_triage --target`、`kernel_qemu_launch --target`、`kernel_exp_template` arm64 unknown → modprobe_path + exp.c/notes.md）；GUI 实拍首页、命令面板「当前 2.1.0-rc2 · 最新 2.1.0-rc1」、`frida_hook_template`「不可运行」且无表单/运行按钮、`auto_batch_targets` 预览 `--args="--comment \"-- -\" --url {target}"`、点击运行弹出新目标首次授权框并确认后提示「已授权 127.0.0.1，写入当前工作区白名单」（`manual_policy_urls` 命令在安装版真实生效；因参数模板含 `req_send` 不支持的 `--comment`，随后按预期返回非 0 退出码）；静默卸载 exit 0，保留 `CTFkit 1.13.4`；发布 `v2.1.0-rc2` 预发布（rc / patch，16 附件，`prerelease=true`），未动 `main`。验收产物保存于 `screenshots_v2.1.0-rc2_accept/`（8 张截图 + `REPORT.md` + hash/CLI/安装日志）。

### 17.21 2.1.0 正式版（minor：2.1.0 系列正式收口）
- **版本与产物**：`2.1.0`（不新增工具/功能，仍 363 工具 / 115 契约 / 14 包 / 57 scan=true），manifest 1,110,450 B / SHA-256 `502740f1cd4a78c010e10478d461a3a6843083352f194ef4c928b810fcc5154e`；14 包 SHA-256 全回填且与 `releases_v2.1.0` 0 不匹配（总 2,792,818 B，离线全量 1,363,253 B，core 176,724 B）；`CTFkit-2.1.0-x64.msi` 9,047,756 B / SHA-256 `24f7fb8c5893d09aa7888493f225eecea156b5485b05847396333f463e37c2c2` + 14 zip + `SHA256SUMS.txt`（15 行）。
- **收口内容**：Cargo/npm/Tauri、core `VERSION`、manifest 生成器、Mock/TopBar 版本兜底与测试全部由 `2.1.0-rc2` 统一到 `2.1.0`；正式版未保存更新通道设置时默认 `updateIncludePrerelease=false`（仅正式版），已保存的用户通道设置保持；无功能代码改动。
- **验证（2027-01-02）**：Python **41 passed**、Rust **85 passed**（51 lib + 1 CLI + 33 invariants，invariants 225.32s）、前端 **78 passed（9 files）**、`svelte-check` 0 errors / 27 warnings、`vite build` 成功、Tauri `cargo check` 通过、30 题真题回归 **30/30 PASS（42.52s，36 文件 / 5,576,613 B）**；`ctfkit-core version` → `2.1.0`，`manifest-check` → `schema=2 tools=363 packages=14 version=2.1.0 OK`。
- **Windows 真机验收**：静默安装 exit 0（ARP 单条 `CTFkit 2.0 / 2.1.0`，ProductCode `{1271A424-99B5-42A7-97EA-0C814D811FAA}`），`ctfkit-app.exe` FileVersion/ProductVersion `2.1.0`（26,380,368 B，SHA-256 `1d6225bac5d71867935d517a765c69ff9054be776055bc942346c29ae77a3b15`）；安装目录 manifest 与仓库一致、363/363 工具 checksum 匹配（0 missing / 0 mismatch）、57 scan=true、14 包 SHA 非空；安装版脚本验收 29 项全过（`unicode_extract` 各编码/代理对/边界、`capstone_dump` 未知架构/边界/坏文件/stub、内核三工具）；GUI 实拍首页、设置「环境与更新」（当前 v2.1.0 / 最新 v2.1.0-rc2（发布前最新预发布）/ 已是最新）、工具库 363、命令面板搜索「检查应用更新」；静默卸载 exit 0，保留 `CTFkit 1.13.4`；发布 `v2.1.0` 正式版（minor，16 附件，`prerelease=false`），同步 `main` 根 README 展示 2.1.0（`main` 代码保持 1.14 不动）。验收产物保存于 `screenshots_v2.1.0_accept/`（4 张截图 + `REPORT.md` + hash/CLI/安装日志）。
