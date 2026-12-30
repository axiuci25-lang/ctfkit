# CTFkit 2.0.0-beta3 范围：Web 全链补齐

> 基线：v2 分支 2.0.0-beta1（SQLi UNION 一把梭 + 三栏工作区）。本 beta2 目标：在现有 SQLi 闭环基础上补齐 Web 常见漏洞的「扫描 → 利用 → flag → 事实 → 导出」全链，并打通布尔/时间盲注全自动；`main` 分支与 1.x Kotlin 界面完全不动。

## 链与工具

| 链 id | 名称 | 扫描 | 利用/取 flag | lab 靶位 | 实测 flag |
|---|---|---|---|---|---|
| `sqli` | SQLi UNION（beta1 保留） | `orderby_probe`/`union_probe`/`union_extract` | 同左 | `/vuln/get?id=1` | `flag{l4b_union_1s_e4sy}` |
| `sqli_bool` | 布尔盲注全自动 | `bool_compare` | `bool_engine` | `/vuln/bool?id=1` | `flag{l4b_union_1s_e4sy}` |
| `sqli_time` | 时间盲注全自动 | `time_calibrate` | `time_engine --what flag` | `/vuln/time?id=1` | `flag{l4b_union_1s_e4sy}` |
| `ssti` | 模板注入 | `ssti_scan` | `ssti_exploit` | `/vuln/ssti?name=guest` | `flag{s2_ssti_global_flag}` |
| `cmd` | 命令注入 | `cmd_inject` | `cmd_exploit` | `/vuln/cmd?host=127.0.0.1` | `flag{s2_cmd_cat_flag}` |
| `lfi` | 路径穿越/LFI | `traversal_scan` | `lfi_exploit` | `/vuln/path?file=readme.txt` | `flag{s2_path_root_flag}` |
| `ssrf` | SSRF | `ssrf_scan` | `ssrf_exploit` | `/vuln/ssrf?url=http://example.com/` | `flag{s2_ssrf_iam_creds}` |
| `xxe` | XXE | `xxe_scan` | `xxe_exploit` | `/vuln/xxe`（POST XML） | `flag{s2_xxe_root_flag}` |
| `upload` | 任意文件上传 | `upload_scan` | `upload_exploit` | `POST /vuln/upload` → `GET /uploads/<name>` | `flag{s2_upload_webshell}` |
| `noalnum` | 无字母数字 RCE | `noalnum_scan` | `noalnum_exploit` | `/vuln/noalnum?code=1` | `flag{s2_noalnum_rce}` |

- 新增脚本位置：`v2/tools/web/`（`wc.py` 公共工具 + 7 个利用 + 2 个扫描），**不改 1.x `scripts/manifest.json`**；在 `v2/manifest/build_manifest_v2.py` 的 `EXTRA_TOOLS` 中注册为 manifest v2 工具（340 = 331 + 9）。
- 现有 1.x 共享脚本只做必要 bugfix：`scripts/web/vuln_common.py`（`done()` 调用 `json_out` 参数顺序）、v2 副本 `v2/tools/web/17_ssti/ssti_scan.py`（相对基线出现次数判断）；`scripts/web/lab/vuln_lab.py` 新增 upload/noalnum 测试端点（不加入 1.x 关卡表，1.x 测试保持全绿）。

## manifest v2 契约（27 个 Web/SQLi）

- 新增 `Contract.json_file_arg`：对 `--json <path>` 类工具自动传工作区 `.ctfkit/out/<action_id>.json` 并读取；数组包成 `{"rows":[...]}`。
- 新增 `Contract.timeout_s`：`time_engine` 900s（慢速时间盲注），其余默认 120s。
- Web 扫描契约：consumes `target.url`/`target.param`；produces `web.param`/`web.scan_name`/`web.scan_payload`/`web.scan_evidence`（新扫描对象输出 `web.payload`/`web.evidence`）；`next=[exploit]`；branches `scan_no_hit` 2–3 方案。
- Web 利用契约：produces `web.kind`/`web.payload`/`web.evidence`/`web.flag`/`web.final_url`（upload 另有 `web.uploaded_url`）；branches `exploit_no_flag` 2–3 方案。
- SQLi 契约修正：`bool_compare` 产出 `target.quote`；`bool_engine` 不再强制 consume true/false（自动校准），`max` 默认 120；`time_calibrate` 产出 `sqli.time_sleep=workable[0].payload`；`time_engine` `max` 默认 120、`timeout_s=900`。

## 状态机与分支

- 固定链：`oneclick_web(chain,url,param,quote,comment,options)` → 授权校验 → 扫描 →（命中）利用 → flag → 事实/导出；失败：`scan_no_hit`（force-exploit / rescan-all / alt-exploit）或 `exploit_no_flag`（retry-exploit / alt-payload / rescan-scan）。
- 布尔全自动：`bool_compare` → 无 candidates 且 quote 非空自动置空 quote 重试数字型 → `bool_engine`（`--sql` 默认 `(SELECT flag FROM users LIMIT 1)`）→ 无 flag：`time-calibrate` / `err-extract-flag` / `flag-hunt`。
- 时间全自动：`time_calibrate`（可用 `options.seconds/repeat` 调参）→ `time_engine --what flag`（threshold/sleep 由事实带入）→ 空值且 quote 非空自动数字型重试 → 无 flag：`numeric-quote-retry`（若非空）/ `bool-compare` / `err-extract-flag`。
- 所有决策点 2–3 方案；`tried_options` 记录已试方案，避免重复；`choose_branch` 执行后自动续跑；override 带 `quote` 时同步写回 `target.quote`。
- `options` 示例：`cmd=cat /flag`、`file=/flag`、`target=169.254.169.254/latest/user-data`、`payload={{flag}}`、`filename=shell.php`、`seconds=0.05`、`repeat=1`、`delay=0`、`sql=(SELECT flag FROM users LIMIT 1)`。

## 导出

- `export_exp()` 按链自动分派：UNION（既有）、布尔盲注独立复现（二分 length/substr）、时间盲注独立复现（延迟阈值）、Web 通用请求步骤重放（利用脚本记录的 `steps`，含 GET/POST/头/body/上传两步）。
- 每条链实测：导出的 `scripts/exp.py` 独立运行可复现同一 flag；`writeup.md` 含事实/命令/输出/flag + `web.*` 事实；做题包 zip 含 `writeup.md`/`scripts/exp.py`/`.ctfkit/facts.json`/`policy.json`。

## 前端

- 中栏：漏洞链下拉预设（10 条）+ 可见自定义 chain 输入框（非空优先）+ 额外参数 options 输入框；切换链自动把默认靶场地址换成对应链；动态链提示与空状态步骤。
- 左栏：`web.*` 事实分类（cat-web）；按当前链给缺失提示。
- MockBackend：`oneclick_web` 全链演示与扫描未命中决策；vitest 16 测。
- Tauri：`oneclick_web` 新命令；`export_exp` 走 `Session::export_exp`；`make_session` 用 `detect_python`（Windows `python3 → python → py`）。

## 验证与限制

- Rust：`cargo test` 10 单元 + 9 集成全部通过（真实 vuln_lab 启动，9 条链端到端 + exp.py 复现 + writeup/zip + 分支 2–3 方案 + json 文件输出解析）。
- 前端：`vitest` 16 通过；`svelte-check` 0/0；`vite build` 通过。
- CLI：`ctfkit-core --repo . web --chain <10 条链> --url ... --authorize --export-exp --writeup --zip ...` 全部命中对应 flag。
- 限制：VM 无 WebKitGTK/GTK，`src-tauri` 仍未在 VM 编译；方向包 GitHub Releases 下载/哈希校验尚未接入；报错注入/NoSQL/CRLF/HDR 尚未独立成链；upload/noalnum 的 lab 为 Python 模拟靶位（非真实 PHP 环境）。


## Windows 真机兼容修复（beta2 一并提交）
- `detect_python()` 改为无参、按 `python3 → python → py` 实测 `-c` 输出 `ctfkit-py3`，避开 App Execution Alias；`main.rs`、`src-tauri/lib.rs`、`tests/invariants.rs` 全部使用。
- `src-tauri/Cargo.toml`：`ctfkit-core` 路径 `../../core`；`crate-type = ["staticlib", "rlib"]`。
- `src-tauri/icons/icon.ico` 补齐（来自 `src/main/resources/ctfkit.ico`）。
- 窗口默认 840×500 / min 760×460；setup 按 monitor `work_area` 自动 clamp 尺寸并居中。
- 前端三栏响应式：`>=1400` 三栏、`>=760` 左+中（右抽屉）、`<760` 中栏（左右抽屉）；标题栏小屏自动换行。
- `secrets.rs` 清理顶层未使用 imports。

---

## beta2 增补：算法引擎 + 通用 Plan 视图 + Raycast GUI 重做（关键节点同版本提交）

### 算法引擎与 Plan DAG（`v2/core/src/plan.rs`）
- Schema：`Plan { input, budget, status, detected, hypotheses[], nodes[], edges[], decision, llm, reflections[], algorithm, flag, message, ... }`；`Hypothesis { id, chain, title, description, status, score, confidence, cost, response_diff, priority, score_detail, probe_tool, probe_done, overrides, evidence, prune_reason, source, parallel_group }`；`PlanNode { id, title, tool, hypothesis_id, kind(probe|step|exploit|export|branch), status, depends_on, overrides, action_id, score, confidence, cost, evidence, prune_reason, note, attempts }`；`PlanEdge { from, to, kind(dependency|branch|fallback), label }`。
- 状态：`PlanStatus = draft|running|needs_decision|needs_auth|flag_found|budget_exhausted|failed|done`；`HypothesisStatus = candidate|running|supported|rejected|pruned|selected|failed`；`NodeStatus = pending|running|ok|failed|blocked|skipped|pruned`。
- 搜索：`build_plan` 从 URL/路径/描述/题型自动识别链（默认 `CHAIN_METAS` 10 条 + `sqli`），生成 3–8 个候选假设并并行探测（`max_parallel=3` 默认）；`score_utility` 评分、`prune_losers` 写剪枝原因、`pick_winner` 选主假设（主链接近时优先）、`pick_backtrack_target` 失败回溯；`validate_dag` 校验依赖/边引用与无环。
- 公式：`utility = clamp(0.45×response_diff + 0.40×confidence + 0.15×(1 - cost/(cost+5)) + 0.05×priority, 0, 1)`，`priority ∈ [-5, 5]`；人工调优先级 `plan_adjust_priority` 重算评分并排序。
- 预算：`max_parallel=3` / `max_candidates_per_round=8` / `max_requests=24` / `max_duration_s=180` / `max_cost=40`；超限置 `budget_exhausted` 并给 `budget-continue` / `budget-narrow` / `budget-stop` 三选项；`--choose budget-continue` 追加预算续跑。
- 步骤控制：`plan_select_hypothesis`（手动选分支）、`plan_resume_node`（从此步继续）、`plan_rerun_node(node, overrides)`（换策略重跑，`quote=""` 等 override 写回事实）。
- LLM 反思（可选、默认关闭）：`LlmConfig { enabled, endpoint, model, api_key_env, temperature }`；OpenAI 兼容 `/v1/chat/completions`（sidecar `llm`）；在候选耗尽 `stage=exhausted` 或执行失败时产生反思与语义分支假设，语义分支可实际探测；未配置/失败仅记录 skipped/error 并回退算法引擎。
- 求解器：`solver_probe` / `solver_solve`；`v2/tools/solver/solver_iface.py` 支持 z3（SMT-LIB2 `check-sat/get-model`）与 sympy；缺依赖返回 `ok=false` + `install_hint`。
- 持久化与导出：`.ctfkit/plan.json`；`writeup.md` 增加「通用 Plan（算法引擎）」章节（状态/识别题型/并发/预算/算法/公式/候选假设表/步骤）；zip 带 `.ctfkit/plan.json`；`export_exp` 保持按链分派。
- 修复：`scan_hit` 不再仅凭 `payload` 非空判命中；数字型参数盲注默认 `quote=""`；`prune_losers` 给 Rejected 也写原因；`validate_dag` 方向修正。

### 10 条链 Plan 实测（本地 VulnLab `127.0.0.1:8899`，CLI `plan --authorize --json`）

| 链 | URL | 实测 req / nodes | 结果 |
|---|---|---|---|
| sqli | `/vuln/get?id=1` | 7 / 13 | `flag{l4b_union_1s_e4sy}` |
| sqli_bool | `/vuln/bool?id=1` | 4 / 10（约 13s） | `flag{l4b_union_1s_e4sy}` |
| sqli_time | `/vuln/time?id=1` | 4 / 10（约 99s，预算 180s） | `flag{l4b_union_1s_e4sy}` |
| ssti | `/vuln/ssti?name=guest` | 4 / 10 | `flag{s2_ssti_global_flag}` |
| cmd | `/vuln/cmd?host=127.0.0.1` | 4 / 10 | `flag{s2_cmd_cat_flag}` |
| lfi | `/vuln/path?file=readme.txt` | 4 / 10 | `flag{s2_path_root_flag}` |
| ssrf | `/vuln/ssrf?url=http://example.com/` | 4 / 10 | `flag{s2_ssrf_iam_creds}` |
| xxe | `/vuln/xxe` | 3 / 4 | `flag{s2_xxe_root_flag}` |
| upload | `/vuln/upload` | 3 / 4 | `flag{s2_upload_webshell}` |
| noalnum | `/vuln/noalnum?code=1` | 4 / 10 | `flag{s2_noalnum_rce}` |

预算暂停：`--budget-requests 1` → exit 4 / `budget_exhausted` / 选项 `budget-continue,budget-narrow,budget-stop`；`--choose budget-continue` → exit 0 flag found。求解器：`solver --probe` z3 found、sympy missing + install_hint；`solver --spec` z3 `sat {"x":"3"}`。

### 通用 Plan 视图（中栏）
- 去掉固定 SQLi 大表单；通用输入卡：目标 URL / 附件 / 题型下拉（auto/web + 10 链 = 12 项）+ **同屏自定义题型输入**（非空优先）。
- 识别 chips、预算/模式 chips、状态 banner、FLAG banner、2–3 方案分支决策卡、候选假设卡（评分/置信度/代价条动画、证据 signals、剪枝原因、手动选假设、优先级 ±、LLM 标记）。
- 默认 `.timeline` 单栏步骤卡：展开/收起、命令/stdout/stderr/flag、评分公式、依赖 chips、覆盖参数输入 + 「换策略重跑」「从此步继续」、LLM 反思与算法模型 details。
- DAG 抽屉 / 全屏切换：SVG 贝塞尔边 + arrow marker（dependency/branch/fallback 虚线），节点状态色/active 高亮/点击定位提示。

### Raycast 风 GUI 设计系统（`v2/app`）
- 暗色默认暖炭 + 暖纸浅色（`data-theme`），珊瑚 `#ff6a4d` 单一强调；8px 网格；`--ease-spring` 150–300ms；`data-density=compact|comfortable`；`data-reduce-motion` + `prefers-reduced-motion`。
- 顶栏：居中全局输入 pill（`Ctrl+K`）+ 右侧纯图标按钮（新建/关闭清理/主题/插件/设置，tooltip）；左侧面板切换/工作区信息/品牌版本；小屏隐藏文字防换行裁切。
- 命令面板 Raycast 风：解析 URL/本地路径/题目描述为 chips，首项生成 Plan / 重新规划；空查询列全部命令；键盘 ↑↓/Enter/Esc。
- 设置弹窗 5 页签：外观 / 算法预算 / LLM 反思 / 求解器与运行时 / 工作区。
- Lucide 图标（`lucide-svelte`）统一替换混杂 emoji（flag 保留）；统一 primitives 与焦点态/hover/滚动条/toast。
- 断点：`>=1400` 三栏；`>=760` 双栏（左+中，右抽屉）；`<760` 单栏（左右 drawer + backdrop）；高度媒体查询适配小屏。
- 回归测试：`src/lib/components/layout.test.ts` 6 个 jsdom DOM 用例（顶栏/命令面板/Plan 视图/事实黑板/产物+设置/断点 1920·1366·853·759）；`logic.test.ts` 24 用例含 Plan 解析/DAG 分层/Mock 状态机/10 链识别。

### 测试结果（VM）
- Rust：`cargo test --manifest-path v2/core/Cargo.toml -- --test-threads=1` → **lib 18 passed + invariants 12 passed**（新增 Plan 预算/优先级/重跑/导出、布尔盲注 Plan+求解器、LLM mock 语义分支 3 项）。
- 前端：`npm run check` → **0 errors / 10 warnings**（仅 Svelte 5 `{@const}` deprecation）；`npx vitest run` → **30 passed**（logic 24 + DOM 6）；`npm run build` → 成功。
- 1.x 回归：`tests/test_r29_lab.py` 7/7、`tests/test_manifest.py` 9/9。
- 说明：VM 无 WebKitGTK/GTK，Tauri `src-tauri` 未编译；Windows 本机验证项与截图方式见 `v2/README.md`。
