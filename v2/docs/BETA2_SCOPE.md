# CTFkit 2.0.0-beta2 范围：Web 全链补齐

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
