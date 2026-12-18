# QA 审查报告 · 第 30 轮（v1.1.0）

- **审查角色**：QA 工程师 + 普通网络安全专业大一新生（第一次接触 Web 靶场）
- **审查日期**：2026-12-18
- **审查范围**：`scripts/web/lab/vuln_lab.py`（34 关）、`/` 首页、`/challenges`、`--list`、旧 14 个 `/vuln/*` 两阶段彩蛋、GUI 工作台靶场卡片、相关文档与测试
- **方法**：只按网页上的「提示」逐关走一遍；对每个响应检查是否泄露答案、是否破坏旧脚本依赖的机器可读标记；用 `tests/test_r29_lab.py` / `tests/test_r30_lab_story_stages.py` 回归。

## 通过项（无问题）
- 34 关均可按直白提示拿到各自 flag；24 个新 flag（4 旧库 + 20 easy）与 9 个阶段 2 Boss flag 互不重复。
- 首页、`/challenges`、`--list` 不出现任何 `flag{...}` 答案（不变量测试覆盖）。
- 旧靶位机器标记保持兼容：`<h1>user</h1>` / `<table border=1>` / `<h1>error</h1>` / `XPATH syntax error` / `OK` 与 `FAIL` 互斥（注释不引入对立关键字）/ `(slept)` / `X-Injected: W7XK` / JSON `login,rows,row,msg,drawer`。
- `lab_patrol` 默认 9 端点巡检全绿；GUI 点击「启动本地靶场」成功启动并回显 `http://127.0.0.1:8899/（34 关故事地图）`。

## 发现并已修复的问题

| ID | 严重度 | 问题（新生/QA 视角） | 位置 | 修复 | 回归测试 |
|---|---|---|---|---|---|
| QA-01 | 高 | 首页把各关剧情直接拼进 HTML，XSS 关剧情里的 `<script>` 会变成裸标签破坏页面 | `vuln_lab.py` `render_index()` | `html.escape()` 转义标题/剧情/提示/路径 | `test_story_metadata_and_storybook_homepage` 断言首页无 `<script>` 且有 `&lt;script&gt;` |
| QA-02 | 中 | `--list` 结尾示例写了 `flag{...}`，与「关卡表不得出现 flag{」不变量冲突 | `vuln_lab.py` `main()` | 文案改为「flag 统一为大括号格式」 | `test_list_cli_and_patrol` 断言 `flag{` 不在输出 |
| QA-03 | 中 | `/vuln/nosql` 只要 `user=admin` 且密码非空就登录成功，新手会以为「知道用户名就行」，与 NoSQL 绕过题意不符 | `vuln_lab.py` `/vuln/nosql` | 正常登录只认 `admin/admin123`（弱密码梗），`$ne/$regex` 等注入绕过仍 `login=true` | `test_qa_findings_regressions` |
| QA-04 | 低 | `/easy/api/user` 与 `/vuln/json` 是纯 JSON，没有「有趣语言」 | 两处 JSON 响应 | 加 `mood` 字段（不影响旧键；默认不带 flag/debug） | `test_qa_findings_regressions` |
| QA-05 | 中 | GUI 工作台靶场卡还写「SQL 注入练手 · 入口 /vuln/get?id=1」，与 34 关新手村不一致 | `Pages.kt` `WorkbenchPage` | 改为「CTF 新手村 · 34 关」+ 入口 `http://127.0.0.1:8899/（34 关故事地图）` | Kotlin 重编译通过 + 实拍 `r30_a/b` |
| QA-06 | 低 | 第 29 轮测试里 `/challenges` 版本/flag 数硬编码 1.0/20，未跟 v1.1 同步 | `tests/test_r29_lab.py` | 更新为 1.1 / 29 个源码字面量 flag（含 9 个 Boss） | `test_r29_lab.py` 7/7 |

## 遗留建议（不阻断）
1. 靶场 flag 为自埋演示，本地教学用；不要部署公网。
2. GUI 验证依赖 `ui_ctl.ps1` 实拍，未纳入 `verify.py` 自动化（环境依赖剪贴板/窗口）。
3. 剧情文案目前只有中文，后续可加英文版或「收起剧情」开关。
4. `/vuln/time` 的 `(slept)` 放在 HTML 注释里，纯文本工具仍能匹配；若以后做展示型教学页可再优化版式。

**结论**：无阻断问题；v1.1.0 可以交付。
