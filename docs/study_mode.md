# VulnLab 学习模式（题解 / 学习计划 / 进度打卡 / 抽认卡）

> 第 31 轮（v1.2.0）新增：靶场学习模式 + automation「学习·题解」4 个新工具（工具总数 301）。

## 1. 网页学习模式（/guide）
先启动靶场：`python scripts/web/lab/vuln_lab.py`（默认 `http://127.0.0.1:8899`）。

- 首页 `/`：故事化新手村地图（每关剧情 + 直白提示 + 两阶段徽标），底部有「进入学习模式」入口。
- `/guide`：34 份分步题解目录（⚠️ 含剧透警告，目录页不展示任何 flag）。
- `/guide/<id>`：单关题解 —— 知识点 → 分步思路 → 可复制验证命令/载荷 → 答案（阶段 1 + 阶段 2 Boss）→ 常见坑。
- `/guide/<id>?format=json`：机读题解 JSON（knowledge / steps / commands / answers / pitfalls / stage2_hint）。
- 离线命令行：`python scripts/web/lab/vuln_lab.py --guide`（全部 34 份）或 `--guide sqli_union`（单关）。

## 2. 4 个新学习工具（automation 子类「学习 · 题解」）
工作台「学习模式」卡片有 4 个直达按钮（点按钮直接打开工具页对应工具）。

| 工具 | 入口 | 作用 |
|---|---|---|
| 新手学习计划生成器 `auto_study_plan` | `scripts/automation/study_plan.py` | 拉 `/challenges`，按难度（入门 15 / 简单 12 / 进阶 7）生成 Markdown 勾选清单或 JSON 计划（`--out study_plan.md`） |
| 学习进度打卡 `auto_study_progress` | `scripts/automation/study_progress.py` | 本地 `study_progress.json`：`--done id1,id2` 幂等打卡 / `--undone` / `--reset` / `--plan study_plan.json` 算百分比（不联网） |
| 学习题解导出器 `auto_guide_export` | `scripts/automation/guide_export.py` | 把 `/guide` 题解导出为 Markdown 合集/单关（`--out study_guides.md` 或 `--id sqli_union`） |
| 学习抽认卡小测 `auto_study_quiz` | `scripts/automation/study_quiz.py` | 抽 N 关做抽认卡：`--mode story/hint`、`--count 5`、`--seed 42` 可复现；不泄露 flag |

## 3. 常用命令
```bash
# 生成学习计划并写文件
python scripts/automation/study_plan.py --url http://127.0.0.1:8899 --out study_plan.md

# 打卡两关并用计划文件看完成百分比
python scripts/automation/study_plan.py --url http://127.0.0.1:8899 --json > study_plan.json
python scripts/automation/study_progress.py --done robots,headers --plan study_plan.json --json

# 导出全部题解
python scripts/automation/guide_export.py --url http://127.0.0.1:8899 --out study_guides.md

# 抽 5 张复习卡（同 seed 可复现）
python scripts/automation/study_quiz.py --count 5 --seed 42 --mode story
```

## 4. Flag 提交 & 进度同步（第 32 轮 / v1.3.0）
- **靶场接口**：
  - `POST /api/submit` `{"flag": "flag{...}"}` → 正确返回 `{"ok": true, "status": "accepted", "challenge_id": "...", "title": "...", "message": "🎉 完成！..."}`，并自动把该关加入学习进度；
  - `POST /api/progress` `{"done": ["robots", "headers"]}` → 用清单全量覆盖靶场进度（空数组 = 清零）；`GET /api/progress` 查看 JSON；
  - `GET /progress` → 学习进度板（已完成 X / 34 关、百分比、✅/⬜ 列表；不泄露 flag）。
- **App 界面**：
  - 工作台「Flag 提交（学习模式）」卡片：输入 flag → 提交 Flag → 校验通过显示「🎉 完成！…当前已完成 N 个 flag」；记录持久化到 `lab_flags.json`；「清空提交记录」会连同靶场进度一起清零。
  - 设置页「学习记录（Flag 提交）」卡片：查看记录数与最近记录，可一键清空；「关于 CTFkit」显示版本/方向/工具/配方/靶场/题解/校验信息。
- **命令行同步**：
```bash
python scripts/automation/study_progress.py --done robots,headers --url http://127.0.0.1:8899 --sync --json
python scripts/automation/study_progress.py --reset --url http://127.0.0.1:8899 --sync --json
```

## 5. 错题本（v1.9.0）

靶场自动记录两类「卡关」信号，按 **错题 × 1 + 看题解 × 1** 同权计分，帮你找出「最常卡的 5 关」：

| 信号 | 记录规则 |
|---|---|
| 错误提交 | `POST /api/submit {"flag":"...","challenge_id":"<关卡id>"}` 返回 wrong 时该关 `wrong +1`；不带 `challenge_id` 记入「未归因」总数（单列，不进关卡排行）；正确 flag / 空 flag / 非法 id 都不计 |
| 查看题解 | 打开 `/guide/<id>` HTML 页时 `guide_views +1`，**同一关 5 分钟内重复刷新只计 1 次**；`?format=json`、404 页不计 |

- **页面**：`/mistakes`（错题本完整页 + 「只清空错题本」按钮）、`/progress` 下方「📕 卡关排行（错题本 Top 5）」、`/api/mistakes` 机读 JSON。
- **排序**：`score = wrong + guide_views` 降序 → `wrong` 多者优先 → `id` 升序；已过关的关卡会标记「已过关」。
- **持久化**：`--mistakes-file`（默认 `lab_mistakes.json`，与 `lab_progress.json` 同目录，原子写）；坏 JSON / 类型错 / 缺失都回退空表不崩。
- **清空语义**：`POST /api/progress {"done":[]}` 清空进度会同时清空错题本；`POST /api/mistakes/reset` 或页面按钮只清错题本、不影响进度。
- **GUI**：工作台「Flag 提交（学习模式）」卡新增「所属关卡」下拉（从 `/challenges` 拉取 34 关）；提交错误时靶场据此记到对应关卡，不选则记「未归因」。
