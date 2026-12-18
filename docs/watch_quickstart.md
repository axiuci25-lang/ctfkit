# 5 分钟上手定时巡检（watch 系列）

> 适用版本：CTFkit v0.15.0+（automation 方向 · 子类「定时 · 巡检」14 个工具）
> 全部脚本只用 Python 标准库，`--json` 输出机器可读结果；出错统一 `{"ok": false, "error": ...}` 且退出码 2。

## 0. 它会帮你做什么

- 定时盯一个/多个 **URL 或本地靶场**：状态码、响应长度、body SHA-256、title、Server 是否变了；
- 内容变了能看 **文本 diff**，出现关键词/正则/状态码异常能 **告警**；
- 每轮结果追加到 `watch_history.jsonl`，可出 **Markdown/JSON 报告**、**趋势**、和旧报告 **对比**；
- 有变更/失败能生成 **通知文案**（可调 win_notify 桌面提醒），并给出 **Windows schtasks / Linux crontab** 命令；
- GUI 工作台有「定时巡检入口」+「巡检概览」面板（读当前目录的 `watch_history.jsonl` / `watch_state.json`）。

下文命令都在 `ctfkit/` 目录下执行（默认文件也落在当前目录：`watchlist.json`、`watch_state.json`、`watch_history.jsonl`）。

## 1. 加目标：watch_config

```powershell
# 起本地靶场（可选，python scripts\web\lab\vuln_lab.py 默认 127.0.0.1:8899）
python scripts\automation\watch_config.py --add http://127.0.0.1:8899/ --name 本地靶场 --interval 5 --expect 200
python scripts\automation\watch_config.py --add https://example.com/ --name 示例站 --interval 15
python scripts\automation\watch_config.py --list
```

- `--interval` 单位是分钟；`--add` 同一个 URL 再执行一次就是更新；`--remove URL` 删除；
- 清单文件默认 `watchlist.json`，可用 `--file` 指定。

## 2. 谁到期了：watch_due

```powershell
python scripts\automation\watch_due.py --file watchlist.json --state watch_state.json --json
```

从未巡检的目标一定到期；`now >= last_run + interval_min*60` 时到期（给 `overdue_s`），否则给 `next_in_s`。

## 3. 跑一轮：watch_run

```powershell
# 只跑到期目标；每轮追加历史 + 更新状态
python scripts\automation\watch_run.py --file watchlist.json --state watch_state.json --history watch_history.jsonl --due-only --json
```

- 首次巡检 `first=true`（只建基线，不会报变更）；之后指纹字段 `status/sha256/title/server/length` 变了就输出 `changed` 和 `changed_detail`（old → new）；
- 想短时间连跑几轮：`watch_loop.py --file watchlist.json --interval 60 --count 5 --stop-on-change --json`。

## 4. 看内容到底哪变了：watch_diff / 告警：watch_alert

```powershell
python scripts\automation\watch_diff.py --url http://127.0.0.1:8899/ --store lab_body.txt --json
python scripts\automation\watch_alert.py --url http://127.0.0.1:8899/ --keywords "flag,admin" --regex "flag\{[^}]+\}" --expect-status 200 --json
```

- `watch_diff`：store 不存在→首次记录；一致→ok；变化→`diff_preview`（+/- 行）+ `added_lines/removed_lines`，rc=1；请求失败不覆盖旧 store；
- `watch_alert`：状态码不符 / 无响应 / 关键词（大小写不敏感，给次数和上下文）/ 正则命中 → `alerts` 列表，有告警 rc=1。

## 5. 出报告 / 通知 / 对比 / 趋势

```powershell
python scripts\automation\watch_report.py --history watch_history.jsonl --out watch_report.md   # Markdown 报告
python scripts\automation\watch_report.py --history watch_history.jsonl --json > report.json    # 机器可读报告
python scripts\automation\watch_notify.py --history watch_history.jsonl --run-notify --beep     # 变更+失败通知文案（调 win_notify）
python scripts\automation\watch_compare.py --before report_w1.json --after report_w2.json       # 新旧报告对比：退化/改善/新增/消失
python scripts\automation\watch_trend.py --history watch_history.jsonl --last 20                # 可用率/平均耗时/状态序列/前半后半趋势
```

## 6. 维护基线 / 历史：watch_snapshot

```powershell
python scripts\automation\watch_snapshot.py --summary                          # 状态目标 + 历史事件/坏行数
python scripts\automation\watch_snapshot.py --reset http://127.0.0.1:8899/     # 清基线：下一轮 first=true 重新建基线，不误报变更
python scripts\automation\watch_snapshot.py --prune-history --max-events 100   # 历史只留最近 100 条有效事件
```

## 7. 挂到系统计划任务：watch_task

```powershell
python scripts\automation\watch_task.py --file watchlist.json --every-min 1 --notify
```

- 生成 `watch_run.py --due-only --json`（+ 可选 `watch_notify.py --run-notify --beep`）的推荐命令；
- 给出 Windows `schtasks /Create … /SC MINUTE /MO 1`、`/Query`、`/Delete` 与 Linux `*/1 * * * *` 行；
- **只打印命令，不替你注册**：先手动跑通再粘贴执行。

## 8. 本地靶场一键巡检：lab_patrol

```powershell
python scripts\automation\lab_patrol.py --base http://127.0.0.1:8899 --snapshot lab_snap.json
```

默认巡检 9 个 vuln_lab 端点（`/`、`/vuln/get`、`err`、`bool`、`nosql`、`xss`、`cmd`、`path`、`ssrf`），带快照时能发现端点挂了或内容变了。

## 9. 典型组合（每轮 1 分钟版）

```
watch_config 加目标
  → watch_task 生成每分钟任务（watch_run --due-only）
  → 有变更：watch_diff 看 diff / watch_alert 查关键词
  → watch_report 出 Markdown / watch_trend 看趋势 / watch_compare 比两版报告
  → watch_notify 发通知；watch_snapshot 维护基线/裁剪历史
```

## 10. 一键配方（第 28 轮起）

```powershell
python scripts\automation\recipe_list.py                 # 共 23 个配方
python scripts\automation\recipe_run.py --recipe watch_url_triage  --vars "url=http://127.0.0.1:8899/"
python scripts\automation\recipe_run.py --recipe watch_full_triage --vars "url=http://127.0.0.1:8899/"
```

- `watch_url_triage`（4 步）：`auto_watch_config` 加清单 → `auto_watch_due` 到期判定 → `auto_watch_run --due-only` 写状态/历史 → `auto_watch_report` 出报告；
- `watch_full_triage`（3 步）：`auto_watch_alert` 状态码/关键词告警 → `auto_watch_diff` 响应体 diff（首次建基线）→ `auto_watch_snapshot --summary` 状态/历史概览；
- 配方默认在当前目录写 `watch_triage_list.json / watch_triage_state.json / watch_triage_history.jsonl / watch_body_triage.txt`，用完可自行清理。

## 常见问题

- **Q: 为什么第一次跑没有 changed？** A: 首次是建基线（`first=true`），对比需要上一次的指纹/状态。
- **Q: 想重置某个 URL 的基线？** A: `watch_snapshot.py --reset <URL>`（只清状态，不动历史）。
- **Q: 状态/历史/清单文件在哪？** A: 默认都在执行命令的当前目录；GUI 工作台的「巡检概览」面板读当前目录（可用 `-Dctfkit.watchDir=...` 指定）。
- **Q: 公共代码重复吗？** A: 第 27 轮起 HTTP 探测、指纹、标题提取、清单/历史/JSON 读写都集中在 `scripts/automation/_watch_common.py`，各脚本仍可单独运行。