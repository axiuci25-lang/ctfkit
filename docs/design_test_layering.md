# 设计稿：校验分层（fast / full）

> 状态：**已实施（S1 / S2 / S3 全部落地）**：S1 → v1.6.1（第 36 轮）、S2 → v1.7.0（第 37 轮）、S3 → v1.8.0（第 38 轮）。实现过程中有两处与设计稿的偏差：① S1 的 smoke 额外并入 `tools/compile_check.py`（compileall 全脚本语法，1.7s）并同时列入 full，保证 fast ⊆ full 严格成立；② S3 的 `--since-git` 因本机未安装 git，正路径用注入 runner 的测试覆盖，真机走静默降级。
> 决策来源：2026-12-18 对话框三问 → ① 本轮只讨论；② 允许顺手修 bug；③ 离席时只跑验证。
> 下一轮动手时按本文档实施。

## 1. 要解决的问题

`tools/verify.py` 现在是**一条直线**：`PY_STEPS` 里 61 套测试串行跑完，再可选跑 1 步 Kotlin。

事实（读 `tools/verify.py` 得出，非估算）：

- `PY_STEPS` 共 **61 条**，合计 **439 条断言**；单步超时设 120–600 秒不等。
- 最慢的一步是 `tests/test_r24_invariants.py`（超时上限 600s，实际对 256 个非联网工具各跑 3 次 = 768 次子进程）。
- Kotlin 一步上限 1200s，实测约 230s。
- 全量一次 **7 分钟上下**，而且失败时要等后面的步骤全跑完才看到汇总。

代价不是"7 分钟"，是**每改一行都要 7 分钟才知道有没有砸掉契约**。迭代到第 35 轮，这个代价已经压过新增功能的速度。

## 2. 设计原则

1. **fast 必须是 full 的子集，不能是另一套断言。**
   这是硬约束。如果 fast 用自己的轻量断言，就会出现"fast 绿、full 红"的假阴性，比没有 fast 更危险。
2. **fast 的判定逻辑与 full 完全相同**：同一条命令、同一个退出码语义，只是**跑得少**。
3. **默认仍然跑 full。** fast 是显式选项，不是默认值——避免有人以为跑过 green 就完事。
4. **哪一步进 fast，由数据决定，不由人拍脑袋。**
   每次运行把每步耗时写进 `verify_timings.json`；fast 集合 = 静态最小集 ∪（耗时中位数 < 预算的步骤，按"最近改动"优先填充）。这样后续新增测试不需要手工维护白名单。

## 3. 三档定义

| 档位 | 目标耗时 | 内容 | 使用场景 |
|---|---|---|---|
| `smoke` | ≤ 25s | `manifest 契约测试(9)` + 全脚本 `py_compile` 一遍 | 改完一个脚本后立刻自检 |
| `fast` | ≤ 90s | smoke + 最近一轮新增测试（按轮次自动取 `test_rNN_*.py` 中最大的 N）+ 与 `git status` 改动文件相关的测试 | 开发中反复跑 |
| `full` | 现状 ~7min | 61 套全跑 + 可选 Kotlin | 每轮交付前、交付时、怀疑回归时 |

`fast` 的"最近一轮"取值规则：扫描 `tests/test_r(\d+)_*.py`，取最大编号的那一批，**整批全跑**（保证新一轮的测试一条不落）。若同时改了靶场文件，额外并入 `test_r29/r30/r31/r32/r33` 中涉及靶场的那几套（因为靶场测试互相耦合，拆开会误判）。

## 4. 实现要点（下一轮动手时照此做）

### 4.1 `PY_STEPS` 条目加静态标签

现在每条是三元组 `(name, args, timeout)`。改成四元组 `(name, args, timeout, tags)`，`tags` 是字符串集合：

- `"contract"`：manifest 契约类，进 smoke。
- `"lab"`：靶场相关（r29–r34 靶场那几套），互相耦合，改动任一靶场文件时整组并入 fast。
- `"heavy"`：单步 > 30s 或子进程数 > 100（目前只有 `test_r24_invariants.py`），**永进 fast**，除非显式 `--tier full`。
- `"default"`：其余，按耗时预算择优。

### 4.2 时间自适应

`run_step()` 结束时把 `{name: dur}` 累积，`main()` 收尾写 `verify_timings.json`（只保留最近 3 次，取中位数）。字段：

```json
{"updated": "2026-12-18T19:40:00+08:00", "samples": 3,
 "steps": {"manifest 契约测试（9）": [0.9, 1.0, 1.1]}}
```

容错：文件缺失、JSON 坏、字段不是数字 → **忽略时间数据，回退到静态标签下的 fast**，不报错。这是本轮要写成测试的一条不变量。

### 4.3 变更驱动（可选，第三小步再做）

`--since-git`：读 `git status --porcelain` 的改动路径，按规则映射到测试套：

- `scripts/<cat>/xxx.py` → `tests/test_<cat>_tools.py` 与所有 `changes` 里提到该 id 的 `test_rNN_*.py`（从 `scripts/manifest.json` 反查，不需要人工维护映射表）。
- `scripts/web/lab/*` → 整套 `lab` 标签。
- `src/main/kotlin/**` → 只提示"需要 Kotlin 步"，不改 Python 选择。

没装 git 或不在仓库里 → 静默降级为"不加变更项"。

### 4.4 新增 CLI

```
python tools/verify.py                 # 不变：full
python tools/verify.py --tier smoke    # 25 秒级
python tools/verify.py --tier fast     # 90 秒级
python tools/verify.py --list          # 打印每步的 tags 与最近耗时中位数
python tools/verify.py --timings       # 只打印耗时表，不跑
```

`--tier` 与 `--kotlin` 正交：`--tier fast --kotlin` 合法（Kotlin 那一步永远单独算，不占 fast 预算）。

### 4.5 退出码与输出

保持现状：全通过 0，有失败 1。额外在结尾多打一行机器可读汇总：

```
verify: 12/12 步通过（tier=fast）
verify-json: {"tier":"fast","ok":12,"total":12,"failed":[]}
```

`verify-json:` 前缀便于以后接 CI 或做趋势统计，不必改现有 `[PASS]/[FAIL]` 行格式（`docs/manifest.md` 与台账都引用了这套格式）。

## 5. 必须写成测试的隐式不变量

下一轮新建 `tests/test_r36_verify_tiers.py`，至少覆盖：

1. **子集性**：`tier=smoke` 与 `tier=fast` 选中的步骤名，必须是 `tier=full` 步骤名的子集（直接 import `verify` 模块比较集合，不跑子进程）。
2. **契约必进 smoke**：`manifest 契约测试` 这一步必须在 smoke 里——它是所有数字断言的源头，漏了就失去意义。
3. **heavy 不进 fast**：`heavy` 标签的步骤在 fast 下**不存在**。
4. **判定一致**：同一步在 fast 与 full 下传给 `run_step` 的 `cmd` 完全相同（比较元组，防止有人给 fast 偷偷换命令）。
5. **timings 容错**：`verify_timings.json` 写成 `"{坏 JSON"`、`{"steps": {"x": "not-a-number"}}`、空文件三种情况，`--tier fast` 仍能正常选出步骤（回退静态标签）且不抛异常。
6. **默认不缩水**：不带 `--tier` 时选中步骤数等于 `len(PY_STEPS)`。

## 6. 分三步实施，每步可独立验收

| 步 | 内容 | 验收 |
|---|---|---|
| S1 | 加 `tags` 四元组 + `--tier smoke/fast` + `--list`，先不做时间自适应与 git | `--list` 输出正确；`--tier smoke` ≤ 25s 且含 manifest 契约；full 仍 61/61 |
| S2 | 加 `verify_timings.json` 记录与中位数自适应 + 不变量 5 | 连跑 3 次 fast，第 3 次的选择依据时间数据；坏文件三种情况都不崩 |
| S3 | 加 `--since-git` 与 `docs/manifest.md` / README / 台账说明 | 改一个 crypto 脚本后 `--since-git` 能自动带上对应测试 |

## 7. 风险与对策

| 风险 | 后果 | 对策 |
|---|---|---|
| fast 绿但 full 红 | 误判"没问题" | fast 只是子集 + 交付前强制 full；每轮台账记录 full 结果，不记录 fast |
| 时间抖动导致 fast 忽大忽小 | 不可预期 | 取最近 3 次中位数；预算用"剩余空间装得下就装"的贪心，不追求精确 |
| 靶场测试互相耦合 | 拆开跑误判 | `lab` 标签整组并入，不单拆 |
| 有人把 `heavy` 挪进 fast | 全量又变慢 | 不变量 3 直接断言 |
| `verify-json` 行破坏现有解析 | 文档/脚本失效 | 只**追加**一行，不改既有 `[PASS]/[FAIL]` 与结尾 `verify: N/M` 行 |

## 8. 明确不做

- 不引入 pytest / unittest 框架改动：现有 61 套测试各自 `main()` 自跑，改动成本远大于收益。
- 不做进程池并行：会与 `test_r24` 的 768 次子进程、靶场 8899 端口冲突，第二阶段再评估。
- 不动任何测试文件内容：分层只改"选择哪些文件"，不改"文件里断言什么"。