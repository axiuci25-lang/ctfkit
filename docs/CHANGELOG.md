# CTFkit

Compose Multiplatform（Kotlin/JVM）+ 官方 Miuix 的 CTF 工具箱。目标平台：Windows 10/11 x64。
应用名 `CTFkit`，包名 `com.better.ctfkit`，作者署名 `axiuci`，图标「双色斜切旗帜」（黑绿底 + 浅蓝灰旗）。

> 状态：**v1.8.0（第 38 轮：校验分层 S3「--since-git 变更驱动」收官 —— `tools/verify.py` 读 `git status --porcelain` 改动路径并映射到对应测试：靶场文件 → 全部 `lab` 步骤；`scripts/manifest.json` / `build_manifest.py` → 全部 `contract` 步骤；`tests/test_*.py` → 该测试本身；`scripts/<cat>/<x>.py` → 读 manifest 取工具 id 并在测试源码里反查（同时匹配 id 与 scripts 内相对路径），找不到则回退 contract 并提示；`src/main/kotlin/**` 只提示需要 `--kotlin` 不硬塞 Python 步骤；`tools/verify.py` / `compile_check.py` → contract + 引用它的测试；**没装 git / 非仓库 / 命令异常一律静默降级**（本机就没装 git，实跑 `--since-git` 输出降级提示并正常按档位执行）；映射结果保持 `PY_STEPS` 声明顺序；新增 `tests/test_r38_verify_since_git.py`（6 条，含 porcelain 解析修改/未跟踪/重命名、runner 抛异常降级、CLI `--since-git --tier smoke --no-save`；修两处自命中：测试自身示例路径不参与反查、未知脚本回退加入全部 contract 步骤）；版本 1.8.0 · 64 套 459 条，分层 S1/S2/S3 三步全部落地）**
> 状态：**v1.7.0（第 37 轮：校验分层 S2「时间自适应」—— `tools/verify.py` 每跑一步把耗时写进 `tools/verify_timings.json`（每步保留最近 3 次，原子写；坏文件/缺失/类型错/负数一律回退空表不抛异常）；`--tier fast` 改为静态集（契约+靶场+最近两轮）∪ 按中位数耗时升序贪心装入 90 秒预算的 default 步骤，`heavy` 永不进；新增 `--timings`（打印耗时表）与 `--no-save`；新增 `tests/test_r37_verify_timings.py`（6 条：中位数、坏文件 7 种形态容错、每步保留最近 3 次并清理已删步骤、预算内贪心 + heavy 排除 + 无数据回退静态、fast ⊆ full、`--timings/--list` 不执行步骤）；实跑 fast 写满 64 步耗时后自动补齐短测试；版本 1.7.0 · 63 套 453 条）**
> 状态：**v1.6.1（第 36 轮：校验分层落地（只做 S1）—— `tools/verify.py` 的 62 步测试全部打上 `contract` / `lab` / `heavy` / `default` 标签，新增 `--tier smoke|fast|full` 与 `--list`：`smoke` 2.3 秒（新脚本 `tools/compile_check.py` 全脚本语法编译 + manifest 契约）、`fast` 22.8 秒（契约 + 靶场 6 套 + 最近两轮）、`full` 仍是默认全量；新增 `tests/test_r36_verify_tiers.py`（8 条）断言 ① smoke ⊆ fast ⊆ full ② 契约必在 smoke ③ heavy 永不进 fast ④ 同一步在不同档位命令完全相同 ⑤ fast 必覆盖最近两轮与靶场组 ⑥ 默认档位是 full ⑦ 未知档位必须报错；设计稿见 `docs/design_test_layering.md`）**
> 状态：**v1.6.0（第 35 轮：① Pwn 16→20（每子类 +1，4 个纯 stdlib 原创脚本）：`pwn_libc_id` libc 版本指纹（泄露低 12 位 / 反推基址）、`pwn_rop_planner` ROP 链可达性规划（gadget 列表 → 链顺序 / 缺失项 / 栈槽位）、`pwn_got_plan` GOT 劫持方案（纯标准库解析 ELF 节头/dynsym/重定位 + partial overwrite 字节数）、`pwn_stack_pivot_calc` 栈迁移布局（leave;ret / xchg rsp,rax / pop rsp 三种）；工具总数 317→321；② 19 个方向全部到达「每子类 5 个」节奏（除 automation 的分组结构）；③ 新增 `tests/test_r35_pwn_tools.py`（6 条，含合成 ELF64 正路径）；全校验 61 套 439 条通过）**
> 状态：**v1.5.0（第 34 轮：① 学习模式「下一关推荐」—— 靶场新增 `GET /api/next`（按难度 入门→简单→进阶 跳过已完成推荐下一关 + 前 3 候选）与 CLI `--next`；`/guide` 目录页显示已完成 N/34、✅/⬜ 完成标记与下一关推荐链接；② 脚本扩充 AI Security / Misc / Crypto 各 16→20（每子类 +1，共 12 个纯 stdlib 原创脚本）：AI 加 `ai_prompt_template_lint` / `ai_secret_scan` / `ai_rag_chunk_audit` / `ai_model_manifest_diff`，Misc 加 `misc_bin_grep` / `misc_eof_scan` / `misc_mp4_atoms` / `misc_whitespace_stego`，Crypto 加 `crypto_unicode_escape` / `crypto_rsa_shared_prime` / `crypto_keystream_reuse` / `crypto_sha256_extend`，工具总数 305→317；③ GUI 工作台学习模式卡新增「下一关推荐」按钮（调 `/api/next` 显示推荐关卡与进度）；④ 猴子测试顺带揪出并修复 2 个老 bug（`crypto_lcg_crack` 坏序列、`pwn_ret2libc_helper` 坏数字导致 Traceback → 友好 JSON + rc2，并加入回归测试）；新增 `tests/test_r34_tools.py`（15 条）+ `tests/test_r34_lab_next.py`（4 条）；全校验 60 套 433 条通过）**
> 状态：**v1.4.0（第 33 轮：① Cloud 云安全 8→12 —— 新子类 `122_cloud_govern`「策略与 CI 治理」4 个纯 stdlib 原创脚本（`cloud_k8s_netpol_audit` NetworkPolicy 体检 / `cloud_trust_policy` 角色信任策略审计 / `cloud_ci_secrets` GitHub Actions 密钥与危险配置扫描 / `cloud_oss_policy` S3·OSS 桶策略与 ACL 审计），工具总数 301→305、cloud 3 子类×4；② 学习模式进度持久化 —— 靶场新增 `--progress-file`（默认 `lab_progress.json`），提交 flag / 同步进度原子写入，重启自动恢复，损坏文件容错；③ GUI 体验打磨 —— 工作台顶部概览条（方向/工具/靶场/已提交/靶场状态）、工具收藏持久化 `tool_favorites.json`（重启不丢）、工具页参数区「重置参数」、结果区「复制输出」；设置/关于升 v1.4 · 305 工具 · 58 套 414 条；④ 新增测试 `tests/test_r33_cloud_tools.py`（6 条）+ `tests/test_r33_persistence.py`（3 条）；全校验 58 套 414 条通过）**
> 状态：**v1.3.0（第 32 轮：工作台新增「Flag 提交（学习模式）」界面 —— 提交 flag 由本地靶场 `POST /api/submit` 校验，正确显示「🎉 完成！」并记录到 `lab_flags.json`，自动同步靶场 `/progress` 进度板；可一键「清空提交记录」同时把靶场进度清零；设置/关于页新增「学习记录」管理 + 关于信息（v1.3 · 13 方向 · 301 工具 · 23 配方 · 34 关 · 33 flag · 34 份题解 · 56 套 404 条）；靶场新增 `/api/progress`、`/progress` 学习进度板；`study_progress.py` 新增 `--sync` 进度同步；新增脚本库清单 `docs/script_inventory_r32.md`；全校验 56 套 404 条通过）**
> 状态：**v1.2.0（第 31 轮：靶场新增「学习模式（题解 / 学校模式）」——34 关分步题解 `/guide`、`/guide/<id>`、`?format=json` 与 `--guide` 离线题解；automation 新增第 7 子类「学习 · 题解」4 个工具（`auto_study_plan` 学习计划 / `auto_study_progress` 进度打卡 / `auto_guide_export` 题解导出 / `auto_study_quiz` 抽认卡），工具总数 297→301、automation 36→40；工作台新增「学习模式」卡片 4 个直达按钮；文档新增 `docs/study_mode.md`；全校验 55 套 400 条通过）**
> 状态：**v1.1.0（第 30 轮：34 关全部升级「有趣剧情 + 直白提示」，首页改为故事化新手村地图（5 大区块旁白 + 每关小剧场，HTML 安全转义）；旧 14 个 `/vuln/*` 注入靶位全部升级为「两阶段」——阶段 1 原 flag + 阶段 2 Boss 彩蛋（SQL 家族共用 secrets.name='stage2' 宝箱，其余 8 个靶位各藏独立 Boss flag，新增 9 颗 flag）；修复 QA 工程师（网安大一新生视角）纠错发现的 6 项问题（详见 `docs/qa_review_r30.md`）；GUI 工作台靶场卡文案更新；全校验 53 套 389 条通过）**
> 状态：**v1.0.0（第 29 轮里程碑：本地靶场升级「CTF 新手村」34 关（入门 / 简单 / 进阶，flag 统一 `flag{...}`，首页列出关卡与提示，`/challenges` 机器可读，`--list` 命令行列出；旧 `/vuln/*` 注入靶位全部兼容）+ 工具页体验（工具详情 ★ 收藏置顶 / 左侧「最近使用」快捷分组 / 等价命令行一键「复制命令」）+ 性能整理（`toolsOf`/`toolById` 按方向与 id 懒加载索引缓存，不再每次重组全量 filter 297 个工具）+ 全校验 52 套 383 条通过）**
> 状态：**v0.16.0 全方向落地 + 第 8 轮 UI 重构/脚本扩充 + 第 9 轮图标修复/automation 扩到 15 + 第 10 轮 automation 扩到 20 + 第 11/12 轮补 web/reverse 缺口（各 +10）+ 第 13 轮一键做题 recipe 模板 + 第 14 轮新题型三方向（流量/取证/内核 各 4）+ 第 15 轮三新方向各到 8 + 16 轮三新方向各到 12 且新增 7 个新方向一键配方（共 13 个配方）+ 17 轮三新方向各到 16 并各切 4 子类 + 18 轮 web/reverse 老方向也各切 4 区块子类 + 19 轮修 select 参数下拉无二级菜单（点击弹出选项列表）+ 20 轮三新方向各到 20（每子类 5 个）+ crypto/misc/pwn/ai_security 各到 16 并各切 4 子类×4 + 新增 6 个 recipes（共 19 个）+ 21 轮新方向 blockchain 首批 8 个（2 子类×4：Keccak/RLP/ABI/地址/交易/存储布局/Merkle/wei）+ 工具页搜索框 + 最近任务显示工具中文名 + 22 轮新方向 mobile 首批 8 个（2 子类×4：AndroidManifest 扫描 / APK 结构清单 / DEX 字符串表 / 签名证书 / smali 敏感 API / Frida 模板库 / iOS Info.plist / adb backup）+ blockchain 扩到 16 重排 4 子类×4（+ABI 编码 / ECDSA 签发·验签·恢复 / nonce 重用攻击 / BIP39·BIP32 派生 / 字节码扫描 / 事件解码 / 选择器识别 / CREATE·CREATE2）+ 方向卡 tagline 两行截断 + 方向内搜索标题带关键词 + 23 轮 mobile 扩到 16 重排 4 子类×4（+DEX 类名 / 加固特征 / APK 签名方案 v1·v2·v3 / .so·JNI / logcat / SharedPreferences / IPA 结构 / 深链）+ 新方向 cloud 云安全首批 8 个（2 子类×4：云凭证扫描 / S3 桶 / 元数据 SSRF / Terraform 审计 / IAM 策略 / K8s RBAC / K8s Pod / Docker 镜像）+ 配方 19→21（mobile_apk_triage / blockchain_tx_triage）+ 工具页搜索无结果空状态提示 + 24 轮猴子视角健壮性（修 23 个 legacy reverse 脚本坏输入 Traceback / packer_id·run_report JSON 契约 / ABI 编解码 3 个数组语义 bug + 隐式不变量属性测试 9 条 + monkey_cli 684 次乱参 0 违例） + 25 轮 automation 定时巡检（用户答「做自动化脚本」+「定时任务/监控」+「URL / 靶场定时巡检」，不新增方向）：新增 7 个原创脚本 watch_url（URL 指纹巡检+快照对比）/ watch_config（巡检清单管理）/ watch_due（到期巡检判定）/ watch_run（定时巡检执行器，写历史 JSONL+状态）/ watch_loop（定时循环巡检，--stop-on-change）/ watch_report（巡检报告 Markdown+JSON）/ lab_patrol（本地靶场 vuln_lab 定时巡检），automation 22→29 并新增第 6 子类「定时·巡检」，共 290 工具（v0.13.0） + 26 轮定时巡检增强（用户答「继续加深定时巡检」+ 全选关键词/状态码告警·响应体 diff·变更通知·多份报告对比 + 「加 GUI 巡检入口」）：新增 4 个原创脚本 watch_alert（关键词/正则/状态码/无响应告警）/ watch_diff（响应体 unified diff + store 快照）/ watch_notify（变更+失败通知文案，可调 win_notify）/ watch_compare（新旧报告/历史对比，标退化·改善·新增·消失），定时·巡检 7→11、automation 29→33、共 294 工具；工作台新增「定时巡检入口」卡片一键打开工具页并搜索 watch_（v0.14.0） + 27 轮定时巡检继续加深（用户答「继续加深定时巡检」+「加巡检概览面板」+「巡检脚本重构去重 / 加强测试覆盖 / 文档与上手示例」全选）：新增 3 个原创脚本 watch_snapshot（巡检状态/历史管理：--summary / --reset URL 清基线 / --prune-history 截断历史）/ watch_trend（历史趋势：可用率·平均耗时·状态码序列·前半后半 trend）/ watch_task（巡检定时任务命令：watch_run --due-only 的 schtasks/crontab 文本），定时·巡检 11→14、automation 33→36、共 297 工具；巡检公共逻辑抽到 `scripts/automation/_watch_common.py`（去重，9 个 watch*.py 复用）；工作台新增「巡检概览」面板（读 watch_history.jsonl/watch_state.json，显示事件数/变更/失败/最近 5 条事件 + 刷新按钮）；新增 `docs/watch_quickstart.md` 5 分钟上手示例（v0.15.0） + 28 轮定时巡检一键配方 + 巡检概览交互按钮 + 加强测试（用户答「定时巡检加一键配方」+「巡检概览加交互按钮」+「继续加强测试」）：新增 2 个 `recipes/` 一键配方（watch_url_triage：加清单→到期判定→跑巡检写状态/历史→出报告 4 步；watch_full_triage：告警→响应体 diff→状态/历史快照概览 3 步），配方总数 21→23；工作台巡检概览卡新增交互按钮「报告工具 / 告警工具 / 趋势 / 靶场巡检」直接打开对应工具页详情；新增 `tests/test_r28_watch_recipes.py`（4 条：配方列表/两个配方真跑/缺变量 rc2）与 `tests/test_r28_watch_props.py`（7 条属性·模糊·矩阵：compare 恒等/对称、trend 随机口径、diff fuzz 对称截断、watch_task 矩阵、snapshot prune 矩阵幂等、common 分隔符/标题/URL fuzz、alert evaluate 随机属性）（v0.16.0）；版本节奏改语义化版本（新功能 → 小版本 +1，纯修 bug 用补丁号）**（T04–T08 / T10–T23）。工作台 / 方向 / 工具 / 设置 四页 + 宽屏 NavigationRail 可运行；
> 工具数据来自 `scripts/manifest.json`（**321 条全部 ready：web 48 + reverse 49 + crypto 20 + misc 20 + pwn 20 + ai_security 20 + traffic 20 + forensics 20 + kernel 20 + blockchain 16 + mobile 16 + cloud 12 + automation 40**，13 个方向，planned 0）；traffic/forensics/kernel 三新方向按 `group` 分子类（各 4 子类×5：流量 总览·基础 / HTTP·Web 流量 / 协议取证 / 还原与异常检测；取证 文件与归档 / 系统痕迹 / 文档与数据 / 日志·库·历史；内核 基础信息 / 保护与利用规划 / 符号与地址 / ROP 与结构）；第 18 轮起 web / reverse 也各切 4 区块子类（web：SQL 注入 / Web 注入与绕过 / 信息收集·探测·审计 / 工具·报告·杂项；reverse：识别·指纹·信息提取 / 静态分析·格式解析 / 脱壳·反调试·动态 / 综合工具·批量·报告）；第 20 轮 crypto/misc/pwn/ai_security 也各切 4 子类×4（crypto 编码与古典密码 / 非对称密码（RSA）/ 对称密码·流密码·随机数 / 哈希与校验；misc 文件与容器 / 图像隐写 / 音视频·动画 / 文本与编码小工具；pwn 侦察·保护·规划 / 栈溢出·ROP / 进阶利用（SROP/csu/dlresolve）/ 格式化串·Shellcode·Canary；ai_security 提示注入与越狱 / 数据泄露与隐私 / RAG 与 Agent 安全 / 模型供应链与治理）；第 34 轮 crypto / misc / ai_security 各扩到 4 子类×5（每子类 +1，共 +12）；第 35 轮 pwn 也扩到 4 子类×5（+libc 指纹 / ROP 链规划 / GOT 劫持 / 栈迁移），同方向同子类连续排列，工具页左列显示「▸ 子类」小标题；第 21/22 轮 blockchain 16 个切 4 子类×4（`100_bc_encode` 编码·哈希·ABI / `101_bc_key` 密钥·签名·地址 / `102_bc_tx` 交易·字节码·事件 / `103_bc_state` 存储·证明·地址·值）；第 22 轮新方向 mobile 首批 8 个 → 第 23 轮扩到 16 切 4 子类×4（`110_mobile_apk` APK·安装包·签名 / `111_mobile_dex` DEX·smali·加固特征 / `112_mobile_native` 原生库·动态·iOS / `113_mobile_forensics` 备份·深链·日志·存储）；第 23 轮新方向 cloud 云安全首批 8 个切 2 子类×4（`120_cloud_recon` 凭证·存储·元数据·IaC / `121_cloud_workload` IAM·K8s·容器 / `122_cloud_govern` 策略与 CI 治理：`cloud_k8s_netpol_audit`·`cloud_trust_policy`·`cloud_ci_secrets`·`cloud_oss_policy`）；automation 内部按 `group` 自动分为 7 子类（流水线编排 8·含自动分类 triage 与 recipe 配方列表/执行 / 文件批处理 3 / 靶场批量调度 3 / 桌面 RPA 4 / 报告·计划 4 / 定时·巡检 14：watch_url·watch_config·watch_due·watch_run·watch_loop·watch_report·lab_patrol·watch_alert·watch_diff·watch_notify·watch_compare·watch_snapshot·watch_trend·watch_task / 学习·题解 4：study_plan·study_progress·guide_export·study_quiz；公共底座 `_watch_common.py` 与靶场题解 `_lab_guides.py` 不登记为工具），工具页左列显示子类小标题；`recipes/` 目录 23 个「一键做题」JSON 配方（第 23 轮 +mobile_apk_triage / blockchain_tx_triage；第 28 轮 +watch_url_triage / watch_full_triage；auto_recipe_list 看列表、auto_recipe_run 填变量跑）；
> 本地靶场（v1.2 新手村·故事版 + 学习模式）：`python scripts/web/lab/vuln_lab.py`（默认 `127.0.0.1:8899`）—— 34 个关卡分 5 类（SQL 注入 6 / 注入与绕过 8 / 信息泄露 7 / 编码与弱口令 6 / 逻辑与权限 7）；每关都有有趣剧情 + 直白提示，首页是故事化新手村地图；旧 14 个 `/vuln/*` 靶位全部是两阶段（阶段 1 原 flag + 阶段 2 Boss 彩蛋，共 9 颗 Boss flag）；**学习模式** `/guide`（34 份分步题解：知识点→步骤→命令→答案→常见坑，目录页不泄露答案；`/guide/<id>?format=json` 机读；`--guide` 离线打印）；`--list` 打印剧情/提示，`/challenges` 机器可读关卡表且不泄露任何 flag；`lab_patrol` 默认 9 端点巡检保持全绿；QA 报告见 `docs/qa_review_r30.md`，学习模式用法见 `docs/study_mode.md`；**Flag 提交** `POST /api/submit`（33 颗 flag 归属明确，提交成功自动计入进度）、进度同步 `POST/GET /api/progress`、进度板 `/progress`；**下一关推荐**（v1.5）：`GET /api/next` 按难度 入门→简单→进阶 跳过已完成推荐下一关 + 前 3 候选，CLI `--next` 离线按进度文件推荐；`/guide` 目录显示已完成 N/34、✅/⬜ 标记与下一关推荐链接；**进度持久化**：`--progress-file`（默认 `lab_progress.json`，原子写）提交/同步后落盘、重启自动恢复、坏文件容错（v1.4）；脚本库清单/缺口见 `docs/script_inventory_r32.md`。
> 工具页可填参数（支持位置参数、文件选择/拖拽进窗口）→ 本地 runner `/api/run` → 结果回显；工作台方向卡片可点（进工具页并筛选该方向）+ 最近任务 / 清空历史（带删除结果提示）/ 本地靶场一键起停；
> 方向页 = 方向卡片 + 搜索 + 该方向工具卡片（带彩色徽标）；工具页左列自动滚动到选中项并高亮；浅色/深色主题配色（Palette.kt）两套都可读；应用图标（`ctfkit_256.png` + `ctfkit.ico`）为透明底重画版（`tools/make_icon.ps1` 可复现），深色标题栏/任务栏不再白块；
> 设置页有主题三选 / Python 路径指定 / 不落盘开关 / 学习记录（Flag 提交记录查看与一键清空）/ 关于信息（v1.8 · 13 方向 · 321 工具 · 23 配方 · 34 关 · 33 flag · 34 份题解 + 下一关推荐 · 64 套 459 条） / LICENSES 汇总；`python tools/verify.py [--kotlin]` 一键跑全部测试（Python 64 套 459 条 + Kotlin 3 个 Gradle 自测；分层：`--tier smoke` 2 秒 / `--tier fast` 静态 19 秒 + 按历史耗时自适应补齐到 90 秒内 / 默认 full；`--timings` 看耗时表；`--since-git` 按改动自动并测试）。
> v1.4 工作台体验：顶部概览条（方向 / 工具 / 靶场 34 关 / 已提交 flag / 本地靶场运行状态）；工具页收藏持久化到 `tool_favorites.json`（`-Dctfkit.favorites` 可覆盖，重启不丢）；工具页参数卡「重置参数」一键回默认；结果卡「复制输出」一键复制 stdout/stderr。

## 目录

```
ctfkit/
  build.gradle.kts / settings.gradle.kts / gradle.properties   构建（Kotlin 2.4.21 + Compose 1.12.2 + Miuix 0.9.4）
  src/main/kotlin/ctfkit/
    Main.kt        窗口入口（标题 CTFkit、图标 ctfkit_256.png、FileDrop.install 挂窗口级文件拖放）
    App.kt         MiuixTheme + Scaffold + SmallTopAppBar + NavigationRail 导航；LocalPalette 注入深/浅两套颜色
    Palette.kt     深/浅色配色（DarkPalette / LightPalette / LocalPalette）+ 方向彩色徽标（DirectionBadge / badgeColor / badgeText）
    FileDrop.kt    AWT DropTarget 封装：文件拖进窗口 → 回调当前 FileField
    Icons.kt       4 个导航图标（手画 ImageVector：工作台四宫格 / 方向指南针 / 工具终端 / 设置齿轮）
    Data.kt        manifest 加载：Direction / ToolSpec / ArgSpec / ManifestLoader / buildCliArgs（支持 positional / textarea / file / filelist）
    Pages.kt       WorkbenchPage / DirectionsPage / ToolboxPage / ToolDetail / SettingsPage（Mono / InputField / FileField / pickFiles）
  src/main/resources/ctfkit_256.png, ctfkit.ico
  scripts/
    web/           ← 迁入 sqli-kit（38 工具 + lab + tests + docs，已去掉 GUI）+ 第 11/12 轮各 5 个扩展（21_extra：jwt_attack / form_extract / cors_probe / graphql_introspect / sec_header_audit；php_serialize_kit / swagger_parse / open_redirect_probe / host_header_probe / param_pollution）
    reverse/       ← 迁入 reverse-kit（39 工具 + docs）+ 第 11/12 轮各 5 个扩展（18_extra：pyc_info / java_class / compiler_id / bin_diff / wasm_info；macho_info / dex_info / ar_archive / apk_info / symbol_demangle）
    crypto/        ← T10 5 个 + 第 8 轮 +5 + 第 20 轮 +6（rsa_wiener / rsa_hastad / cbc_flip / tea_tool / hash_crack / mt19937_predict），共 16 个 4 子类×4
    misc/          ← T11 5 个 + 第 8 轮 +5 + 第 20 轮 +6（bmp_lsb / gif_info / mp3_id3 / brainfuck / morse_text / pyjail_hints），共 16 个 4 子类×4
    pwn/           ← T12 5 个 + 第 8 轮 +5 + 第 20 轮 +6（pie_leak_plan / srop_template / ret2csu / ret2dlresolve_template / stack_align / canary_bruteforce），共 16 个 4 子类×4
    ai_security/   ← T13 5 个 + 第 8 轮 +5 + 第 20 轮 +6（jailbreak_pattern_lib / pii_redactor / system_prompt_extract_plan / indirect_injection_scan / agent_permission_matrix / model_hash_manifest），共 16 个 4 子类×4
    automation/    ← 第 8 轮 5 + 第 9 轮 10 + 第 10 轮 5 + 第 13 轮 2 + 第 25 轮 7 + 第 26 轮 4 + 第 27 轮 3（共 36 个，6 子类；公共模块 _watch_common.py 不计）：流水线编排 pipeline / batch_targets / watch_files / pipeline_resume / pipeline_parallel / triage（自动分类，第 11 轮并入本子类）/ recipe_list / recipe_run（第 13 轮一键做题配方）；文件批处理 batch_rename / pack_artifacts / log_scan；靶场批量调度 http_batch / lab_smoke / dir_bust；桌面 RPA win_windows / win_wait_window / win_click / win_notify；报告·计划 run_report / schedule_plan / report_compare / table_export；定时·巡检（第 25/26/27 轮）watch_url / watch_config / watch_due / watch_run / watch_loop / watch_report / lab_patrol / watch_alert / watch_diff / watch_notify / watch_compare / watch_snapshot / watch_trend / watch_task
    traffic/       ← 共 20 个（第 14 轮 4 + 第 15 轮 +4 + 第 16 轮 +4 + 第 17 轮 +4 + 第 20 轮 +4），4 子类×5：总览·基础（pcap_summary / pcap_split / tcp_streams / service_map / conv_stats）· HTTP/Web（http_extract / http_pairs / webshell_analyze / http_replay / http_blob_list）· 协议取证（dns_extract / icmp_extract / ftp_extract / tls_sni / tls_cert）· 还原与异常检测（file_restore / arp_scan / scan_detect / beacon_detect / secret_leak_scan）
  forensics/     ← 共 20 个，4 子类×5：文件与归档（archive_check / carve / filetype_audit / hexdump_peek / wav_meta）· 系统痕迹（browser_history / registry_parse / lnk_parse / recycle_bin / usb_history）· 文档与数据（doc_meta / pdf_text / eml_parse / b64_hunt / html_comment_scan）· 日志·库·历史（log_analyze / sqlite_dump / git_recover / timeline / auth_brute）
  kernel/        ← 共 20 个，4 子类×5：基础信息（modinfo / elf_sections / build_id / vmcoreinfo / banner_parse）· 保护与利用规划（protect_check / exploit_plan / seccomp_dump / syscall_nr / race_plan）· 符号与地址（module_syms / reloc_scan / ksym_from_log / addr_calc / system_map）· ROP 与结构（gadget_scan / chain_plan / ioctl_decode / btf_dump / pivot_plan）
  blockchain/    ← 第 21 轮新方向首批 8 个（2 子类×4）→ 第 22 轮扩到 16 并重排 4 子类×4：编码·哈希·ABI（bc_keccak / bc_rlp / bc_abi_decode / bc_abi_encode）· 密钥·签名·地址（bc_address / bc_ecdsa_tool / bc_ecdsa_nonce_reuse / bc_bip39_bip32）· 交易·字节码·事件（bc_tx_decode / bc_bytecode_scan / bc_event_decode / bc_selector_id）· 存储·证明·地址·值（bc_storage_layout / bc_merkle / bc_create_addr / bc_wei）
  mobile/        ← 第 22 轮新方向首批 8 个（2 子类）→ 第 23 轮扩到 16 重排 4 子类×4：APK·安装包·签名（mob_manifest_scan / mob_apk_parts / mob_apk_sign_scheme / mob_cert_scan）· DEX·smali·加固特征（mob_dex_strings / mob_dex_classes / mob_smali_find / mob_pack_signatures）· 原生库·动态·iOS（mob_so_strings / mob_frida_hooks / mob_ipa_plist / mob_ipa_bundle）· 备份·深链·日志·存储（mob_backup_ab / mob_deep_links / mob_logcat_triage / mob_prefs_xml）
  cloud/         ← 第 23 轮新方向首批 8 个，2 子类×4：凭证·存储·元数据·IaC（cloud_cred_leak / cloud_s3_bucket / cloud_ssrf_meta / cloud_terraform_audit）· IAM·K8s·容器（cloud_iam_policy_audit / cloud_k8s_rbac / cloud_k8s_pod_audit / cloud_docker_inspect）
  manifest.json  统一清单（由 tools/build_manifest.py 生成，297 条）
  recipes/        ← 一键做题配方 21 个 JSON（第 13 轮 6 个 misc/pwn/crypto/web/reverse + 第 16 轮 7 个：traffic_pcap_triage / traffic_file_restore / forensics_dir_triage / forensics_zip_triage / forensics_lnk_triage / kernel_triage / kernel_protect_plan + 第 20 轮 6 个：misc_stego_triage / crypto_rsa_triage / pwn_binary_triage / ai_output_audit / forensics_log_triage / kernel_banner_triage + 第 23 轮 2 个：mobile_apk_triage / blockchain_tx_triage）+ README
  tools/
    build_manifest.py     旧 catalog + 原创表 → manifest.json（含 EXTRA_TOOLS 35 条、REVERSE_POSITIONALS 位置参数表、EXTRA_SUBGROUPS 子类）
    make_icon.ps1         重新生成透明底应用图标（256 PNG + 7 帧 ICO，可 -Preview 出对比图）
    verify.py             一键校验（Python 12 套 + 可选 --kotlin 的 selfTest/t07Test/t08Test）
    catalogs/             旧 catalog 快照（sqli_catalog.json / reverse_catalog.json）
  tests/
    test_manifest.py      manifest 契约测试（9 条，Python 标准库）
    test_crypto_tools.py  crypto 基础 5 个脚本的行为测试（24 条，subprocess 真跑）
    test_misc_tools.py    misc 基础 5 个脚本的行为测试（13 条，现场造 PNG/ZIP/pcap 样本）
    test_pwn_tools.py     pwn 基础 5 个脚本的行为测试（14 条，现场造 ELF/cyclic 样本）
    test_ai_security_tools.py  ai_security 基础 5 个脚本的行为测试（12 条，现场造 pickle/ZIP/GGUF/safetensors 样本）
    test_r8_crypto.py     第 8 轮扩展 crypto 5 个脚本（7 条）
    test_r8_misc.py       第 8 轮扩展 misc 5 个脚本（6 条）
    test_r8_pwn.py        第 8 轮扩展 pwn 5 个脚本（6 条）
    test_r8_ai.py         第 8 轮扩展 ai_security 5 个脚本（6 条）
    test_automation_tools.py  第 8 轮 automation 5 个脚本（7 条）
    test_automation2_tools.py 第 9 轮 automation 扩充 10 个脚本（10 条：断点续跑/并发/HTTP批量/巡检/目录探测/窗口/键鼠宏/对比/自动分类）
    test_automation3_tools.py 第 10 轮 automation 扩充 5 个脚本（7 条：批量重命名/打包 zip/日志扫描/表格导出/桌面提醒 + triage 抓 runs 输出线索）
    test_r11_web_tools.py 第 11 轮 web 扩展 5 个脚本（6 条：JWT 攻击/表单提取/CORS 探测/GraphQL 内省/安全头审计）
    test_r11_reverse_tools.py 第 11 轮 reverse 扩展 5 个脚本（6 条：pyc 头/Java .class/编译器指纹/二进制 diff/Wasm 解析）
    test_r12_web_tools.py 第 12 轮 web 扩展 5 个脚本（6 条：PHP 序列化/Swagger/开放重定向/Host 头/HPP）
    test_r12_reverse_tools.py 第 12 轮 reverse 扩展 5 个脚本（6 条：Mach-O/DEX/ar 静态库/APK 结构/符号反修饰）
    test_r13_recipe_tools.py 第 13 轮一键做题 recipe（6 条：recipe_list / recipe_run 真跑 misc·crypto·jwt 配方 / 缺变量 / 自定义配方 / 未知工具）
  spec/
    manifest.schema.json  manifest 的 JSON Schema
  docs/
    manifest.md           manifest 字段说明 + 生成与校验
  LICENSE                 MIT（Copyright (c) 2026 axiuci；另见 scripts/web/LICENSE、scripts/reverse/LICENSE）
```

## 构建 / 运行

本机约束（2026-12-16 实测）：
- **JDK 21 必须**：Miuix 0.9.4 的 class 文件版本是 65（Java 21）。用 JDK 17 跑 `gradle run` 会报
  `UnsupportedClassVersionError: top/yukonga/miuix/kmp/theme/ThemeController`（`compileKotlin` 能过，但运行不行）。
  本机已装 OpenJDK 21.0.2 到 `C:\Users\MECHREVO\toolchains\jdk-21.0.2`；`build.gradle.kts` 用 `jvmToolchain(21)`，
  `gradle.properties` 的 `org.gradle.java.installations.paths` 已指向它和 `jdk17`。
- Gradle 9.5.0 已缓存（路径见下）。
- Maven Central / dl.google.com 直连会挂 → 仓库只写在 `settings.gradle.kts`（Aliyun 镜像优先），**不要在 `build.gradle.kts` 里写 `repositories {}`**（会覆盖镜像）。
- Gradle 9.5.0 在本机偶发“构建完不退出”（daemon→client 结果回传阻塞）；以 `~/.gradle/daemon/9.5.0/daemon-*.out.log` 里的 `BUILD SUCCESSFUL/FAILED` 与 `build/` 产物为准。`tools/verify.py --kotlin` 已按此容错（盯 daemon 日志的 `BUILD SUCCESSFUL in` + 各套 `N passed, 0 failed` 行，确认后主动结束挂住的客户端）。
- 本机回环（127.0.0.1）实测：一条连接上服务端**只有第一次 write 的数据能到达客户端**（后续 write 与 FIN 都收不到）。
  所以 runner 用 `ServerSocket` 手写极简 HTTP，每次响应把「头 + 体」拼成一个数组一次 write；测试客户端按 `Content-Length` 读 body，不等 EOF。

```powershell
$env:JAVA_HOME = "C:\Users\MECHREVO\toolchains\jdk-21.0.2"
$gradle = "C:\Users\MECHREVO\.gradle\wrapper\dists\gradle-9.5.0-all\8akrtk8chimikjnrciey806vz\gradle-9.5.0\bin\gradle.bat"
Set-Location C:\Users\MECHREVO\DoubaoWork\chats\2026-12-16\new-chat-1\ctfkit

& $gradle --no-daemon --console=plain compileKotlin   # 编译
& $gradle --no-daemon --console=plain run            # 启动窗口（GUI）
& $gradle --no-daemon --console=plain selfTest       # runner sidecar 无头自测（19 条断言）
& $gradle --no-daemon --console=plain runnerCli      # 单独起 runner（打印 RUNNER_PORT / RUNNER_TOKEN）
```

初始窗口大小会按屏幕工作区自适应收缩（默认 1200×780 dp，四周留 40dp 余量；本机 1920×1200 @150% 下实际 1200×672）。

> 定时巡检 5 分钟上手示例（watch_* 14 个脚本全流程）：`docs/watch_quickstart.md`

## 校验（Python 标准库）

```powershell
python tools\verify.py               # 一键：Python 51 套测试（manifest / 基础 5 套 / r8 扩展 4 套 / automation 4 套 / r11+r12 web+reverse 4 套 / r13 recipe / r14 3 套 / r15 3 套 / r16 3 套 + r16 recipes / r17 3 套 / r20 7 套 + r20 recipes / r21 区块链新方向 / r22 区块链扩到 16 + 移动端新方向 / r23 移动端扩到 16 + 云安全新方向 + 新配方 2 个 / r24 隐式不变量 + 猴子 + ABI 黄金向量 / r25 定时巡检 7 个 / r26 巡检增强 告警·diff·通知·对比 / r27 巡检维护·趋势·任务·重构 / r28 巡检配方真跑 + 属性矩阵）
python tools\verify.py --kotlin      # 再加 Kotlin 3 个 Gradle 自测（selfTest / t07Test / t08Test，需 JDK 21）
python tools\build_manifest.py       # 单独重新生成 scripts/manifest.json
python tests\test_manifest.py        # 9 条契约测试
python tests\test_crypto_tools.py    # crypto 基础 5 个脚本 24 条行为测试
python tests\test_misc_tools.py      # misc 基础 5 个脚本 13 条行为测试
python tests\test_pwn_tools.py       # pwn 基础 5 个脚本 14 条行为测试
python tests\test_ai_security_tools.py  # ai_security 基础 5 个脚本 12 条行为测试
python scripts\web\tests\test_properties.py   # sqli-kit 14 条属性/行为测试
python tests\test_r8_crypto.py       # 第 8 轮扩展 crypto（7 条）
python tests\test_r8_misc.py         # 第 8 轮扩展 misc（6 条）
python tests\test_r8_pwn.py          # 第 8 轮扩展 pwn（6 条）
python tests\test_r8_ai.py           # 第 8 轮扩展 ai_security（6 条）
python tests\test_automation_tools.py   # 第 8 轮 automation（7 条）
python tests\test_automation2_tools.py  # 第 9 轮 automation 扩充（10 条）
python tests\test_automation3_tools.py  # 第 10 轮 automation 扩充（7 条）
python tests\test_r25_watch_tools.py     # 第 25 轮 automation 定时巡检 7 个（9 条：watch_url/watch_config/watch_due/watch_run/watch_loop/watch_report/lab_patrol + 乱参无 Traceback）
python tests\test_r26_watch2_tools.py    # 第 26 轮 巡检增强 4 个（8 条：watch_alert/watch_diff/watch_notify/watch_compare + 纯函数属性 + 乱参无 Traceback）
python tests\test_r27_watch3_tools.py    # 第 27 轮 巡检加深 3 个 + 公共模块重构（9 条：watch_snapshot/watch_trend/watch_task + _watch_common 不变量 + reset 集成 + 乱参无 Traceback）
python tests\test_r28_watch_recipes.py   # 第 28 轮 定时巡检 2 个一键配方列表 + 真跑（4 条：watch_url_triage / watch_full_triage，配方总数 23）
python tests\test_r28_watch_props.py     # 第 28 轮 watch 系列属性/模糊/矩阵测试（7 条：compare 对称 / trend 随机口径 / diff fuzz / watch_task 矩阵 / prune 矩阵幂等 / common fuzz / alert evaluate 随机）
python tests\test_r11_web_tools.py      # 第 11 轮 web 扩展（6 条）
python tests\test_r11_reverse_tools.py  # 第 11 轮 reverse 扩展（6 条）
python tests\test_r12_web_tools.py      # 第 12 轮 web 扩展（6 条）
python tests\test_r12_reverse_tools.py  # 第 12 轮 reverse 扩展（6 条）
python tests\test_r13_recipe_tools.py   # 第 13 轮一键做题 recipe（6 条）
python tests\test_traffic_tools.py      # 第 14 轮 流量分析 4 个（5 条）
python tests\test_forensics_tools.py    # 第 14 轮 取证 4 个（6 条）
python tests\test_kernel_tools.py       # 第 14 轮 内核 4 个（5 条）
python tests\test_r15_traffic_tools.py  # 第 15 轮 流量加深 4 个（5 条）
python tests\test_r15_forensics_tools.py  # 第 15 轮 取证加深 4 个（5 条）
python tests\test_r15_kernel_tools.py   # 第 15 轮 内核加深 4 个（5 条）
python tests\test_r16_traffic_tools.py  # 第 16 轮 流量加深 4 个（5 条）
python tests\test_r16_forensics_tools.py  # 第 16 轮 取证加深 4 个（5 条）
python tests\test_r16_kernel_tools.py   # 第 16 轮 内核加深 4 个（5 条）
python tests\test_r16_recipes.py        # 第 16 轮 新方向 7 个配方列表 + 真跑（5 条）
python tests\test_r17_traffic_tools.py  # 第 17 轮 流量扩到 16 的 4 个（5 条）
python tests\test_r17_forensics_tools.py  # 第 17 轮 取证扩到 16 的 4 个（5 条）
python tests\test_r17_kernel_tools.py   # 第 17 轮 内核扩到 16 的 4 个（5 条）
python tests\test_r20_traffic_tools.py  # 第 20 轮 流量扩到 20 的 4 个（5 条：conv_stats / http_blob_list / tls_cert / secret_leak_scan）
python tests\test_r20_forensics_tools.py  # 第 20 轮 取证扩到 20 的 4 个（5 条：wav_meta / usb_history / html_comment_scan / auth_brute）
python tests\test_r20_kernel_tools.py   # 第 20 轮 内核扩到 20 的 4 个（5 条：banner_parse / race_plan / system_map / pivot_plan）
python tests\test_r20_crypto_tools.py   # 第 20 轮 crypto 扩到 16 的 6 个（7 条：rsa_wiener / rsa_hastad / cbc_flip / tea_tool / hash_crack / mt19937_predict）
python tests\test_r20_misc_tools.py     # 第 20 轮 misc 扩到 16 的 6 个（7 条：bmp_lsb / gif_info / mp3_id3 / brainfuck / morse_text / pyjail_hints）
python tests\test_r20_pwn_tools.py      # 第 20 轮 pwn 扩到 16 的 6 个（7 条：pie_leak_plan / srop_template / ret2csu / ret2dlresolve_template / stack_align / canary_bruteforce）
python tests\test_r20_ai_tools.py       # 第 20 轮 ai_security 扩到 16 的 6 个（7 条：jailbreak_pattern_lib / pii_redactor / system_prompt_extract_plan / indirect_injection_scan / agent_permission_matrix / model_hash_manifest）
python tests\test_r20_recipes.py        # 第 20 轮 新增 6 个配方列表 + 真跑（7 条，共 19 个配方）
python tests\test_r21_blockchain_tools.py  # 第 21 轮 区块链新方向首批 8 个（9 条：keccak/rlp/abi_decode/address/tx_decode/storage_layout/merkle/wei）
python tests\test_r22_blockchain_tools.py  # 第 22 轮 blockchain 扩到 16 新增 8 个（9 条：abi_encode/ecdsa_tool/ecdsa_nonce_reuse/create_addr/bytecode_scan/event_decode/selector_id/bip39_bip32）
python tests\test_r22_mobile_tools.py      # 第 22 轮 移动端新方向首批 8 个（9 条：manifest_scan/apk_parts/dex_strings/cert_scan/smali_find/frida_hooks/ipa_plist/backup_ab）
python tests\test_r23_mobile_tools.py      # 第 23 轮 移动端扩到 16 新增 8 个（9 条：so_strings/dex_classes/pack_signatures/apk_sign_scheme/logcat_triage/prefs_xml/ipa_bundle/deep_links）
python tests\test_r23_cloud_tools.py       # 第 23 轮 云安全新方向首批 8 个（9 条：cred_leak/s3_bucket/ssrf_meta/terraform_audit/iam_policy_audit/k8s_rbac/k8s_pod_audit/docker_inspect）
python tests\test_r23_recipes.py           # 第 23 轮 新增 2 个配方列表 + 真跑（3 条，共 21 个配方）
python tests\test_r24_invariants.py       # 第 24 轮 隐式不变量 + 属性测试 + 猴子（10 条：配方/manifest flag/ABI 往返 40 例/ABI 黄金向量 4 组/RLP 往返 60 例/EIP-55/legacy 无 Traceback/packer_id·run_report JSON 契约/monkey_cli 全量 0 违例/monkey 检测器精度防假阳性）
python tests\test_r33_cloud_tools.py     # 第 33 轮 Cloud 策略与 CI 治理 4 脚本行为测试（6 条）
python tests\test_r33_persistence.py     # 第 33 轮 靶场进度持久化跨重启 / 清空 / 坏文件容错（3 条）
python tests\test_r34_tools.py          # 第 34 轮 AI/Misc/Crypto 各 +4 共 12 脚本行为 + 猴子修复回归（15 条）
python tests\test_r34_lab_next.py       # 第 34 轮 学习模式下一关推荐 /guide 进度标记 / --next（4 条）
python tests\test_r35_pwn_tools.py      # 第 35 轮 Pwn 扩到 20 的 4 脚本行为 + 合成 ELF64（6 条）
python tests\test_r36_verify_tiers.py   # 第 36 轮 校验分层不变量 smoke ⊆ fast ⊆ full（8 条）
python tests\test_r37_verify_timings.py # 第 37 轮 耗时自适应 + 坏文件容错 + 预算贪心（6 条）
python tests\test_r38_verify_since_git.py # 第 38 轮 --since-git 变更驱动映射 + 降级（6 条）
python tools\monkey_cli.py            # 第 24 轮 猴子 CLI 测试：对全部 256 个非联网工具乱传参（3 轮：无参/缺必填/全垃圾），沙盒 cwd 不落盘，--only/--seed/--timeout/--report
```

## 迁入说明（来源注明，Q20=B 关于页 LICENSES 汇总的数据源）

| 来源 | 说明 | 许可 |
|---|---|---|
| sqli-kit | axiuci 原创；2026-12-16 修复 11 项 + 新增 14 条属性/行为测试后迁入 `scripts/web`（38 个）+ 第 11/12 轮各补 5 个原创（web/21_extra，共 48） | MIT（Copyright (c) 2026 axiuci；见 `LICENSE`、`scripts/web/LICENSE`） |
| reverse-kit | axiuci 原创；原样迁入 `scripts/reverse`（39 个）+ 第 11/12 轮各补 5 个原创（reverse/18_extra，共 49） | MIT（Copyright (c) 2026 axiuci；见 `LICENSE`、`scripts/reverse/LICENSE`） |
| 新方向（crypto/misc/pwn/ai_security） | 各 5 个本库原创脚本（T10–T13 已落地）+ 第 8 轮各 +5 + 第 20 轮各 +6 并各切 4 子类×4（共 16 个/方向：crypto 加 rsa_wiener / rsa_hastad / cbc_flip / tea_tool / hash_crack / mt19937_predict；misc 加 bmp_lsb / gif_info / mp3_id3 / brainfuck / morse_text / pyjail_hints；pwn 加 pie_leak_plan / srop_template / ret2csu / ret2dlresolve_template / stack_align / canary_bruteforce；ai_security 加 jailbreak_pattern_lib / pii_redactor / system_prompt_extract_plan / indirect_injection_scan / agent_permission_matrix / model_hash_manifest） | MIT（Copyright (c) 2026 axiuci；见根 `LICENSE`） |
| traffic / forensics / kernel（第 14 轮新题型三方向，第 17 轮各到 16 并各切 4 子类，第 20 轮各到 20 = 4 子类×5，共 60） | 流量 20：pcap 总览 / 过滤拆分 / TCP 流 / 端口服务地图 / 会话统计 ‖ HTTP 提取 / 参数键值 / webshell 流量 / HTTP 重放 / HTTP 对象清单 ‖ DNS 隧道 / ICMP 载荷 / FTP / TLS SNI / TLS 证书 ‖ 文件还原 / ARP 扫描 / 端口扫描检测 / beacon 周期检测 / 明文敏感信息扫描；取证 20：归档体检 / 魔数雕刻 / 类型核对 / hexdump / WAV 块解析 ‖ 浏览器历史 / 注册表 / .lnk / 回收站 $I / USB 痕迹 ‖ 文档元数据 / PDF 文本 / .eml 邮件 / base64·hex 猎手 / HTML 注释与隐藏元素 ‖ 日志分析 / SQLite / git 恢复 / 时间线 / SSH 认证日志爆破识别；内核 20：modinfo / ELF 段与符号 / build-id / vmcoreinfo / banner 解析 ‖ 保护检查 / 提权路线 / seccomp BPF / syscall 表 / 竞态·UAF 路线规划 ‖ 模块符号 / 重定位 / oops 符号 / 地址换算 / System.map 查询 ‖ gadget 扫描 / ROP 链布局 / ioctl 解码 / BTF 结构体 / 栈迁移规划（全部本库原创、标准库） | MIT（Copyright (c) 2026 axiuci；见根 `LICENSE`） |
| automation（第 8 轮新方向，第 9 轮 15，第 10 轮 20，第 13 轮 22，第 25 轮 29，第 26 轮 33，第 27 轮 36） | 流水线编排 8（含自动分类 triage、recipe 配方列表/执行）/ 文件批处理 3 / 靶场批量调度 3 / 桌面 RPA 4 / 报告·计划 4 / 定时·巡检 14（watch_url/watch_config/watch_due/watch_run/watch_loop/watch_report/lab_patrol/watch_alert/watch_diff/watch_notify/watch_compare/watch_snapshot/watch_trend/watch_task；公共模块 _watch_common.py）（全部本库原创、标准库）+ `recipes/` 23 个配方 | MIT（Copyright (c) 2026 axiuci；见根 `LICENSE`） |
| blockchain（第 21 轮新方向首批 8 个，2 子类×4） | 编码·哈希·ABI：bc_keccak（纯 Python Keccak-256 + 选择器）/ bc_rlp（RLP 编解码）/ bc_abi_decode（ABI 解码，含动态数组/string）/ bc_address（EIP-55 + 私钥→secp256k1→地址）；交易·存储·证明：bc_tx_decode（legacy/EIP-1559）/ bc_storage_layout（打包布局 + mapping/数组槽）/ bc_merkle（根 + 证明校验）/ bc_wei（单位换算）（全部本库原创、标准库） | MIT（Copyright (c) 2026 axiuci；见根 `LICENSE`） |

manifest 每条工具都填了 `source / author / license / changes`（license 统一为 `MIT（Copyright (c) 2026 axiuci）`），设置页的 LICENSES 汇总直接由它生成。