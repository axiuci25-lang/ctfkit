<div align="center">

# 🛠️ CTFkit

**把 331 个 CTF 工具、54 关本地靶场、54 份新手题解和六方向「新手学院」，装进一个 Windows 桌面应用。**

[![version](https://img.shields.io/badge/version-v1.14.0-2ea44f?style=flat-square)](https://github.com/axiuci25-lang/ctfkit)
[![tools](https://img.shields.io/badge/scripts-331-1f6feb?style=flat-square)](#-脚本库13-个方向-331-个原创脚本)
[![lab](https://img.shields.io/badge/local_lab-54_levels-8957e5?style=flat-square)](#-本地靶场54-关新手村)
[![tests](https://img.shields.io/badge/tests-71_suites_500_cases-brightgreen?style=flat-square)](#-质量保证)
[![platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4?style=flat-square)](#-30-秒上手)
[![license](https://img.shields.io/badge/License-MITNC--1.0-red?style=flat-square)](LICENSE)

[功能速览](#-30-秒看懂它是什么) · [快速开始](#-30-秒上手) · [脚本库](#-脚本库13-个方向-331-个原创脚本) · [本地靶场](#-本地靶场54-关新手村) · [文档](#-文档导航)

</div>

![工作台](docs/screenshots/workbench.png)

> 工作台：13 个方向一屏总览，331 个工具全部 ready，54 关靶场一键起停，新手学院入口常驻。

---

## 👀 30 秒看懂它是什么

**CTFkit 是一个面向 CTF 新手和参赛选手的「一站式本地工具箱」**，解决三件事：

| 你遇到的麻烦 | CTFkit 怎么解决 |
|---|---|
| 工具散落在各种网站/脚本/容器里，找不到、装不上 | **331 个纯 Python 标准库脚本**，零依赖，打开就能用，覆盖 Web / Reverse / Crypto / Misc / Pwn / AI Security / 流量 / 取证 / 内核 / 区块链 / 移动 / 云 / 自动化 13 个方向 |
| 刚接触 CTF，不知道从哪学起 | 内置 **54 关本地靶场「CTF 新手村」**（含 Reverse / Misc / Crypto / Pwn 新篇 20 关），每关有剧情 + 直白提示 + **分步题解**，还能提交 flag、记进度、推荐下一关；App 内「新手学院」6 方向全部就绪，每方向六步入门 + 工具直链 + 配套新题 |
| 命令行工具参数记不住、Windows 上不好用 | **Kotlin + Compose Multiplatform + Miuix 原生桌面 GUI**：填表就能跑脚本、文件拖进窗口、收藏常用工具、最近任务一键重跑 |

> **一句话：打开 CTFkit → 选方向 → 填参数 → 运行；想练手就起靶场照着题解过 54 关，或进「新手学院」选方向入门。**

---

## 🖼️ 界面速览

| 工具详情（331 个工具，参数表单化） | 学习模式（下一关推荐 + `/guide` 题解） |
|---|---|
| ![工具详情](docs/screenshots/tool-detail.png) | ![学习模式](docs/screenshots/learning-mode.png) |
| **设置 / 关于**：主题三选、校验 71 套 500 条、开源许可汇总 | **本地靶场**：54 关 / 53 颗 flag / 54 份分步题解 / 错题本 |
| ![关于](docs/screenshots/about.png) | 运行 `python scripts/web/lab/vuln_lab.py` 后访问 `http://127.0.0.1:8899` |

| **新手学院（v1.14.0）**：六方向全部就绪 + 六步卡 + 工具直链 | **学院六步打卡 + 底部 Toast**：已完成 2 / 6 + 进度 3 / 36 |
|---|---|
| ![新手学院](docs/screenshots/academy.png) | ![学院打卡](docs/screenshots/academy-progress.png) |

| **学院 · Crypto 六步入门（工具直链两行布局）** | **学院 · Pwn 配套练习 5 关（ret2win / Canary / fmt / ROP / ret2libc）** |
|---|---|
| ![学院 Crypto](docs/screenshots/academy-crypto.png) | ![学院 Pwn 练习](docs/screenshots/academy-pwn-arena.png) |

| **Flag 提交卡（v1.9 关卡下拉：错误提交记入错题本）** | **方向页与浅色主题** |
|---|---|
| ![方向页](docs/screenshots/directions.png) | 浅色主题见 `docs/screenshots/light.png`（暖白纸感 + 铜棕强调） |

---

## 📥 下载安装（Windows）

[![Download MSI](https://img.shields.io/badge/download-CTFkit--1.14.0.msi-2ea44f?style=flat-square)](https://github.com/axiuci25-lang/ctfkit/releases/download/v1.14.0/CTFkit-1.14.0.msi)

- 前往 [Releases](https://github.com/axiuci25-lang/ctfkit/releases) 下载 **`CTFkit-1.14.0.msi`**（约 71 MB，已内置 Java 21 运行时 + 331 个脚本 + 54 关靶场 + 23 个配方 + 内置字典，无需另装 JDK）。
- 双击安装（按用户安装到 `%LocalAppData%\Programs\CTFkit`，无需管理员权限），自动创建开始菜单与桌面快捷方式，带应用图标。
- 运行时只需系统有 **Python 3.10+**（用于执行脚本与本地靶场）；MSI 本身不附带 Python。

> 源码构建：`gradle packageMsi`（需 JDK 21 + WiX Toolset 3.14+）；详见 [docs/packaging.md](docs/packaging.md)。

## 📦 30 秒上手

**环境要求**：Windows 10/11 x64 · Python 3.10+ · JDK 21 · Gradle 9.5（只有启动 GUI 需要 JDK/Gradle，脚本本身只要有 Python）

### 1）只跑脚本（无需安装任何依赖）

```bash
python scripts/pwn/pwn_checksec.py --file ./challenge
python scripts/crypto/crypto_rsa_wiener.py --file ./rsa.txt
python scripts/web/01_sqli/orderby_probe.py --url "http://127.0.0.1:8899/vuln/get?id=1" --param id
# 全部脚本都在 scripts/manifest.json 里，统一支持 --json
```

### 2）启动本地靶场（54 关）

```bash
python scripts/web/lab/vuln_lab.py            # http://127.0.0.1:8899
python scripts/web/lab/vuln_lab.py --list     # 列出 54 关剧情与提示
python scripts/web/lab/vuln_lab.py --guide    # 离线打印分步题解
python scripts/web/lab/vuln_lab.py --next     # 按进度推荐下一关
```

浏览器打开 `http://127.0.0.1:8899`：首页是故事化「新手村地图」，`/guide` 是题解目录，`/progress` 是学习进度板。

### 3）启动桌面应用

```bash
# 需要 JDK 21（Miuix 0.9.4 要求 class 版本 65）和 Gradle 9.5
gradle run          # 启动 CTFkit 桌面应用
gradle selfTest     # Runner sidecar 自测
gradle t07Test      # manifest / 表单→CLI / RunnerClient 端到端
gradle t08Test      # runs 落盘 / 不落盘开关 / 靶场起停
```

> 应用内直接填参数运行脚本；工作台可一键起停本地靶场、提交 flag、看学习进度。

---

## 🧰 脚本库：13 个方向 331 个原创脚本

**全部纯 Python 标准库、零第三方依赖、统一 `argparse` + `--json` 输出契约。**

> **v1.14.0 次版本（minor：Web JWT 工具新增数字 PIN 枚举爆破 + HS256 重签/伪造，完整解决 XSS 偷 JWT → 弱密钥爆破 → 重签 admin 类题）**：① `--mode brute --digits 4` 自动枚举 `0000~9999`，用 `zfill` **保留前导零**（`0721` 不会变成 `721`），复用原 HMAC-SHA256 校验逻辑；② `--mode forge --secret 0721 --set role=admin --set username=admin` 修改/新增 payload 字段（`--set` 可多次传，也可逗号/换行分隔多组），对 `base64url(header).base64url(payload)` 重新 HMAC-SHA256 签名并输出完整三段式 JWT；③ `--set` 新字段在 GUI 为多行文本框，`--digits`/`--secret` 为可见输入框，`--mode` 下拉下方仍保留自定义输入框且非空优先；④ 不新增工具（331）、不新增关卡（54 关），同步 README / 工具描述 / manifest / 行为测试（72 步 / 71 套 500 条，Kotlin 19/43/21）；详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.14.0)。

> **v1.13.4 最终补丁版（patch：详情页固定描述/下一步 + 两列输入框 + 下拉自定义输入防变数 + MSI 向导）**：① 修复 MSI 快捷方式 classpath 缺 `app\lib\*` 导致安装后无窗口；② 移除 `verticalScroll` 中嵌套 `AnimatedContent` 导致的详情子项错位，改为 `key(selectedId, detailNonce)` 独立滚动容器，切工具/再点当前工具都回顶部；③ 头部固定显示标题、完整描述、动态「下一步」提示、「▶ 运行」与收藏，三栏说明后置，参数配置置顶并两列紧凑排列（`ArgField`）；④ **所有 select 下拉预设下方都带可见文字输入框**，可手输任意字符/表名/列名/引号/注释符等，非空时覆盖预设传给脚本并体现在等价命令行；⑤ `union_extract` 新增 `--column` 输入框与 `--table + --column` data 模式（也保留 `--sql` 任意子查询）；⑥ 安装包为 WiX 3.14 + WixUI_InstallDir 标准向导（可选安装目录/MIT 许可/完成页可启动）。无新增工具（331）、无新关卡（54 关），Python 测试 **72 步 / 71 套 500 条**，Kotlin 自测 19/43/21；详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.13.4)。

> **v1.13.2 补丁版（patch：verify --audit 自检门禁 + 回归不变量增强）**：① `python tools/verify.py --audit [--json]` 秒级自检，不跑测试即可校验 6 类不变量——步骤名唯一/文件存在且不重复登记、`tests/test_*.py` 全覆盖（2 个第 8 轮合并版遗留副本显式豁免并 warning）、步骤标签 `（N）` 与 AST 实际 `test_*` 数一致、总套数/条数与 `Data.kt` `LabMeta` 强一致、`scripts/` 与 `packaging/resources/scripts/` 5 对打包镜像逐字节一致；② 顺手修掉 r24 步骤标签写 10 实际 11 的旧错；③ 新增 `tests/test_r49_selfcheck_audit.py` 5 条（含反例注入：缺失文件/重复步骤/错误标签必须被 audit 抓出）；④ Python 测试升至 **72 步 / 71 套 500 条**，`LabMeta.TEST_SUITES=71 / TEST_CASES=499`，`test_r36` 步数 71→72；同步修 README 里 Kotlin 自测旧写法 41→43；无新增工具（331）、无新关卡（54 关口径不变），Kotlin 自测 19/43/21；详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.13.2)。

> **v1.13.1 补丁版（patch：旧口径 bug 修复 + GUI 动效打磨）**：① 修复工作台/关于页仍有旧硬编码——工作台 hero/学习进度环/统计条与关于页曾显示 44 关 · 43 颗 flag · 68 套 486 条，现统一收口到 `LabMeta` 常量（54 关 / 53 颗 flag / 54 份题解 / 70 套 494 条）；② 修复工作台「新手学院」入口卡文案仍写「Crypto / Pwn 下一批开放 / 规划中」——现为六方向全部就绪 + 6 个「6 步」pill + 进度 N / 36；③ 修复同一 Toast 文案连续触发时 1.9s 计时不重置（改为 `toastSeq` 驱动）；④ 动效打磨：背景暮色光晕 9s 呼吸漂移、可点击卡片/方向卡/侧栏/工具行/学院 tab 按下弹性 + 悬停反馈、打卡 ✓ 徽标弹入、学院工具直链与配套练习行悬停提亮 + 箭头轻移、Toast 底部 2dp 暖金倒计时细线 + 退场上滑；⑤ 新增 `tests/test_r47_ui_polish.py` 4 条防口径回退（禁旧文案/版本 8 处同步/LabMeta 与真实题解一致/UI 必须走常量），Python 测试升至 **71 步 / 70 套 494 条**；无新增工具（331），Kotlin 自测 19/43/21；详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.13.1)。

> **v1.13.0 次版本（Crypto/Pwn 新篇 10 关 + 六方向新手学院全部就绪）**：靶场新增 **Crypto 5 关**（凯撒位移 / 4 字节循环 XOR 已知明文 / e=3 低指数 RSA / MD5 弱口令字典 / RSA 共享素数 gcd）+ **Pwn 5 关**（纯 Python 模拟判题：ret2win 偏移 40 / Canary 前缀 oracle 逐字节爆破 / 格式化串第 7 槽 / ROP 链 pop rdi→binsh→system / ret2libc puts 泄漏算基址，覆盖栈溢出/Canary/格式化串/ROP/ret2libc）；新篇凑齐 Reverse/Misc/Crypto/Pwn 各 5 = 20 关，总口径 **54 关 / 53 颗唯一 flag / 54 份题解**；新手学院 Crypto/Pwn 转 ready 并补 6 步 + 工具直链 + 配套题，六方向全部就绪（36 步打卡总进度）；无新增工具（331），Python 测试 **70 步 / 69 套 490 条**，Kotlin 自测 19/43/21；详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.13.0)。

> **v1.12.0 次版本（学院六步打卡进度 + 骨架屏 shimmer + 底部轻提示 Toast）**：新手学院六步卡新增「标记完成 / ✓ 已完成」打卡按钮（每方向头部显示已完成 X / 6，工作台学院卡显示总进度 N / 24 步），进度持久化到 `academy_progress.json`（`-Dctfkit.academyProgress` 可覆盖，坏文件/缺失自动容错）；新增 `ShimmerBox` 骨架屏（工具清单未就绪时占位）与 `ToastBanner` 底部轻提示（打卡反馈 1.9s 自动淡出，导航切换/页面切换动效保持克制）；无新增工具（331），测试口径 69 步 / 68 套 486 条不变，Kotlin 自测 19/43/21（T07 增 `academy-progress-roundtrip`）；详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.12.0)。

> **v1.11.0 次版本（靶场新篇试点 + App 新手学院 + 动效增强）**：本地靶场新增 **Reverse 5 关 + Misc 5 关**（异或门禁 / pyc 字节码 / RC4 密码本 / 迷宫路径 / Base64 套娃；PNG 尾附 / 零宽字符 / Brainfuck / 音频摩斯 / ZIP 注释），纯 Python 生成附件、下载解题、提交校验，共 **44 关 / 43 颗 flag / 44 份题解**；App 内新增「新手学院」页（`scripts/academy/academy.json` 唯一源头，二级菜单 总览/Web/Reverse/Misc/Crypto/Pwn，就绪方向 6 步 + 工具直链 + 配套练习，Crypto/Pwn 标规划中），工作台入口卡同步替换旧 Web 六步；动效增强（按钮按压回弹、工具详情切换淡入上滑、导航指示点弹入、学院方向切换）；无新增工具（331），测试 **68 套 486 条**；详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.11.0)。

> **v1.10.2 补丁版（前端重做：Apple 式克制 + SamePursuit 暮色暖光）**：全局外壳、工作台、方向页、工具库/工具详情、设置页全部换新——暮色深蓝底 + 暖米色文字 + 琥珀金强调 + 鼠尾草绿辅助（参考 samepursuit.top），无衬线大标题与细描边玻璃卡片（参考 Apple 的留白与层级）；动效为 180–300ms 淡入/上浮/颜色过渡；浅色主题同步为暖白纸感 + 铜棕强调。无新增工具、无测试计数变化；详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.10.2)。

> **v1.10.1 补丁版（GUI 表单默认值 + 大输出/IO 打磨）**：修工具表单忽略 manifest 的 check/select 默认值（如 hex_patch「只看不改」、strings_scan UTF-16、mem_scan -s 等默认项现在正确预选，重置参数也恢复默认）；工具输出超 300 行只显示尾部（复制仍完整）；巡检历史/最近任务/最近工具扫描移到 IO 线程；窗口最小尺寸 960×640 防布局挤压；详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.10.1)。

> **v1.10.0 次版本（automation 脚本库 +10）**：新增子类「运维 · 自愈」`14_automation_ops`（环境体检 / 磁盘空间体检 / 重复文件 / 备份校验 / 安全解压 zip / 目录 SHA-256 快照 / TCP 端口探测）+ 文件批处理 2 个（日志轮转 / 批量文本替换）+ 报告 1 个（JSONL 筛选聚合）；纯标准库、默认干跑保护，详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.10.0)。

> **v1.9.2 补丁版（GUI 体验打磨）**：修 Flag 提交状态图标重复、下一关推荐阻塞界面/写死端口、设置页 Python 探测卡界面、等价命令行不随参数刷新、搜索清空跳回旧工具、清空记录误触等；详见 [Releases](https://github.com/axiuci25-lang/ctfkit/releases/tag/v1.9.2)。

> **内置字典（v1.9.1）**：`scripts/dicts/passwords.txt`（700 条弱口令）与 `scripts/dicts/dirs.txt`（647 条目录/备份/API 路径）随仓库与安装包一起分发。`hash_id` / `hash_crack` / `dir_scan` / `dir_bust` 不传 `--wordlist/--file/--words` 时自动启用内置字典；自定义词表优先；`--no-builtin` 可关闭。

| 方向 | 数量 | 能做什么（举例） |
|---|---:|---|
| 🌐 **Web** | 48 | SQL 注入探测（ORDER BY / UNION / 布尔盲注 / 时间盲注）、JWT 攻击（解析 / alg=none / 字典与数字 PIN 爆破 / HS256 重签伪造）、PHP 反序列化、CORS / GraphQL / Host 头 / 参数污染、信息收集与报告 |
| 🔍 **Reverse** | 49 | PE/ELF 解析、字符串与熵、去壳/反调试识别、Python `.pyc` / Java class / WASM / Mach-O / DEX / APK 分析、符号还原、二进制 diff |
| 🔐 **Crypto** | 20 | 编码与古典密码、RSA（Wiener / Hastad / 共享素数）、AES-CBC 翻转、XOR 密钥流重用、LCG / MT19937 预测、SHA-256 长度扩展、哈希爆破 |
| 🎭 **Misc** | 20 | 文件头/尾附检测、PNG/BMP/GIF 隐写、MP3/MP4 元数据、空白/零宽隐写、Brainfuck / 摩斯、二进制 hex 搜索 |
| 💥 **Pwn** | 20 | checksec / cyclic / 栈溢出偏移、格式化串、ROP 链规划、GOT 劫持、libc 指纹、栈迁移、SROP / ret2csu / ret2dlresolve、canary 爆破计划 |
| 🤖 **AI Security** | 20 | 提示注入 / 越狱模式库、系统提示词提取规划、间接注入扫描、PII 脱敏、Agent 权限矩阵、RAG 分块审计、模型哈希清单与漂移对比、提示词模板体检 |
| 📡 **流量分析** | 20 | PCAP 总览/拆分、TCP 流重组、HTTP 对象提取与重放、DNS/ICMP/FTP/TLS 解析、文件还原、扫描/信标检测、密钥泄露扫描 |
| 🕵️ **取证** | 20 | 归档体检、文件雕刻、浏览器历史、注册表 / LNK / 回收站 / USB 痕迹、文档元数据、日志分析、SQLite、git 恢复、时间线 |
| ⚙️ **内核** | 20 | 模块/ELF 节区/BuildID 信息、保护检查、利用规划、seccomp 与系统调用号、符号与地址计算、gadget 扫描、ioctl 解码、内核 ROP / 提权路线 |
| ⛓️ **区块链** | 16 | Keccak / RLP / ABI 编解码、地址与 ECDSA（nonce 重用）、BIP39/32、交易/字节码/事件解析、存储布局、Merkle、CREATE/CREATE2 |
| 📱 **移动端** | 16 | AndroidManifest / APK 结构 / 签名方案、DEX 字符串与类名、smali 敏感 API、加固特征、so/Frida 模板、IPA / plist、adb backup、深链、logcat、SharedPreferences |
| ☁️ **云安全** | 12 | 云凭证泄露扫描、S3/OSS 桶与策略审计、元数据 SSRF、Terraform 审计、IAM 信任策略、K8s RBAC / Pod / NetworkPolicy、Docker 镜像、CI 密钥扫描 |
| 🤹 **自动化** | 50 | 流水线编排、批处理、HTTP 批量、桌面 RPA、报告对比、定时巡检（URL 指纹 / diff / 告警 / 趋势 / 定时任务）、学习计划 / 进度打卡 / 题解导出 / 抽认卡、**运维·自愈**（环境体检 / 磁盘体检 / 重复文件 / 备份校验 / 安全解压 / 目录快照 / 端口探测 / 日志轮转 / 批量替换 / JSONL 报告） |
| **合计** | **331** | 另有 **23 个「一键做题」配方**（`recipes/`），按 JSON 串起多个工具自动跑完一条分析链 |

### 脚本来源说明

| 来源 | 数量 | 说明 |
|---|---:|---|
| CTFkit 内置原创 | 254 | 作者 axiuci 原创，纯标准库 |
| `sqli-kit`（axiuci 原创） | 38 | Web/SQL 注入系列，已迁入 `scripts/web/` 并去掉 GUI |
| `reverse-kit`（axiuci 原创） | 39 | Reverse 系列，已迁入 `scripts/reverse/` 并去掉 GUI |

每条工具的来源、作者、许可都在 `scripts/manifest.json` 的 `kit` 字段与应用「设置 → 关于 → LICENSES」中注明；统一 **MITNC-1.0（MIT + NO CLAUDE）** 许可（见 [LICENSE](LICENSE)）—— MIT 风格条款，但明确排除 Anthropic, PBC 及其关联方。

---

## 🏫 本地靶场：54 关新手村

- **54 个关卡**分 9 类：SQL 注入 6 / 注入与绕过 8 / 信息泄露 7 / 编码与弱口令 6 / 逻辑与权限 7，以及新篇 **Reverse 5 / Misc 5 / Crypto 5 / Pwn 5**（`/challenge/<id>`，纯 Python 附件与判题；Pwn 用纯 Python 模拟栈帧、Canary、格式化串、ROP 与 ret2libc）；难度分 入门 / 简单 / 进阶。
- 每关都有 **有趣剧情 + 直白提示**，首页是故事化新手村地图；旧 14 个 `/vuln/*` 经典注入靶位全部保留并升级为 **两阶段 Boss 彩蛋**（共 53 颗 flag，其中新篇 20 颗）。
- **学习模式**：`/guide` 提供 54 份分步题解（知识点 → 步骤 → 命令 → 答案 → 常见坑），目录页不泄露答案；`/guide/<id>?format=json` 机读；`--guide` 离线打印。
- **新手学院（App 内页）**：唯一数据源 `scripts/academy/academy.json`，二级菜单 `总览 / Web / Reverse / Misc / Crypto / Pwn`；6 个方向全部就绪、各 6 步入门（正文 + 常见坑 + 工具直链跳转工具库 + 配套靶场新题，Crypto/Pwn 于 v1.13.0 转正）；打开安装包或源码运行均可离线使用。
- **进度系统**：`POST /api/submit` 提交 flag 自动计入进度；`--progress-file` 原子落盘，重启不丢；`/progress` 进度板；`GET /api/next` 按难度自动推荐下一关（跳过已完成）+ 前 3 候选。
- **错题本**（v1.9）：`/mistakes` 页面 + `/api/mistakes` JSON + `/progress` 下方「卡关排行 Top 5」；错误提交（带 `challenge_id` 记该关，不带记「未归因」）与打开题解页（同关 5 分钟冷却，`?format=json` 不计）**同权计分 `score = wrong + guide_views`**；`--mistakes-file` 原子持久化；清空进度同步清空错题本，另支持 `POST /api/mistakes/reset` 只清错题本。
- 靶场不涉及任何真实系统，只在本机 `127.0.0.1:8899` 运行，专为教学与练习设计。

---

## ✅ 质量保证

```bash
python tools/verify.py --audit          # <1 秒自检门禁：登记表/文件存在/覆盖/标签条数/LabMeta 计数/打包镜像同步
python tools/verify.py --tier smoke    # 约 2 秒：全脚本语法编译 + manifest 契约
python tools/verify.py --tier fast     # 静态集 + 按历史耗时自适应补齐（预算 90 秒）
python tools/verify.py                 # 默认 full：71 套 500 条 Python 断言（72 步）+ 可选 Kotlin
python tools/verify.py --kotlin        # 额外跑 3 个 Gradle 自测（19 + 43 + 21 条）
python tools/verify.py --timings       # 查看每步历史耗时表
python tools/verify.py --since-git --tier fast   # 按 git 改动自动带上对应测试
```

- **Python 侧 71 套 500 条**测试（纯标准库），另有 `verify --audit` 秒级自检（步骤登记/覆盖/标签条数/LabMeta 计数/打包镜像 6 类不变量，可用 `--json` 机读）：manifest 契约、各方向工具行为、属性/模糊测试、隐式不变量、猴子乱参 0 Traceback、靶场 54 关（含新篇 20 关只用附件端到端解题，覆盖 Crypto 数学攻击与 Pwn 模拟判题）、题解、进度持久化、下一关推荐、错题本（归属/冷却/同权排序/持久化/清空）、内置字典（哈希识别/爆破 + 目录探测默认字典/自定义优先/--no-builtin）、校验分层、新手学院数据源契约。
- **Kotlin 侧 3 个 Gradle 自测**：`selfTest` 19 条、`t07Test` 43 条、`t08Test` 21 条。
- **校验分层**：`smoke`（2 秒）/ `fast`（≤90 秒自适应）/ `full`（默认全量）；fast 是 full 的严格子集，同一步跨档位命令完全一致——防止「fast 绿、full 红」的假阴性。
- 设计文档见 [`docs/design_test_layering.md`](docs/design_test_layering.md)。

---

## 🗂️ 项目结构

```text
ctfkit/
├── src/main/kotlin/ctfkit/     # Compose Multiplatform + Miuix 桌面应用（App / Pages / Data / FlagStore / Runner ...）
├── scripts/                    # 331 个原创脚本（13 个方向）+ 本地靶场
│   ├── dicts/                  # 内置字典：passwords.txt（700 弱口令）+ dirs.txt（647 目录词）
│   ├── academy/academy.json    # 新手学院唯一数据源（6 方向 × 六步 + 配套新题）
│   ├── web/lab/vuln_lab.py     # 54 关本地靶场（含 /challenge/<id>、/lab/file、/guide 题解、/api/submit、/api/next、/progress）
│   ├── web/lab/_arena.py       # 新篇 Reverse/Misc/Crypto/Pwn 各 5 关的附件生成与挑战页面（内部模块）
│   ├── manifest.json           # 统一清单：工具 id / 参数 / 来源 / 分组 / 风险
│   └── web/ reverse/ crypto/ misc/ pwn/ ai_security/ traffic/ forensics/ kernel/ blockchain/ mobile/ cloud/ automation/
├── recipes/                    # 23 个「一键做题」JSON 配方
├── tests/                      # 71 套 Python 测试（500 条）
├── tools/                      # build_manifest.py · verify.py（含 --audit 自检）· monkey_cli.py · compile_check.py · 图标生成
├── docs/                       # 学习模式、靶场 QA、清单、校验分层设计、截图、CHANGELOG
├── build.gradle.kts / settings.gradle.kts / gradle.properties
└── LICENSE                     # MITNC-1.0
```

---

## 📚 文档导航

| 文档 | 内容 |
|---|---|
| [`docs/study_mode.md`](docs/study_mode.md) | 靶场学习模式：54 份题解、Flag 提交、进度同步与持久化、下一关推荐、错题本 |
| [`docs/packaging.md`](docs/packaging.md) | Windows MSI 打包说明：jpackage / WiX、内置资源与运行时脚本定位 |
| [`docs/manifest.md`](docs/manifest.md) | 331 工具清单结构、逐轮演进记录与校验数字 |
| [`docs/script_inventory_r32.md`](docs/script_inventory_r32.md) | 全量工具清单与方向缺口分析 |
| [`docs/design_test_layering.md`](docs/design_test_layering.md) | 校验分层 smoke / fast / full 三档设计（含 --since-git） |
| [`docs/qa_review_r30.md`](docs/qa_review_r30.md) | QA 工程师（网安大一新生视角）对靶场文案与题解的纠错评审 |
| [`docs/CHANGELOG.md`](docs/CHANGELOG.md) | 第 1–38 轮完整迭代记录（旧版 README 全文） |

---

## 📄 License

[MITNC-1.0（MIT + NO CLAUDE）](LICENSE) © 2026 axiuci · 作者：axiuci · 应用包名 `com.better.ctfkit`

- MIT 风格：可自由使用、修改、分发、再许可和/或销售（需保留版权与许可声明，衍生作品同样受 NO CLAUDE 条款约束）
- **明确排除 Anthropic, PBC 及其关联方**（含 Claude、Claude Code、ClaudeBot 等抓取 / 训练 / 评估管线与内部研究模型），不授予其任何权利

> 本项目仅用于 CTF 学习、教学与授权测试；请勿用于未授权的真实目标。