# Windows MSI 打包说明（v1.10.2）

## 产物

`CTFkit-1.10.2.msi`（约 70 MB）：按用户安装到 `%LocalAppData%\Programs\CTFkit`，包含：

- `runtime/`：jlink 裁剪的 Java 21 Windows 运行时（无需另装 JDK）
- `app/ctfkit.jar` + `app/lib/*.jar`（Compose Desktop / Miuix / Windows skiko）
- `resources/scripts/`（331 个工具 + `manifest.json` + 34 关本地靶场 + 题解 + `dicts/` 内置字典 + `_dicts.py` + `_ops_common.py`）
- `resources/recipes/`（23 个一键配方）
- 开始菜单 + 桌面快捷方式（目标 `runtime\bin\javaw.exe`，传入 `-Dcompose.application.resources.dir` 与 `-Dctfkit.scripts`，工作目录为安装目录）

## 源码构建（Windows 推荐）

1. 安装 JDK 21 与 [WiX Toolset 3.14](https://github.com/wixtoolset/wix3/releases/tag/wix3141rtm)，把 WiX `bin` 加入 PATH。
2. 确保 `packaging/resources/` 存在（已随仓库提交；`scripts/` 与 `recipes/` 的副本，运行态 JSON 与 `__pycache__` 已剔除；**修改脚本或 dictionary 后要同步到这里**）。
3. 执行：

```bat
gradle packageMsi
```

产物位于 `build/compose/binaries/main/msi/CTFkit-1.10.2.msi`。

`build.gradle.kts` 的 `compose.desktop.application.nativeDistributions` 已配置：`packageName=CTFkit`、`packageVersion=1.10.2`、`perUserInstall=true`、`iconFile=src/main/resources/ctfkit.ico`、`appResourcesRootDir=packaging/resources`。

## 运行时如何找到脚本

`App.kt` 的 `resolveScriptsDir()` 依次尝试：

1. `-Dctfkit.scripts=...`
2. `System.getProperty("compose.application.resources.dir")` 下的 `scripts/`
3. `./scripts`
4. `$PWD/scripts`

快捷方式已传入前两项，所以安装后从任意工作目录启动都能加载工具、靶场与内置字典。

## v1.9.1 说明

- 新增 `scripts/dicts/passwords.txt`（700 条弱口令）与 `scripts/dicts/dirs.txt`（647 条目录/路径），以及内部加载器 `scripts/_dicts.py`。
- `hash_id.py` / `hash_crack.py` / `dir_scan.py` / `dir_bust.py` 默认自动使用内置字典，支持 `--no-builtin`；安装包必须同步这四个脚本 + `_dicts.py` + `dicts/` 目录。
- MSI 内所有字符串保持 ASCII（wixl 0.100/0.101 对非 ASCII 会崩溃），4 个中文文档文件名在打包副本中映射为 ASCII 文件名。
- 校验（v1.9.1 实测）：`msiinfo` 检查 622 文件 / 98 组件 / 105 目录 / 2 快捷方式 / 1 图标，外键无悬挂；`msiextract` RC=0 解出全部 622 个文件，布局为 `app/`、`runtime/`、`resources/`；解出的 `resources/scripts/manifest.json` 为 v1.9.1 / 321 工具，`dicts/` 含 passwords.txt 700 条 + dirs.txt 647 条。

## v1.9.2 说明（补丁版）

- 补丁内容为 GUI 体验打磨 + 修 bug（无新工具、字典与测试计数不变：321 工具、67 步 / 66 套 471 条、Kotlin 19/41/21）；Release 文案需明确注明「补丁版 / GUI 打磨 / 修 bug」。
- 打包内容与 v1.9.1 同为 622 文件，仅 `ctfkit.jar`、`resources/scripts/manifest.json` 与版本元数据更新（`ProductVersion=1.9.2`）。
- 校验口径同 v1.9.1：`msiinfo` 外键无悬挂，`msiextract` 完整解出 622 文件。
- v1.9.2 实测：622 文件 / 98 组件 / 2 快捷方式 / 1 图标，`ProductVersion=1.9.2`，`msiextract` 622 文件；`CTFkit-1.9.2.msi` 70,436,352 字节，SHA-256 `32f25add17b25510b9abff3e9e35d07234e22c7e2683dd64c1e7a71ba35bed67`；Release 已注明「补丁版（patch）：GUI 体验打磨 + 修 bug」。

## v1.10.0 说明（次版本 minor）

- 新增 10 个 automation 脚本（新子类 `14_automation_ops` 运维·自愈 7 个 + 文件批处理 2 + 报告 1）与 `_ops_common.py`；工具 321→331、automation 40→50；测试 67 步 / 67 套 482 条。
- 同步 `packaging/resources/scripts/` 的新脚本、`_ops_common.py` 与 `manifest.json`；安装包文件数 622→633（新增 10 个脚本 + `_ops_common.py`，manifest 替换），版本号 `ProductVersion=1.10.0`。
- v1.10.0 实测：633 文件 / 98 组件 / 2 快捷方式 / 1 图标，`ProductVersion=1.10.0`，`msiextract` 633 文件；manifest v1.10.0 / 331 工具 / automation 50，11 个新文件与字典 700+647 齐全；`CTFkit-1.10.0.msi` 70,454,784 字节，SHA-256 `d234b7dbc1f59a9fc666c708ffed69eaea380c58b477fff9422e9004ea592552`；Release 注明次版本（minor）。

## v1.10.1 说明（补丁版 patch）

- 补丁内容为 GUI 表单默认值修复 + 大输出/IO 打磨（无新工具、无测试计数变化：331 工具、68 步 / 67 套 482 条、Kotlin 19/41/21）；Release 文案需明确注明「补丁版（patch）：GUI 修 bug + 体验打磨」。
- 打包内容与 v1.10.0 同为 633 文件，仅 `ctfkit.jar`、`resources/scripts/manifest.json` 与版本元数据更新（`ProductVersion=1.10.1`）。
- v1.10.1 实测：633 文件 / 98 组件 / 2 快捷方式 / 1 图标，`ProductVersion=1.10.1`，`msiextract` 633 文件；manifest v1.10.1 / 331 工具 / automation 50；`CTFkit-1.10.1.msi` 70,467,584 字节，SHA-256 `0e7278b1db218b81c4b444dd9f07a630b1ad9c9a164bdcf210e03886b5fb4804`；Release 注明补丁版（patch）。

## v1.10.2 说明（补丁版 patch）

- 补丁内容为前端界面重做（Apple 式克制留白 + SamePursuit 暮色暖光配色，无衬线字体；全局外壳/工作台/方向页/工具库与详情/设置页统一；浅色主题同步暖白纸感）+ 版本号 1.10.1→1.10.2；无新工具、无测试计数变化（331 工具、68 步 / 67 套 482 条、Kotlin 19/41/21）。
- 打包内容与 v1.10.1 同为 633 文件，仅 `ctfkit.jar`、`resources/scripts/manifest.json` 与版本元数据更新（`ProductVersion=1.10.2`）；Release 文案需注明「补丁版（patch）：前端界面整体重做 + 浅色主题同步」。
- v1.10.2 实测：633 文件 / 98 组件 / 2 快捷方式 / 1 图标，`ProductVersion=1.10.2`，`msiextract` 633 文件；manifest v1.10.2 / 331 工具 / automation 50；`CTFkit-1.10.2.msi` 70,579,712 字节，SHA-256 `15c487c4b24eeea0cbcfe7ee937e8ad294cd2ef89d04c05f16e368862a0ff393`；Release 注明补丁版（patch）。

## v1.11.0 说明（次版本 minor）

- 次版本内容：靶场新篇试点 10 关（Reverse 5 + Misc 5，纯 Python 附件/判题，34→44 关 / 43 颗 flag / 44 份题解）+ App 内「新手学院」页（唯一数据源 `scripts/academy/academy.json`，二级菜单 总览/Web/Reverse/Misc/Crypto/Pwn，就绪方向六步 + 工具直链 + 配套练习 5 关；Crypto/Pwn 规划中）+ 动效增强（按钮按压回弹 / 工具详情切换 / 导航指示点弹入 / 学院方向切换）；无新增工具（331 工具 / 13 方向 / 23 配方 / automation 50）；测试 **69 步 / 68 套 486 条**（Kotlin 自测 19/42/21）。
- 同步 `packaging/resources/scripts/` 新增 `academy/academy.json` + `web/lab/_arena.py`，更新 `web/lab/vuln_lab.py`、`_lab_guides.py` 与 manifest；`make_msi_wxs.py` 版本 1.10.2→1.11.0（Product Id uuid5 `ctfkit:product:1.11.0`、ARPCOMMENTS 331 tools, 44-level lab, 44 guides）；安装包文件数 633→635。
- v1.11.0 实测：635 文件 / 101 组件 / 2 快捷方式 / 1 图标，`ProductVersion=1.11.0`，`msiextract` 635 文件，解出 manifest v1.11.0 / 331 工具；`CTFkit-1.11.0.msi` 70,658,560 字节，SHA-256 `ec4e36242ec008bfecaf685c11246283471f29789c3208e14289d927a8e50e06`；Release 名称「CTFkit v1.11.0（次版本：靶场新篇 Reverse/Misc 10 关 + App 新手学院 + 动效增强）」并注明次版本（minor）；release id 488843816，asset id 904749039，下载 range 206。

## v1.12.0 说明（次版本 minor）

- 次版本内容：新手学院六步打卡进度（`academy_progress.json` 持久化、节点完成按钮/方向已完成 X/6/工作台学院卡 N/24、缺文件/坏 JSON 容错）+ `ShimmerBox` 骨架屏（工具清单未就绪时 5 行占位）+ `ToastBanner` 底部轻提示（打卡反馈 1.9s 自动淡出）；无新增工具（331 工具 / 13 方向 / 23 配方 / automation 50）；Python 测试口径保持 **69 步 / 68 套 486 条**，Kotlin 自测 **19/43/21**（T07 增 `academy-progress-roundtrip`）。
- 同步 `packaging/resources/scripts/manifest.json`（版本 1.12.0）；`make_msi_wxs.py` 版本 1.11.0→1.12.0（Product Id uuid5 `ctfkit:product:1.12.0`）；安装包文件数保持 635。
- v1.12.0 实测：635 文件 / 101 组件 / 2 快捷方式 / 1 图标，`ProductVersion=1.12.0`，`msiextract` 635 文件，解出 manifest v1.12.0 / 331 工具；`CTFkit-1.12.0.msi` 70,677,504 字节，SHA-256 `b592231f1ec4324e6911188138f50d138b5f04592a4035fe26ef2b3984c6711d`；Release 名称「CTFkit v1.12.0（次版本：学院六步打卡进度 + 骨架屏 shimmer + 底部轻提示 Toast）」并注明次版本（minor）；release id 488852380，asset id 904793673，下载 range 206。


## v1.13.0 说明（次版本 minor）

- 次版本内容：靶场新篇再补 **Crypto 5 关 + Pwn 5 关**（纯 Python 附件/判题；Pwn 覆盖栈溢出 ret2win / Canary 前缀 oracle / 格式化串偏移 / ROP 链 / ret2libc 泄漏），新篇凑齐 Reverse/Misc/Crypto/Pwn 各 5 = 20 关，总口径 **54 关 / 53 颗唯一 flag / 54 份题解**（Web 34 + 四新篇各 5；难度 入门 22 / 简单 20 / 进阶 12）；App 内「新手学院」Crypto/Pwn 由规划中转 ready 并各补 6 步 + 工具直链 + 配套新题，六方向全部就绪（36 步打卡总进度）；无新增工具（331 工具 / 13 方向 / 23 配方 / automation 50）；Python 测试 **70 步 / 69 套 490 条**（新增 `test_r46_arena_crypto_pwn.py` 4 条），Kotlin 自测 **19/43/21**（T07 `academy-source-6dirs-20arena` 更新）。
- 同步 `packaging/resources/scripts/` 更新 `web/lab/_arena.py`（20 关）、`vuln_lab.py`（54 关 + Crypto/Pwn 故事）、`_lab_guides.py`（54 题解 / 53 flag）、`academy/academy.json`（6 方向全 ready + arena 20）与 manifest（版本 1.13.0）；`make_msi_wxs.py` 版本 1.12.0→1.13.0（Product Id uuid5 `ctfkit:product:1.13.0`、ARPCOMMENTS「CTFkit - 331 tools, 54-level lab, 54 guides」）；安装包文件数保持 635。
- v1.13.0 实测：635 文件 / 101 组件 / 2 快捷方式 / 1 图标，`ProductVersion=1.13.0`，`msiextract` 635 文件，解出 manifest v1.13.0 / 331 工具、academy 6 方向均 ready / arena 20；`CTFkit-1.13.0.msi` 70,690,304 字节，SHA-256 `63c8063730fc0bb7d286bfd40c66fd7b73880c7b4db49869ab12099774f4bced`；Release 名称「CTFkit v1.13.0（次版本：Crypto/Pwn 新篇 10 关 + 六方向新手学院全部就绪）」并注明次版本（minor）；release id 488865625，asset id 904858424，下载 range 206。


## v1.13.1 说明（补丁版 patch）

- 补丁内容（无新增工具 / 无需新增关卡：331 工具 / 13 方向 / 54 关 / 53 颗唯一 flag / 54 份题解 / 23 配方 / automation 50）：
  - **修 bug**：① 工作台 hero 副标题、启动靶场提示、Flag 学习进度环（`/ 43f`、`/43`）、统计条（`靶场关卡 44`、`43 FLAGS`、`OF 43`）与关于页（`44 关靶场`、`44 关 · 43 颗 flag ｜ 44 份题解 ｜ 68 套 486 条`）仍硬编码旧口径 → 统一收口到 `Data.kt` 新增的 `LabMeta`（LEVELS=54 / FLAGS=53 / GUIDES=54 / TEST_SUITES=70 / TEST_CASES=494 / ACADEMY_TOTAL=36），工作台与关于页全部改为引用常量；② 工作台「新手学院」入口卡仍写 `Crypto / Pwn 下一批开放`、`规划中` pill、默认 `academyTotal=24` → 改为六方向全部就绪 + 6 个「6 步」pill + 进度 N / 36；学院数据异常占位文案去掉「四个方向 / 下一批补齐」；③ Toast 同一文案连续触发时 1.9s 计时不重置 → `toastSeq` 序号驱动并加退场上滑。
  - **GUI 动效/细节打磨**：背景暮色光晕 9s 呼吸漂移（幅度 <3% 屏宽）；`TechCard` / 工作台方向卡 / 侧栏导航 / 工具列表行按下弹性压缩 + 悬停过渡（侧栏悬停右移 2dp、工具行悬停指示条渐显）；学院二级 tab 悬停描边过渡 + 按下回弹 + 选中圆点弹入；六步卡打卡徽标颜色过渡 + ✓ 弹性放大，打卡按钮独立 `AcademyDoneToggle` 悬停/按压反馈；右栏工具直链 `AcademyToolLink` 两行布局（名称与 id 分开，修长 id 把中文名挤成「R…」）+ 悬停提亮描边；配套练习行 `AcademyArenaRow` 悬停提亮描边 + 箭头轻移；`ToastBanner` 底部 2dp 暖金渐变倒计时细线。
- 测试与版本：新增 `tests/test_r47_ui_polish.py`（4 条：Kotlin UI 禁旧口径文案、8 处版本落点同步、`LabMeta` 与 `_lab_guides` 真实数量一致、UI 必须引用 `LabMeta` 常量）；`verify.py` 登记 r47 → **71 步 / 70 套 494 条**，`test_r36` 步数 70→71；版本 1.13.0→**1.13.1**（`build.gradle.kts`、`tools/build_manifest.py`、`scripts/manifest.json`、`packaging/resources/scripts/manifest.json`、`Data.kt` fallback、`App.kt` 侧栏、`Pages.kt` 关于、`T07SelfTest`、`test_manifest`/`test_r31_study_tools`/`test_r35_pwn_tools`/`test_r42_automation_ops`）。
- v1.13.1 实测：635 文件 / 101 组件 / 2 快捷方式 / 1 图标，`ProductVersion=1.13.1`，`msiextract` 635 文件，解出 manifest v1.13.1 / 331 工具，内置 `app/ctfkit.jar` 690,150 字节；`CTFkit-1.13.1.msi` 70,703,616 字节，SHA-256 `a56343749c1f56192f554bf22196f4cd832e057067c38b417198d7ee570afec3`；Release 名称「CTFkit v1.13.1（补丁版 patch：旧口径 bug 修复 + GUI 动效打磨）」并注明「版本类型：补丁版（patch）」；release id 488886223，asset id 904969019，下载 range 206。


## v1.13.2 说明（补丁版 patch）

- 补丁内容（无新增工具 / 无新关卡：331 工具 / 13 方向 / 54 关 / 53 颗唯一 flag / 54 份题解 / 23 配方 / automation 50）：
  - **自动化自检门禁 `tools/verify.py --audit [--json]`**：不跑测试，秒级校验 6 类仓库不变量——① 步骤名唯一、文件存在且不重复登记；② `tests/test_*.py` 全覆盖（2 个第 8 轮合并版遗留副本 `test_extra_tools.py` / `test_round8.py` 显式豁免并 warning）；③ 每个步骤标签 `（N）` 等于 AST 统计的 `test_*` 函数数；④ 总套数/条数与 `Data.kt` `LabMeta` 常量强一致；⑤ `scripts/` 与 `packaging/resources/scripts/` 的 5 对镜像（manifest / academy / `_arena.py` / `_lab_guides.py` / `vuln_lab.py`）逐字节一致；⑥ `--json` 输出机读报告，退出码 0/1。
  - **修错**：r24 步骤标签写 `（10）` 实际 11 条测试 → 改 `（11）`；README Kotlin 自测旧写法 `19 + 41 + 21` → `19 + 43 + 21`。
  - **回归安全网**：新增 `tests/test_r49_selfcheck_audit.py`（5 条：CLI clean、登记表结构、标签与 LabMeta 真实计数、5 对打包镜像逐字节一致、反例注入缺失文件/重复步骤/错误标签必须被 audit 抓出）；`verify.py` 登记 r49（default 档）→ **72 步 / 71 套 500 条**；`LabMeta.TEST_SUITES` 70→71、`TEST_CASES` 494→499；`test_r36` 步数 71→72；版本 1.13.1→**1.13.2**（`build.gradle.kts`、`tools/build_manifest.py`、重建 manifest + packaging manifest、`Data.kt` fallback、`App.kt` 侧栏、`Pages.kt` 关于、`T07SelfTest`、`test_manifest`/`test_r31_study_tools`/`test_r35_pwn_tools`/`test_r42_automation_ops`/`test_r47_ui_polish`）。
- v1.13.2 实测：635 文件 / 101 组件 / 2 快捷方式 / 1 图标，`ProductVersion=1.13.2`，`msiextract` 635 文件，解出 manifest v1.13.2 / 331 工具，内置 `app/ctfkit.jar` 690,150 字节；`CTFkit-1.13.2.msi` 70,703,616 字节，SHA-256 `093e98adcfcd7aac9755acd96e0822478ffc4b2ad3ed4094ba19a26db4ab6387`；Release 名称「CTFkit v1.13.2（补丁版 patch：verify --audit 自检门禁 + 回归不变量增强）」并注明「版本类型：补丁版（patch）」；release id 488978051，asset id 905437313，下载 range 206。


## v1.13.3 说明（补丁版 patch）

- 补丁内容：修复安装包快捷方式启动参数 classpath 只写 `[INSTALLFOLDER]app\*` 导致安装后双击无窗口、stderr 报 `NoClassDefFoundError: kotlin/jvm/functions/Function3`（依赖 jar 实际在 `app\lib\*`）；`make_msi_wxs.py` 改为 `-cp "[INSTALLFOLDER]app\ctfkit.jar;[INSTALLFOLDER]app\lib\*"`，桌面/开始菜单快捷方式同步修正。
- 无新增工具 / 无新关卡：331 工具 / 13 方向 / 54 关 / 53 颗唯一 flag / 54 份题解 / 23 配方；Python 测试口径保持 **72 步 / 71 套 500 条**，Kotlin 自测 **19/43/21**；版本号 1.13.2→**1.13.3** 仅用于区分修复后的安装包。
- v1.13.3 实测：`final_b.wxs` 确认 Shortcut Arguments 含 `app\ctfkit.jar;[INSTALLFOLDER]app\lib\*`；`CTFkit-1.13.3.msi` 文件数 635 / ProductVersion 1.13.3；Release 标题注明「补丁版 patch：修复 MSI 快捷方式 classpath」。

- 安装体验补全（不迭代版本号，仍为 v1.13.3）：用 WiX Toolset 3.14 + `WixUI_InstallDir` 重做安装包——Welcome / License(MIT) / InstallDir（可浏览修改安装目录，默认 `%LOCALAPPDATA%\Programs\CTFkit`）/ VerifyReady / Progress / Finish（可选 Launch CTFkit）标准向导；桌面 + 开始菜单快捷方式 classpath 为 `[INSTALLFOLDER]app\ctfkit.jar;[INSTALLFOLDER]app\lib\*`；635 文件、ProductVersion 1.13.3、ProductCode/UpgradeCode 与旧版一致支持覆盖升级；新资产 70,155,250 字节 SHA-256 `d1c34afd2d807e4f37e9d3cd9d6b5b197588f3dea68aa0744cf55b08cd02c569`（release id 489003870，asset id 905631030）。

## v1.13.4 说明（补丁版 patch）

- 修复：工具库详情区 `Column(verticalScroll(rememberScrollState()))` 滚动状态跨工具复用，切换工具后仍停在旧滚动位置（看到「等价命令行/输出」，标题、描述、参数与运行按钮滚出视野）。新增 `val detailScroll = rememberScrollState()` + `LaunchedEffect(selectedId) { detailScroll.scrollTo(0) }`，切换选中工具自动回到顶部。
- 安装包继续使用 WiX 3.14 + WixUI_InstallDir 标准向导（Welcome / License(MIT) / InstallDir 可选目录 / VerifyReady / Progress / Finish，可勾选 Launch CTFkit）；桌面/开始菜单快捷方式 classpath 为 `app\ctfkit.jar;app\lib\*`。
- 口径不变：331 工具 / 13 方向 / 54 关 / 53 颗 flag / 54 份题解；Python 72 步 / 71 套 500 条，Kotlin 19/43/21；版本 1.13.3→1.13.4（补丁版）。

## v1.13.5 说明（补丁版 patch）

- 真正修复「描述没有 / 运行按钮不见」：根因是 `AnimatedContent` 包着 `ToolDetail` 再放进 `verticalScroll` 的 `Column`（Compose Desktop 无限高度约束 + 动画容器导致详情错位，只露出等价命令行）；现改为 `key(selectedId)` 独立滚动容器，切换工具自动回到顶部，并把「▶ 运行」主按钮固定到详情标题区（底部按钮保留，逻辑复用 `startRun`）。
- 版本 1.13.4→1.13.5（补丁版）；口径不变：331 工具 / 54 关；Python 72 步 / 71 套 500 条；Kotlin 19/43/21。

## v1.13.6 说明（补丁版 patch）

- 用户反馈「描述也没有 / 之后该怎么做」：ToolDetail 改为固定头部（标题+描述+动态下一步+▶ 运行/收藏）+ 下方独立滚动正文（参数输入框/等价命令行/输出），滚动到输出时描述和运行按钮仍固定可见，输入区同屏可用。
- 新增 `nextStepHint`：SQL 注入链（orderby_probe → union_probe → union_extract tables/columns/values）按当前 `--what` 动态给出下一步，tool page 固定头部展示；版本 1.13.5→1.13.6；口径不变 331 工具 / 54 关 / 72 步 71 套 500 条。

## v1.13.7 说明（补丁版 patch）

- 用户反馈「只有固定的啊，需要输入框 / 怎么还没有修」：ToolDetail 正文顺序改为参数配置优先（三栏说明后置到底部），参数控件抽成 `ArgField` 并用两列网格（宽 >=560dp）排列，文字输入框首屏可见；再次点击当前工具通过 `detailNonce` 重置滚动回顶；版本 1.13.6→1.13.7。

## 回滚说明（2026-12-20）

- 用户要求撤回 v1.13.4–v1.13.7 的多次版本号迭代，合并回起始修复版本 **v1.13.3（补丁版 patch）**；工具详情页固定头部 + 两列参数输入 + 下一步提示等修复全部保留在 v1.13.3 安装包中。后续规则：累计修 3 个 bug 再同时提版本号/提交 Release。

## v1.13.4 最终版说明（补丁版 patch）

- 详情页固定头部 + 两列 ArgField 参数 + 所有下拉预设下方自定义文字输入框（非空覆盖预设）；union_extract 新增 `--column` 及 `--table + --column` data 模式；MSI 向导/快捷方式修复。版本 1.13.3→1.13.4，作为最终版发布。

## v1.14.0 说明（次版本 minor · 新功能）

- Web JWT 工具新增数字 PIN 枚举爆破（`--digits 4` → 0000~9999，保留前导零，复用 HMAC-SHA256 暴力校验）与 HS256 重签/伪造（`--mode forge --secret 0721 --set role=admin --set username=admin`，输出完整三段式 JWT）。
- GUI：新参数 digits/secret 为可见输入框、set 为多行输入框；mode 下拉仍带自定义输入框，自定义值非空覆盖预设。
- 口径不变：331 工具 / 13 方向 / 54 关 / 53 颗 flag / 54 份题解；Python 72 步 / 71 套 500 条；Kotlin 19/43/21；版本 1.13.4→1.14.0（次版本 minor）。
