# Windows MSI 打包说明（v1.9.0）

## 产物

`CTFkit-1.9.0.msi`（约 70 MB）：按用户安装到 `%LocalAppData%\Programs\CTFkit`，包含：

- `runtime/`：jlink 裁剪的 Java 21 Windows 运行时（约 49 MB，无需另装 JDK）
- `app/ctfkit.jar` + `app/lib/*.jar`（Compose Desktop 1.12.2 / Miuix 0.9.4 / Windows skiko 0.150.2）
- `resources/scripts/`（321 个工具 + `manifest.json` + 34 关本地靶场 + 题解）
- `resources/recipes/`（23 个一键配方）
- 开始菜单 + 桌面快捷方式（目标 `runtime\bin\javaw.exe`，传入 `-Dcompose.application.resources.dir` 与 `-Dctfkit.scripts`，工作目录为安装目录）

## 源码构建（Windows 推荐）

1. 安装 JDK 21 与 [WiX Toolset 3.14](https://github.com/wixtoolset/wix3/releases/tag/wix3141rtm)，把 WiX `bin` 加入 PATH。
2. 确保 `packaging/resources/` 存在（已随仓库提交；内容来自 `scripts/` 与 `recipes/`，运行态 JSON 与 `__pycache__` 已剔除）。
3. 执行：

```bat
gradle packageMsi
```

产物位于 `build/compose/binaries/main/msi/CTFkit-1.9.0.msi`。

`build.gradle.kts` 的 `compose.desktop.application.nativeDistributions` 已配置：`packageName=CTFkit`、`packageVersion=1.9.0`、`perUserInstall=true`、`iconFile=src/main/resources/ctfkit.ico`、`appResourcesRootDir=packaging/resources`。

## 运行时如何找到脚本

`App.kt` 的 `resolveScriptsDir()` 依次尝试：

1. `-Dctfkit.scripts=...`
2. `System.getProperty("compose.application.resources.dir")` 下的 `scripts/`
3. `./scripts`
4. `$PWD/scripts`

快捷方式已传入前两项，所以安装后从任意工作目录启动都能加载 321 个工具与 34 关靶场。

## 本次构建备注

本机 GitHub 被 hosts 屏蔽且 Windows 环境临时离线，v1.9.0 MSI 在云主机上交叉完成：Kotlin 编译与 Windows skiko 依赖组装 → Linux `jlink` 指向 Windows JDK 21 `jmods` 生成运行时 → `wixl`（msitools 0.101）生成 MSI；随后 `msiinfo` / `msiextract` 校验：619 个文件、97 个组件、2 个快捷方式、1 个图标，全部引用无悬挂，CAB 可完整解出 619 个文件。
