package ctfkit

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import ctfkit.runner.LabManager
import ctfkit.runner.RunnerServer
import top.yukonga.miuix.kmp.basic.NavigationRail
import top.yukonga.miuix.kmp.basic.NavigationRailItem
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.SmallTopAppBar
import top.yukonga.miuix.kmp.theme.ColorSchemeMode
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.ThemeController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

enum class Tab(val label: String) {
    Workbench("工作台"),
    Directions("方向"),
    Toolbox("工具"),
    Settings("设置"),
}

/** 设置页的主题三选（T08）。 */
enum class ThemeMode(val label: String) {
    System("跟随系统"),
    Light("浅色"),
    Dark("深色");

    fun toColorSchemeMode(): ColorSchemeMode = when (this) {
        System -> ColorSchemeMode.System
        Light -> ColorSchemeMode.Light
        Dark -> ColorSchemeMode.Dark
    }
}

/** 脚本目录：-Dctfkit.scripts=... → 安装包 resources/scripts → ./scripts → $PWD/scripts 中第一个含 manifest.json 的。 */
fun resolveScriptsDir(): File {
    val resDir = System.getProperty("compose.application.resources.dir")
    val cands = listOfNotNull(
        System.getProperty("ctfkit.scripts")?.let { File(it) },
        resDir?.let { File(it, "scripts") },
        File("scripts"),
        File(System.getProperty("user.dir") ?: ".", "scripts"),
    )
    return cands.firstOrNull { File(it, "manifest.json").isFile } ?: File("scripts")
}

fun resolveRunsDir(): File {
    return System.getProperty("ctfkit.runs")?.let { File(it) } ?: File("runs")
}

@Composable
fun App() {
    val scriptsDir = remember { resolveScriptsDir() }
    val runsDir = remember { resolveRunsDir() }
    val watchDir = remember { System.getProperty("ctfkit.watchDir")?.let { File(it) } ?: File(".") }
    val manifest = remember {
        runCatching { ManifestLoader.load(File(scriptsDir, "manifest.json")) }.getOrNull()
    }
    val runner = remember { RunnerServer(scriptsDir, runsDir, null) }
    val lab = remember { LabManager(scriptsDir, runsDir) { runner.pythonPath } }

    var themeMode by remember { mutableStateOf(ThemeMode.System) }
    val controller = remember(themeMode) { ThemeController(themeMode.toColorSchemeMode()) }
    val systemDark = isSystemInDarkTheme()
    val dark = when (themeMode) {
        ThemeMode.Light -> false
        ThemeMode.Dark -> true
        ThemeMode.System -> systemDark
    }
    val palette = if (dark) DarkPalette else LightPalette

    var runnerUp by remember { mutableStateOf(false) }
    var labState by remember { mutableStateOf(LabManager.LabState(false, 0, "", "本地靶场未启动")) }
    var pythonPath by remember { mutableStateOf("") }
    var noPersist by remember { mutableStateOf(false) }
    var runsVersion by remember { mutableStateOf(0) }
    // 第 32 轮（v1.3.0）：Flag 提交记录（持久化到 lab_flags.json，可在工作台/设置清空）
    val flagsFile = remember { resolveFlagsFile() }
    var flagRecords by remember { mutableStateOf(loadFlagRecords(flagsFile)) }

    LaunchedEffect(pythonPath) {
        runner.pythonPath = pythonPath.trim().ifEmpty { null }
    }
    LaunchedEffect(noPersist) {
        runner.noPersist = noPersist
    }
    DisposableEffect(Unit) {
        try {
            runner.start()
            runnerUp = true
        } catch (e: Exception) {
            runnerUp = false
        }
        onDispose {
            try {
                runner.stop()
            } catch (_: Exception) {
            }
            try {
                lab.stop()
            } catch (_: Exception) {
            }
        }
    }

    MiuixTheme(controller = controller) {
        CompositionLocalProvider(LocalPalette provides palette) {
            var tab by remember { mutableStateOf(Tab.Workbench) }
            var selectedToolId by remember { mutableStateOf<String?>(null) }
            var toolboxFilter by remember { mutableStateOf<String?>(null) }
            var toolboxSearch by remember { mutableStateOf<String?>(null) }
            // 第 29 轮（v1.0.0）工具页体验：收藏（★ 置顶，会话内）+ 最近使用（取自 runs/ 最近记录）
            // 第 33 轮（v1.4.0）：收藏持久化到 tool_favorites.json（重启不丢）
            val favoritesFile = remember { resolveFavoritesFile() }
            var favoriteToolIds by remember { mutableStateOf(loadFavoriteIds(favoritesFile)) }
            var recentToolIds by remember { mutableStateOf<List<String>>(emptyList()) }
            // 第 43 轮（v1.10.1）：扫描 runs/ 目录放 IO 线程，避免历史任务多时切页卡顿
            LaunchedEffect(runsDir, runsVersion) {
                recentToolIds = withContext(Dispatchers.IO) {
                    runCatching { ctfkit.runner.RunsStore.list(runsDir).map { it.toolId }.distinct().take(6) }
                        .getOrDefault(emptyList())
                }
            }
            Scaffold(
                topBar = {
                    SmallTopAppBar(title = "CTFkit", subtitle = "Compose Multiplatform + Miuix · v1.10.1")
                }
            ) { padding ->
                Row(Modifier.fillMaxSize().padding(padding)) {
                    NavigationRail(expanded = true) {
                        Tab.entries.forEach { t ->
                            NavigationRailItem(
                                selected = tab == t,
                                onClick = {
                                    tab = t
                                    if (t == Tab.Toolbox) { toolboxFilter = null; toolboxSearch = null }
                                },
                                icon = tabIcon(t),
                                label = t.label,
                            )
                        }
                    }
                    Box(Modifier.fillMaxSize().padding(24.dp)) {
                        when (tab) {
                            Tab.Workbench -> WorkbenchPage(
                                manifest = manifest,
                                runsDir = runsDir,
                                watchDir = watchDir,
                                runsVersion = runsVersion,
                                noPersist = noPersist,
                                labState = labState,
                                onLabToggle = {
                                    labState = if (labState.running) lab.stop() else lab.start(8899)
                                },
                                flagsFile = flagsFile,
                                flagRecords = flagRecords,
                                onFlagRecordsChange = { flagRecords = it },
                                onRunsChanged = { runsVersion++ },
                                onOpenDirection = { cat ->
                                    // 工作台点方向卡片 → 工具页并筛选到该方向（默认选该方向第一个工具）
                                    selectedToolId = null
                                    toolboxFilter = cat
                                    toolboxSearch = null
                                    tab = Tab.Toolbox
                                },
                                onOpenWatch = {
                                    // 第 26 轮：工作台「定时巡检入口」→ 工具页并搜索 watch_（定时巡检 11 个工具）
                                    selectedToolId = null
                                    toolboxFilter = null
                                    toolboxSearch = "watch_"
                                    tab = Tab.Toolbox
                                },
                                onOpenTool = { id ->
                                    // 第 28 轮：巡检概览交互按钮（报告/告警/趋势/靶场巡检）→ 直接打开工具页对应工具
                                    selectedToolId = id
                                    toolboxFilter = null
                                    toolboxSearch = null
                                    tab = Tab.Toolbox
                                },
                                onOpenDirections = { tab = Tab.Directions },
                            )
                            Tab.Directions -> DirectionsPage(
                                manifest = manifest,
                                onOpenTool = { id ->
                                    selectedToolId = id
                                    toolboxFilter = null
                                    toolboxSearch = null
                                    tab = Tab.Toolbox
                                },
                            )
                            Tab.Toolbox -> ToolboxPage(
                                manifest = manifest,
                                runnerPort = if (runnerUp) runner.port else 0,
                                runnerToken = runner.token,
                                initialToolId = selectedToolId,
                                categoryFilter = toolboxFilter,
                                initialQuery = toolboxSearch,
                                favorites = favoriteToolIds,
                                onToggleFavorite = { id ->
                                    favoriteToolIds = if (id in favoriteToolIds) favoriteToolIds - id else favoriteToolIds + id
                                    saveFavoriteIds(favoritesFile, favoriteToolIds)
                                },
                                recentToolIds = recentToolIds,
                                onFilterChange = { toolboxFilter = it },
                                noPersist = noPersist,
                                onRunFinished = { runsVersion++ },
                            )
                            Tab.Settings -> SettingsPage(
                                manifest = manifest,
                                runnerPort = if (runnerUp) runner.port else 0,
                                scriptsDir = scriptsDir,
                                runsDir = runsDir,
                                themeMode = themeMode,
                                onThemeMode = { themeMode = it },
                                pythonPath = pythonPath,
                                onPythonPath = { pythonPath = it },
                                noPersist = noPersist,
                                onNoPersist = { noPersist = it },
                                flagRecords = flagRecords,
                                onClearFlags = {
                                    flagRecords = emptyList()
                                    runCatching { saveFlagRecords(flagsFile, emptyList()) }
                                    if (labState.running) {
                                        val url = labState.url
                                        Thread { syncProgressToLab(url, emptyList()) }.start()
                                    }
                                },
                            )
                        }
                    }
                }
            }
        }
    }
}