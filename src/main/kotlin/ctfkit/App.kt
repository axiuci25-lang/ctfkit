package ctfkit

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import ctfkit.runner.LabManager
import ctfkit.runner.RunnerServer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import top.yukonga.miuix.kmp.theme.ColorSchemeMode
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.ThemeController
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

private fun tabPageTitle(tab: Tab): String = when (tab) {
    Tab.Workbench -> "工作台"
    Tab.Directions -> "方向导航"
    Tab.Toolbox -> "工具库"
    Tab.Settings -> "设置"
}

@Composable
fun App() {
    val scriptsDir = remember { resolveScriptsDir() }
    val runsDir = remember { resolveRunsDir() }
    val watchDir = remember { System.getProperty("ctfkit.watchDir")?.let { File(it) } ?: File(".") }
    val manifest = remember {
        runCatching { ManifestLoader.load(File(scriptsDir, "manifest.json")) }.getOrNull()
    }
    // 第 45 轮（v1.11.0）：新手学院数据（scripts/academy/academy.json，唯一源头，加载失败时页面给出可读空态）
    val academy = remember { AcademyLoader.load(resolveAcademyFile(scriptsDir)) }
    val uriHandler = LocalUriHandler.current
    val runner = remember { RunnerServer(scriptsDir, runsDir, null) }
    val lab = remember { LabManager(scriptsDir, runsDir) { runner.pythonPath } }

    // 第 44 轮：深色科技感默认主题（用户对话框选定「深色科技感 类 Linear/Vercel」）；设置页仍可切浅色/跟随系统
    var themeMode by remember { mutableStateOf(ThemeMode.Dark) }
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
            // 第 45 轮（v1.11.0）：工作台内二级页「新手学院」（不新增侧栏 Tab，保持工作台入口的唯一性）
            var showAcademy by remember { mutableStateOf(false) }
            // 第 46 轮（v1.12.0）：学院六步打卡进度（academy_progress.json 持久化）+ 底部轻提示
            val academyProgressFile = remember { AcademyProgress.resolveFile() }
            var academyDone by remember { mutableStateOf(AcademyProgress.load(academyProgressFile)) }
            var toastMsg by remember { mutableStateOf<String?>(null) }
            // 第 48 轮（v1.13.1）：同一文案连续触发时也重置 1.9s 计时与 Toast 倒计时细线
            var toastSeq by remember { mutableStateOf(0) }
            LaunchedEffect(toastSeq) {
                if (toastMsg != null) {
                    delay(1900)
                    toastMsg = null
                }
            }
            val academyStepKeys = academy?.directions
                ?.filter { it.status == "ready" }
                ?.flatMap { d -> d.steps.map { "${d.id}:${it.n}" } }
                ?.toSet() ?: emptySet()
            val academyDoneCount = academyStepKeys.count { it in academyDone }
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
            AppBackground {
              Box(Modifier.fillMaxSize()) {
                Row(Modifier.fillMaxSize()) {
                    AppSidebar(
                        tab = tab,
                        onSelect = { t ->
                            tab = t
                            showAcademy = false
                            if (t == Tab.Toolbox) {
                                toolboxFilter = null
                                toolboxSearch = null
                            }
                        },
                        runnerUp = runnerUp,
                        labRunning = labState.running,
                        version = "v1.13.4",
                    )
                    Column(Modifier.weight(1f).fillMaxHeight()) {
                        AppTopBar(tab = tab, inAcademy = showAcademy, runnerUp = runnerUp, labRunning = labState.running, themeMode = themeMode)
                        Box(Modifier.weight(1f).fillMaxWidth().padding(start = 32.dp, end = 32.dp, bottom = 22.dp)) {
                            val pageKey = if (showAcademy) "academy" else tab.name
                            AnimatedContent(
                                targetState = pageKey,
                                transitionSpec = {
                                    (fadeIn(tween(220)) + slideInVertically(tween(240)) { it / 26 }) togetherWith
                                        (fadeOut(tween(120)) + slideOutVertically(tween(120)) { -it / 34 })
                                },
                                modifier = Modifier.fillMaxSize(),
                                label = "pageTransition",
                            ) { currentKey ->
                              if (currentKey == "academy") {
                                AcademyPage(
                                    academy = academy,
                                    manifest = manifest,
                                    labRunning = labState.running,
                                    onBack = { showAcademy = false },
                                    onOpenTool = { id ->
                                        showAcademy = false
                                        selectedToolId = id
                                        toolboxFilter = null
                                        toolboxSearch = null
                                        tab = Tab.Toolbox
                                    },
                                    onOpenChallenge = { cid ->
                                        if (labState.running) {
                                            runCatching { uriHandler.openUri("${labState.url.trimEnd('/')}/challenge/$cid") }
                                        }
                                    },
                                    doneSteps = academyDone,
                                    onToggleStep = { key ->
                                        val wasDone = key in academyDone
                                        val next = if (wasDone) academyDone - key else academyDone + key
                                        academyDone = next
                                        AcademyProgress.save(academyProgressFile, next)
                                        toastMsg = if (wasDone) "已取消这一步的完成标记"
                                        else "完成一步！学院进度 ${next.count { it in academyStepKeys }} / ${academyStepKeys.size}"
                                        toastSeq++
                                    },
                                )
                              } else when (Tab.valueOf(currentKey)) {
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
                                        onOpenAcademy = { showAcademy = true },
                                        academyDone = academyDoneCount,
                                        academyTotal = academyStepKeys.size,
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
                AnimatedVisibility(
                    visible = toastMsg != null,
                    enter = fadeIn(tween(180)) + slideInVertically(tween(220)) { it / 2 },
                    exit = fadeOut(tween(160)) + slideOutVertically(tween(180)) { it / 2 },
                    modifier = Modifier.align(Alignment.BottomCenter).padding(bottom = 26.dp),
                ) {
                    toastMsg?.let { ToastBanner(it, progressKey = toastSeq) }
                }
              }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 第 44 轮：自定义应用外壳（左侧栏 + 顶栏），替代旧 Miuix Scaffold + TopAppBar + NavigationRail
// ---------------------------------------------------------------------------

@Composable
private fun AppSidebar(
    tab: Tab,
    onSelect: (Tab) -> Unit,
    runnerUp: Boolean,
    labRunning: Boolean,
    version: String,
) {
    val p = LocalPalette.current
    Row(Modifier.width(216.dp).fillMaxHeight().background(p.bgElevated.copy(alpha = 0.55f))) {
        Column(Modifier.weight(1f).fillMaxHeight().padding(horizontal = 16.dp, vertical = 22.dp)) {
            // 品牌：极简琥珀菱形标记 + 衬线字标（SamePursuit 的暮色点缀感）
            Row(Modifier.padding(horizontal = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.size(9.dp).graphicsLayer { rotationZ = 45f }.clip(RoundedCornerShape(2.dp)).background(p.accent)
                )
                Spacer(Modifier.width(12.dp))
                Column {
                    BasicText(
                        "CTFkit",
                        style = TextStyle(color = p.text, fontSize = 19.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.5.sp),
                    )
                    Spacer(Modifier.height(1.dp))
                    BasicText(
                        "CTF TOOLKIT",
                        style = TextStyle(color = p.placeholder, fontSize = 8.5.sp, fontWeight = FontWeight.Medium, letterSpacing = 1.9.sp),
                    )
                }
            }
            Spacer(Modifier.height(30.dp))
            BasicText(
                "WORKSPACE",
                style = TextStyle(color = p.placeholder, fontSize = 9.5.sp, fontWeight = FontWeight.Medium, letterSpacing = 1.7.sp),
                modifier = Modifier.padding(start = 11.dp, bottom = 8.dp),
            )
            Tab.entries.forEach { t ->
                SidebarNavItem(t, selected = tab == t) { onSelect(t) }
                Spacer(Modifier.height(2.dp))
            }
            Spacer(Modifier.weight(1f))
            // 安静的状态区：不再用卡片包一层
            Box(Modifier.fillMaxWidth().height(1.dp).background(p.cardBorder.copy(alpha = 0.7f)))
            Spacer(Modifier.height(14.dp))
            Row(Modifier.padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                if (runnerUp) PulseDot(p.success, size = 5.dp) else Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(p.danger))
                Spacer(Modifier.width(8.dp))
                BasicText(
                    if (runnerUp) "Runner 在线" else "Runner 离线",
                    style = TextStyle(color = p.subText, fontSize = 11.5.sp),
                )
                Spacer(Modifier.weight(1f))
                BasicText(version, style = TextStyle(color = p.placeholder, fontSize = 10.sp, letterSpacing = 0.4.sp))
            }
            Spacer(Modifier.height(6.dp))
            Row(Modifier.padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(if (labRunning) p.accent2 else p.placeholder.copy(alpha = 0.6f)))
                Spacer(Modifier.width(8.dp))
                BasicText(
                    if (labRunning) "本地靶场运行中" else "本地靶场未启动",
                    style = TextStyle(color = p.subText.copy(alpha = 0.85f), fontSize = 11.5.sp),
                )
            }
            Spacer(Modifier.height(16.dp))
            BasicText(
                "© 2026 axiuci · MIT",
                style = TextStyle(color = p.placeholder.copy(alpha = 0.75f), fontSize = 10.sp),
                modifier = Modifier.padding(start = 4.dp),
            )
        }
        Box(Modifier.width(1.dp).fillMaxHeight().background(p.cardBorder.copy(alpha = 0.55f)))
    }
}

@Composable
private fun SidebarNavItem(tab: Tab, selected: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val pressed by interaction.collectIsPressedAsState()
    val shape = RoundedCornerShape(9.dp)
    val bg by animateColorAsState(
        when {
            selected -> p.selectedBg
            hovered -> p.surfaceHover.copy(alpha = 0.75f)
            else -> Color.Transparent
        },
        tween(180),
        label = "navBg",
    )
    // 第 48 轮（v1.13.1）动效打磨：悬停轻右移 2dp + 按下弹性压缩
    val shift by animateDpAsState(if (hovered && !selected) 2.dp else 0.dp, tween(160, easing = FastOutSlowInEasing), label = "navShift")
    val pressScale by animateFloatAsState(
        targetValue = if (pressed) 0.975f else 1f,
        animationSpec = spring(dampingRatio = 0.48f, stiffness = Spring.StiffnessMediumLow),
        label = "navPress",
    )
    val labelColor by animateColorAsState(if (selected || hovered) p.text else p.subText, tween(160), label = "navLabel")
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .offset(x = shift)
            .graphicsLayer { scaleX = pressScale; scaleY = pressScale }
            .clip(shape)
            .background(bg)
            .clickable(interactionSource = interaction, indication = null, onClick = onClick)
            .padding(horizontal = 11.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        NavGlyph(tab, selected)
        Spacer(Modifier.width(11.dp))
        BasicText(
            tab.label,
            style = TextStyle(
                color = labelColor,
                fontSize = 13.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                letterSpacing = 0.3.sp,
            ),
        )
        Spacer(Modifier.weight(1f))
        if (selected) {
            var dotIn by remember { mutableStateOf(false) }
            LaunchedEffect(Unit) { dotIn = true }
            val dotScale by animateFloatAsState(
                targetValue = if (dotIn) 1f else 0.2f,
                animationSpec = spring(dampingRatio = 0.42f, stiffness = Spring.StiffnessMediumLow),
                label = "navDot",
            )
            Box(Modifier.size(4.dp).graphicsLayer { scaleX = dotScale; scaleY = dotScale }.clip(RoundedCornerShape(999.dp)).background(p.accent.copy(alpha = 0.9f)))
        }
    }
}

@Composable
private fun AppTopBar(tab: Tab, inAcademy: Boolean, runnerUp: Boolean, labRunning: Boolean, themeMode: ThemeMode) {
    val p = LocalPalette.current
    Row(
        Modifier.fillMaxWidth().height(60.dp).padding(horizontal = 32.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        BasicText(
            "CTFkit  /  ${if (inAcademy) "新手学院" else tabPageTitle(tab)}",
            style = TextStyle(color = p.placeholder, fontSize = 11.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.6.sp),
        )
        Spacer(Modifier.weight(1f))
        Row(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalAlignment = Alignment.CenterVertically) {
            StatusChip(
                text = if (runnerUp) "Runner 在线" else "Runner 离线",
                color = if (runnerUp) p.success else p.danger,
                pulse = runnerUp,
            )
            StatusChip(
                text = if (labRunning) "靶场运行中" else "靶场未启动",
                color = if (labRunning) p.accent2 else p.placeholder,
                pulse = labRunning,
            )
            BasicText(themeMode.label, style = TextStyle(color = p.placeholder, fontSize = 11.sp, letterSpacing = 0.4.sp))
        }
    }
}

@Composable
private fun StatusChip(text: String, color: Color, pulse: Boolean) {
    val p = LocalPalette.current
    Row(verticalAlignment = Alignment.CenterVertically) {
        if (pulse) PulseDot(color, size = 5.dp) else Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(color))
        Spacer(Modifier.width(6.dp))
        BasicText(text, style = TextStyle(color = p.subText, fontSize = 11.sp, letterSpacing = 0.2.sp))
    }
}
