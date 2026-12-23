package ctfkit

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.ui.graphics.Brush
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.animateColorAsState
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Popup
import androidx.compose.ui.window.PopupProperties
import ctfkit.runner.LabManager
import ctfkit.runner.PythonProbe
import ctfkit.runner.RunOutcome
import ctfkit.runner.RunnerClient
import ctfkit.runner.RunsStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

// ---------------------------------------------------------------------------
// 通用小部件（2026-12-17 第 8 轮：配色改走 LocalPalette；输入框加可见描边；支持多行 / 文件拖放）
// ---------------------------------------------------------------------------

@Composable
private fun PageTitle(text: String) {
    val p = LocalPalette.current
    BasicText(text = text, style = TextStyle(color = p.text, fontSize = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.3.sp))
    Spacer(Modifier.height(4.dp))
}

@Composable
internal fun PageScroll(content: @Composable () -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) { content() }
}

/** 统一 Flag 提交/清空反馈文案的状态图标：服务端文案已带 🎉/❌ 时不重复叠加图标。 */
private fun withStatusIcon(ok: Boolean, raw: String): String {
    val m = raw.trim()
    if (m.isEmpty()) return if (ok) "✅ 操作完成" else "❌ 操作失败"
    val hasIcon = m.startsWith("✅") || m.startsWith("❌") || m.startsWith("🎉") || m.startsWith("🧹")
    return if (hasIcon) m else (if (ok) "✅ " else "❌ ") + m
}

/** 等宽文本（脚本输出 / 命令行预览）：颜色随主题（浅色主题下用深色字，之前写死浅灰在浅底上看不清）。 */
@Composable
private fun Mono(text: String) {
    val p = LocalPalette.current
    BasicText(
        text = text,
        modifier = Modifier.fillMaxWidth(),
        style = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = p.mono),
    )
}

/** 有可见描边/底色的输入框（用户反馈「没有文字框是啥意思」→ 现在有框、聚焦高亮、随主题）。 */
@Composable
private fun InputField(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
    singleLine: Boolean = true,
    minLines: Int = 1,
) {
    val p = LocalPalette.current
    var focused by remember { mutableStateOf(false) }
    val shape = RoundedCornerShape(10.dp)
    val borderColor = if (focused) p.fieldFocus else p.fieldBorder
    val bg by animateColorAsState(if (focused) p.surface else p.fieldBg, tween(140), label = "inputBg")
    Box(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(bg)
            .border(1.dp, borderColor, shape)
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        if (value.isEmpty() && placeholder.isNotEmpty()) {
            BasicText(text = placeholder, style = TextStyle(color = p.placeholder, fontSize = 13.sp))
        }
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = singleLine,
            minLines = if (singleLine) 1 else minLines,
            textStyle = TextStyle(color = p.text, fontSize = 13.sp, lineHeight = 20.sp),
            cursorBrush = SolidColor(p.fieldFocus),
            modifier = Modifier
                .fillMaxWidth()
                .onFocusChanged { focused = it.isFocused },
        )
    }
}

/** 弹出系统文件选择框（Swing JFileChooser，多选可选）。返回选中文件的绝对路径列表。 */
private fun pickFiles(multi: Boolean): List<String> = try {
    val chooser = javax.swing.JFileChooser()
    chooser.dialogTitle = if (multi) "选择文件（可多选）" else "选择文件"
    chooser.isMultiSelectionEnabled = multi
    if (chooser.showOpenDialog(null) == javax.swing.JFileChooser.APPROVE_OPTION) {
        if (multi) chooser.selectedFiles.map { it.absolutePath } else listOfNotNull(chooser.selectedFile?.absolutePath)
    } else {
        emptyList()
    }
} catch (_: Exception) {
    emptyList()
}

/** 文件参数框：可手填路径 / 点按钮选文件 / 把文件直接拖进窗口（FileDrop 全窗口接收）。 */
@Composable
private fun FileField(value: String, onValueChange: (String) -> Unit, multi: Boolean, placeholder: String) {
    val p = LocalPalette.current
    val latest by rememberUpdatedState(onValueChange)
    DisposableEffect(multi) {
        FileDrop.receiver = { files ->
            val picked = if (multi) files else listOf(files.first())
            latest(picked.joinToString("\n") { it.absolutePath })
            true
        }
        onDispose { FileDrop.receiver = null }
    }
    Column(Modifier.fillMaxWidth()) {
        InputField(
            value = value,
            onValueChange = onValueChange,
            placeholder = placeholder,
            singleLine = !multi,
            minLines = if (multi) 3 else 1,
        )
        Spacer(Modifier.height(6.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
            UiButton(
                text = if (multi) "选择多个文件…" else "选择文件…",
                kind = UiButtonKind.Secondary,
                compact = true,
                onClick = {
                    val picked = pickFiles(multi)
                    if (picked.isNotEmpty()) onValueChange(picked.joinToString("\n") { it })
                },
            )
            BasicText("也可把文件直接拖进窗口", style = TextStyle(color = p.placeholder, fontSize = 12.sp))
        }
    }
}

// ---------------------------------------------------------------------------
// 工作台
// ---------------------------------------------------------------------------
@Composable
fun WorkbenchPage(
    manifest: ManifestData?,
    runsDir: File,
    watchDir: File,
    runsVersion: Int,
    noPersist: Boolean,
    labState: LabManager.LabState,
    onLabToggle: () -> Unit,
    flagsFile: File,
    flagRecords: List<FlagRecord>,
    onFlagRecordsChange: (List<FlagRecord>) -> Unit,
    onRunsChanged: () -> Unit,
    onOpenDirection: (String) -> Unit,
    onOpenWatch: () -> Unit,
    onOpenTool: (String) -> Unit,
    onOpenDirections: () -> Unit,
    onOpenAcademy: () -> Unit,
    academyDone: Int = 0,
    academyTotal: Int = LabMeta.ACADEMY_TOTAL,
) {
    val p = LocalPalette.current
    var clearNote by remember { mutableStateOf("") }
    var watchRefresh by remember { mutableStateOf(0) }
    // 第 32 轮（v1.3.0）：Flag 提交界面状态（提交 → 校验 → 完成记录 → 可清空）
    val flagScope = rememberCoroutineScope()
    var flagInput by remember { mutableStateOf("") }
    var flagMsg by remember { mutableStateOf("") }
    var flagBusy by remember { mutableStateOf(false) }
    var confirmClearFlags by remember { mutableStateOf(false) }
    // 第 39 轮（v1.9.0）：Flag 提交卡「所属关卡」下拉（错误提交时把失败记到该关错题本）
    var challengeOptions by remember { mutableStateOf<List<ArgOption>>(emptyList()) }
    var challengeSel by remember { mutableStateOf(-1) }
    var challengeRefresh by remember { mutableStateOf(0) }
    LaunchedEffect(labState.running, labState.url, challengeRefresh) {
        if (labState.running) {
            challengeOptions = withContext(Dispatchers.IO) { fetchChallengesFromLab(labState.url) }
            if (challengeSel !in challengeOptions.indices) challengeSel = -1
        } else {
            challengeOptions = emptyList()
            challengeSel = -1
        }
    }
    // 第 34 轮（v1.5.0）：工作台「学习模式」卡新增下一关推荐（GET /api/next）
    var nextMsg by remember { mutableStateOf("") }
    var nextBusy by remember { mutableStateOf(false) }
    // 第 43 轮（v1.10.1）：巡检历史/最近任务涉及磁盘 IO，放到 IO 线程避免大日志卡界面
    var watchState by remember(watchDir) { mutableStateOf(WatchOverview(false, 0, 0, 0, 0, 0, emptyList(), 0)) }
    LaunchedEffect(watchDir, watchRefresh, runsVersion) {
        watchState = withContext(Dispatchers.IO) { loadWatchOverview(watchDir) }
    }
    val watchOv = watchState
    var recentRecords by remember(runsDir) { mutableStateOf(emptyList<ctfkit.runner.RunRecord>()) }
    LaunchedEffect(runsDir, runsVersion) {
        recentRecords = withContext(Dispatchers.IO) { runCatching { RunsStore.list(runsDir) }.getOrDefault(emptyList()) }
    }

    // ---- 第 44 轮：卡片内容先用局部 @Composable lambda 定义，再按窗口宽度自适应单列/双列排版 ----
    val heroCard: @Composable () -> Unit = {
        Row(
            Modifier.fillMaxWidth().padding(top = 6.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    BasicText(
                        "WORKBENCH",
                        style = TextStyle(color = p.accent, fontSize = 10.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 2.sp),
                    )
                    BasicText("·", style = TextStyle(color = p.placeholder, fontSize = 11.sp))
                    BasicText(
                        if (labState.running) "本地靶场在线" else "离线可用",
                        style = TextStyle(color = p.subText, fontSize = 11.sp, letterSpacing = 0.4.sp),
                    )
                }
                Spacer(Modifier.height(10.dp))
                BasicText(
                    "工作台",
                    style = TextStyle(
                        color = p.text,
                        fontSize = 32.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = DisplayFont,
                        letterSpacing = 0.8.sp,
                    ),
                )
                Spacer(Modifier.height(8.dp))
                BasicText(
                    if (manifest != null) {
                        "把复杂留给工具，把专注留给解题。${manifest.directions.size} 个方向、${manifest.readyCount} 个脚本和 ${LabMeta.LEVELS} 关靶场都在这里。"
                    } else {
                        "没找到 scripts/manifest.json —— 请在 ctfkit 项目目录下启动，或用 -Dctfkit.scripts=... 指定。"
                    },
                    style = TextStyle(color = p.subText, fontSize = 13.sp, lineHeight = 21.sp, letterSpacing = 0.2.sp),
                )
                Spacer(Modifier.height(20.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    val labLeading: (@Composable () -> Unit)? = if (labState.running) {
                        { PulseDot(Color(0xFF1B140C), size = 5.dp) }
                    } else null
                    UiButton(
                        text = if (labState.running) "停止本地靶场" else "启动本地靶场",
                        onClick = onLabToggle,
                        leading = labLeading,
                    )
                    UiButton("查看方向", onClick = onOpenDirections, kind = UiButtonKind.Secondary)
                    UiButton("学习计划", onClick = { onOpenTool("auto_study_plan") }, kind = UiButtonKind.Ghost)
                }
                Spacer(Modifier.height(12.dp))
                BasicText(
                    if (labState.running) "本地靶场运行中 · 入口 ${labState.url}/（${LabMeta.LEVELS} 关故事地图）" else labState.hint,
                    style = TextStyle(color = if (labState.running) p.accent2 else p.placeholder, fontSize = 11.sp, letterSpacing = 0.2.sp),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(24.dp))
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                ProgressRing(
                    progress = flagRecords.size / LabMeta.FLAGS.toFloat(),
                    centerLabel = "${flagRecords.size}/${LabMeta.FLAGS}",
                    centerSub = "FLAGS",
                    size = 98.dp,
                )
                Spacer(Modifier.height(8.dp))
                BasicText("学习进度", style = TextStyle(color = p.placeholder, fontSize = 11.sp, letterSpacing = 0.5.sp))
            }
        }
    }

    val flagCard: @Composable () -> Unit = {
        TechCard(modifier = Modifier.fillMaxWidth()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    BasicText("Flag 提交", style = TextStyle(color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.5.sp))
                    Spacer(Modifier.height(3.dp))
                    BasicText("把页面或题解里拿到的 flag 粘进来，通过后计入学习进度。", style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp))
                }
                Spacer(Modifier.width(8.dp))
                Pill("${flagRecords.size} / ${LabMeta.FLAGS}", p.accent2)
            }
            Spacer(Modifier.height(12.dp))
            if (flagRecords.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    flagRecords.takeLast(3).reversed().forEach { r ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(p.success))
                            Spacer(Modifier.width(8.dp))
                            BasicText(
                                r.title,
                                style = TextStyle(color = p.text, fontSize = 12.sp),
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(Modifier.width(8.dp))
                            BasicText(
                                r.flag,
                                style = TextStyle(color = p.subText, fontSize = 11.sp, fontFamily = FontFamily.Monospace),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
            }
            BasicText("所属关卡（提交错误时记入错题本）", style = TextStyle(color = p.subText, fontSize = 11.sp))
            Spacer(Modifier.height(6.dp))
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SelectDropdown(
                    options = challengeOptions,
                    selectedIndex = challengeSel,
                    onSelect = { challengeSel = it },
                    defaultLabel = "不指定（未归因）",
                    modifier = Modifier.weight(1f),
                )
                UiButton("刷新", onClick = { challengeRefresh++ }, kind = UiButtonKind.Secondary, compact = true)
            }
            if (labState.running && challengeOptions.isEmpty()) {
                Spacer(Modifier.height(5.dp))
                BasicText("关卡列表还没加载出来：点「刷新」重试（不影响提交）。", style = TextStyle(color = p.placeholder, fontSize = 11.sp))
            }
            Spacer(Modifier.height(10.dp))
            InputField(value = flagInput, onValueChange = { flagInput = it }, placeholder = "flag{...}")
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                UiButton(
                    text = if (flagBusy) "提交中…" else "提交 Flag",
                    enabled = !flagBusy,
                    compact = true,
                    onClick = {
                        val txt = flagInput.trim()
                        if (flagBusy) return@UiButton
                        if (txt.isEmpty()) {
                            flagMsg = withStatusIcon(false, "请先输入 flag")
                        } else if (!labState.running) {
                            flagMsg = withStatusIcon(false, "本地靶场未启动：先点上方「启动本地靶场」再提交")
                        } else {
                            flagScope.launch {
                                flagBusy = true
                                val chosenCid = if (challengeSel in challengeOptions.indices) challengeOptions[challengeSel].value else ""
                                val res = withContext(Dispatchers.IO) { submitFlagToLab(labState.url, txt, chosenCid) }
                                flagBusy = false
                                if (res.ok) {
                                    val exists = flagRecords.any { it.flag == txt || it.challengeId == res.challengeId }
                                    if (exists) {
                                        flagMsg = "✅ 已完成过：${res.title}（重复提交不重复计数）"
                                    } else {
                                        val newRecs = flagRecords + FlagRecord(txt, res.challengeId, res.title, System.currentTimeMillis())
                                        onFlagRecordsChange(newRecs)
                                        withContext(Dispatchers.IO) {
                                            saveFlagRecords(flagsFile, newRecs)
                                            syncProgressToLab(labState.url, newRecs.map { it.challengeId }.distinct())
                                        }
                                        flagMsg = "🎉 完成！「${res.title}」已提交，当前已完成 ${newRecs.size} 个 flag"
                                    }
                                    flagInput = ""
                                    challengeSel = -1
                                } else {
                                    flagMsg = withStatusIcon(false, res.message)
                                }
                            }
                        }
                    },
                )
                UiButton(
                    text = if (confirmClearFlags) "确认清空" else "清空记录",
                    kind = if (confirmClearFlags) UiButtonKind.Danger else UiButtonKind.Ghost,
                    compact = true,
                    onClick = {
                        if (!confirmClearFlags) {
                            confirmClearFlags = true
                        } else {
                            confirmClearFlags = false
                            val old = flagRecords.size
                            onFlagRecordsChange(emptyList())
                            runCatching { saveFlagRecords(flagsFile, emptyList()) }
                            if (labState.running) {
                                flagScope.launch { withContext(Dispatchers.IO) { syncProgressToLab(labState.url, emptyList()) } }
                            }
                            flagMsg = "🧹 已清空提交记录（原 $old 条" +
                                if (labState.running) "，靶场进度已归零）" else "；靶场未启动，未同步进度）"
                        }
                    },
                )
                if (confirmClearFlags) {
                    UiButton("取消", onClick = { confirmClearFlags = false }, kind = UiButtonKind.Ghost, compact = true)
                }
            }
            if (confirmClearFlags) {
                Spacer(Modifier.height(5.dp))
                BasicText("⚠ 再次点击「确认清空」将清空本地 flag 记录，并同步把靶场进度归零（不可撤销）。", style = TextStyle(color = p.danger, fontSize = 11.sp))
            }
            if (flagMsg.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp))
                        .background((if (flagMsg.contains("✅") || flagMsg.contains("🎉") || flagMsg.contains("🧹")) p.success else p.danger).copy(alpha = 0.10f))
                        .padding(horizontal = 10.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    BasicText(flagMsg, style = TextStyle(color = p.text, fontSize = 12.sp, lineHeight = 17.sp))
                }
            }
        }
    }

    val learningCard: @Composable () -> Unit = {
        TechCard(modifier = Modifier.fillMaxWidth()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    BasicText("学习模式", style = TextStyle(color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.5.sp))
                    Spacer(Modifier.height(3.dp))
                    BasicText("题解 / 学习计划 / 进度打卡 / 抽认卡 / 下一关推荐", style = TextStyle(color = p.subText, fontSize = 12.sp))
                }
                Spacer(Modifier.width(8.dp))
                Pill("GUIDE", p.accent)
            }
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                UiButton("学习计划", onClick = { onOpenTool("auto_study_plan") }, kind = UiButtonKind.Secondary, compact = true)
                UiButton("导出题解", onClick = { onOpenTool("auto_guide_export") }, kind = UiButtonKind.Secondary, compact = true)
                UiButton("进度打卡", onClick = { onOpenTool("auto_study_progress") }, kind = UiButtonKind.Secondary, compact = true)
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                UiButton("抽认卡", onClick = { onOpenTool("auto_study_quiz") }, kind = UiButtonKind.Secondary, compact = true)
                UiButton(
                    text = if (nextBusy) "获取中…" else "下一关推荐",
                    kind = UiButtonKind.Secondary,
                    compact = true,
                    enabled = !nextBusy,
                    onClick = {
                        if (!labState.running) {
                            nextMsg = "本地靶场未启动：先点上方「启动本地靶场」再获取推荐"
                        } else if (!nextBusy) {
                            nextBusy = true
                            flagScope.launch {
                                val r = withContext(Dispatchers.IO) { fetchNextFromLab(labState.url) }
                                nextMsg = r.message
                                nextBusy = false
                            }
                        }
                    },
                )
            }
            if (nextMsg.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                BasicText(nextMsg, style = TextStyle(color = p.accent2, fontSize = 12.sp, lineHeight = 17.sp))
            }
        }
    }

    val watchCard: @Composable () -> Unit = {
        TechCard(modifier = Modifier.fillMaxWidth()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    BasicText("巡检概览", style = TextStyle(color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.5.sp))
                    Spacer(Modifier.height(3.dp))
                    BasicText("watch_history.jsonl · 定时巡检状态", style = TextStyle(color = p.subText, fontSize = 12.sp))
                }
                UiButton("刷新", onClick = { watchRefresh++ }, kind = UiButtonKind.Ghost, compact = true)
            }
            Spacer(Modifier.height(10.dp))
            if (!watchOv.historyFound) {
                EmptyState(
                    title = "还没有巡检历史",
                    hint = "运行 watch_run / watch_loop 后，这里会显示事件数 / 变更 / 失败与最近 5 条事件（watch_history.jsonl）。",
                )
            } else {
                val fmt = remember { SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault()) }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Pill("事件 ${watchOv.events}", p.accent)
                    Pill("目标 ${watchOv.targetCount}", p.accent2)
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Pill("变更 ${watchOv.changeEvents}", p.warning)
                    Pill("失败 ${watchOv.failEvents}", if (watchOv.failEvents > 0) p.danger else p.subText)
                    if (watchOv.stateTargets > 0) Pill("状态 ${watchOv.stateTargets}", p.subText)
                }
                if (watchOv.lastTs > 0) {
                    Spacer(Modifier.height(8.dp))
                    BasicText("最近事件 · ${fmt.format(Date(watchOv.lastTs * 1000))}", style = TextStyle(color = p.placeholder, fontSize = 11.sp))
                }
                Spacer(Modifier.height(8.dp))
                if (watchOv.recent.isEmpty()) {
                    BasicText("历史里还没有有效事件。", style = TextStyle(color = p.subText, fontSize = 12.sp))
                }
                watchOv.recent.take(5).forEach { e ->
                    val tagColor = if (!e.ok) p.danger else if (e.changed.isNotEmpty()) p.warning else p.success
                    val tag = if (!e.ok) "FAIL" else if (e.changed.isNotEmpty()) "变更" else "OK"
                    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.Top) {
                        Box(Modifier.padding(top = 5.dp).size(5.dp).clip(RoundedCornerShape(999.dp)).background(tagColor))
                        Spacer(Modifier.width(8.dp))
                        Column(Modifier.weight(1f)) {
                            BasicText(
                                e.url,
                                style = TextStyle(color = p.text, fontSize = 12.sp),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(Modifier.height(2.dp))
                            val meta = buildString {
                                if (e.ts > 0) append(fmt.format(Date(e.ts * 1000))).append(" · ")
                                append("[${e.status}] $tag")
                                if (e.name.isNotBlank()) append(" · ${e.name}")
                                if (e.changed.isNotEmpty()) append(" · ").append(e.changed.joinToString(","))
                            }
                            BasicText(meta, style = TextStyle(color = p.subText, fontSize = 11.sp), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                UiButton("报告", onClick = { onOpenTool("auto_watch_report") }, kind = UiButtonKind.Ghost, compact = true)
                UiButton("告警", onClick = { onOpenTool("auto_watch_alert") }, kind = UiButtonKind.Ghost, compact = true)
                UiButton("趋势", onClick = { onOpenTool("auto_watch_trend") }, kind = UiButtonKind.Ghost, compact = true)
                UiButton("靶场巡检", onClick = { onOpenTool("auto_lab_patrol") }, kind = UiButtonKind.Ghost, compact = true)
            }
            Spacer(Modifier.height(4.dp))
            UiButton("打开巡检工具 →", onClick = onOpenWatch, kind = UiButtonKind.Secondary, compact = true)
        }
    }

    val recentCard: @Composable () -> Unit = {
        TechCard(modifier = Modifier.fillMaxWidth()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    BasicText("最近任务", style = TextStyle(color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.5.sp))
                    Spacer(Modifier.height(3.dp))
                    BasicText(
                        if (noPersist) "不落盘已开启：新任务不写入 runs/" else "runs/ 最近运行记录",
                        style = TextStyle(color = if (noPersist) p.warning else p.subText, fontSize = 12.sp),
                    )
                }
                val recordsAll = recentRecords
                if (recordsAll.isNotEmpty()) {
                    UiButton(
                        text = "清空",
                        kind = UiButtonKind.Ghost,
                        compact = true,
                        onClick = {
                            val n = RunsStore.clear(runsDir)
                            // 删完复查一次：如果还有剩余（比如文件被占用），明确告诉用户，而不是假装清空了
                            val left = RunsStore.list(runsDir).size
                            clearNote = if (left == 0) "已清空历史任务（删除 $n 条）" else "还有 $left 条未能删除（可能被其他程序占用，关掉占用后重试）"
                            onRunsChanged()
                        },
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            val records = recentRecords
            if (records.isEmpty()) {
                EmptyState(title = "还没有运行记录", hint = "跑过的任务会出现在这里（runs/run-*/）。")
            } else {
                val fmt = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }
                val item: @Composable (ctfkit.runner.RunRecord) -> Unit = { r ->
                    val statusColor = if (r.timedOut) p.warning else if (r.exitCode == 0) p.success else p.danger
                    val statusText = if (r.timedOut) "超时" else "exit ${r.exitCode}"
                    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(statusColor))
                            Spacer(Modifier.width(8.dp))
                            val tName = manifest?.tools?.firstOrNull { it.id == r.toolId }?.name ?: r.toolId
                            BasicText(
                                tName,
                                style = TextStyle(color = p.text, fontSize = 12.sp, fontWeight = FontWeight.Medium),
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(Modifier.width(8.dp))
                            BasicText(
                                "${fmt.format(Date(r.startedAt))} · $statusText · ${r.durationMs} ms",
                                style = TextStyle(color = p.subText, fontSize = 11.sp),
                                maxLines = 1,
                            )
                        }
                        val firstLine = r.stdout().trim().lines().firstOrNull { it.isNotBlank() } ?: ""
                        if (firstLine.isNotBlank()) {
                            Spacer(Modifier.height(2.dp))
                            BasicText(
                                firstLine.take(120),
                                style = TextStyle(color = p.placeholder, fontSize = 11.sp, fontFamily = FontFamily.Monospace),
                                modifier = Modifier.padding(start = 13.dp),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
                BoxWithConstraints(Modifier.fillMaxWidth()) {
                    val wideRec = maxWidth >= 680.dp
                    Column(Modifier.fillMaxWidth()) {
                        if (wideRec) {
                            records.take(8).chunked(2).forEach { pair ->
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(20.dp)) {
                                    pair.forEach { r ->
                                        Box(Modifier.weight(1f)) { item(r) }
                                    }
                                    if (pair.size < 2) Spacer(Modifier.weight(1f))
                                }
                            }
                            if (records.size > 8) {
                                Spacer(Modifier.height(4.dp))
                                BasicText("… 共 ${records.size} 条，仅显示最近 8 条", style = TextStyle(color = p.placeholder, fontSize = 11.sp))
                            }
                        } else {
                            records.take(6).forEach { r -> item(r) }
                            if (records.size > 6) {
                                Spacer(Modifier.height(4.dp))
                                BasicText("… 共 ${records.size} 条，仅显示最近 6 条", style = TextStyle(color = p.placeholder, fontSize = 11.sp))
                            }
                        }
                    }
                }
            }
            if (clearNote.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                BasicText(clearNote, style = TextStyle(color = p.subText, fontSize = 12.sp))
            }
        }
    }

    // 第 45 轮（v1.11.0）：工作台入口卡改为「新手学院」（多方向六步 + 工具直链 + 配套新题，唯一源头 academy.json）
    val academyCard: @Composable () -> Unit = {
        TechCard(modifier = Modifier.fillMaxWidth()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                BasicText("新手学院", style = TextStyle(color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.5.sp))
                Spacer(Modifier.width(8.dp))
                Pill("START HERE", p.accent2)
                Spacer(Modifier.weight(1f))
                UiButton("进入 →", onClick = onOpenAcademy, kind = UiButtonKind.Secondary, compact = true)
            }
            Spacer(Modifier.height(8.dp))
            BasicText(
                "汇总到一个源头：Web / Reverse / Misc / Crypto / Pwn 六方向六步入门 + 工具直链 + 配套靶场题；六方向全部就绪。",
                style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp),
            )
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Pill("Web · 6 步", p.accent)
                Pill("Reverse · 6 步", p.accent2)
                Pill("Misc · 6 步", p.warning)
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Pill("Crypto · 6 步", p.success)
                Pill("Pwn · 6 步", p.danger)
                Spacer(Modifier.weight(1f))
                BasicText("已完成 $academyDone / $academyTotal 步", style = TextStyle(color = p.placeholder, fontSize = 10.sp))
            }
        }
    }

    PageScroll {
        AnimatedEntrance(0) { heroCard() }
        Spacer(Modifier.height(20.dp))
        AnimatedEntrance(1) {
            TechCard(Modifier.fillMaxWidth(), padding = PaddingValues(0.dp)) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    StatTile("方向", manifest?.directions?.size ?: 13, "DIRECTIONS", p.accent, Modifier.weight(1f))
                    Box(Modifier.width(1.dp).height(44.dp).background(p.cardBorder))
                    StatTile("可用工具", manifest?.readyCount ?: 331, "SCRIPTS", p.accent2, Modifier.weight(1f))
                    Box(Modifier.width(1.dp).height(44.dp).background(p.cardBorder))
                    StatTile("靶场关卡", LabMeta.LEVELS, "${LabMeta.FLAGS} FLAGS", p.warning, Modifier.weight(1f))
                    Box(Modifier.width(1.dp).height(44.dp).background(p.cardBorder))
                    StatTile("已提交", flagRecords.size, "OF ${LabMeta.FLAGS}", p.success, Modifier.weight(1f))
                }
            }
        }
        Spacer(Modifier.height(24.dp))
        AnimatedEntrance(5) {
            SectionHeader(
                title = "探索方向",
                subtitle = "点卡片进入对应工具库；每个方向都有专属徽标色与工具分组",
                trailing = { UiButton("查看全部 →", onClick = onOpenDirections, kind = UiButtonKind.Ghost, compact = true) },
            )
        }
        Spacer(Modifier.height(12.dp))
        if (manifest != null) {
            manifest.directions.chunked(3).forEachIndexed { rowIdx, row ->
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    row.forEach { d ->
                        val tools = manifest.toolsOf(d.id)
                        val ready = tools.count { it.status == "ready" }
                        val planned = tools.count { it.status == "planned" }
                        AnimatedEntrance(6 + rowIdx, Modifier.weight(1f)) {
                            WorkbenchDirectionCard(
                                d = d,
                                ready = ready,
                                planned = planned,
                                onClick = { onOpenDirection(d.id) },
                            )
                        }
                    }
                    if (row.size < 3) repeat(3 - row.size) { Spacer(Modifier.weight(1f)) }
                }
                Spacer(Modifier.height(12.dp))
            }
        }
        Spacer(Modifier.height(6.dp))
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            val wide = maxWidth >= 820.dp
            if (wide) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.Top) {
                    Column(Modifier.weight(1.06f)) {
                        AnimatedEntrance(12) { flagCard() }
                        Spacer(Modifier.height(14.dp))
                        AnimatedEntrance(13) { learningCard() }
                    }
                    Column(Modifier.weight(0.94f)) {
                        AnimatedEntrance(14) { watchCard() }
                        Spacer(Modifier.height(14.dp))
                        AnimatedEntrance(15) { academyCard() }
                    }
                }
            } else {
                Column(Modifier.fillMaxWidth()) {
                    AnimatedEntrance(12) { flagCard() }
                    Spacer(Modifier.height(14.dp))
                    AnimatedEntrance(13) { learningCard() }
                    Spacer(Modifier.height(14.dp))
                    AnimatedEntrance(14) { watchCard() }
                    Spacer(Modifier.height(14.dp))
                    AnimatedEntrance(15) { academyCard() }
                }
            }
        }
        Spacer(Modifier.height(14.dp))
        AnimatedEntrance(16) { recentCard() }
        Spacer(Modifier.height(8.dp))
    }
}

/** 工作台方向卡：悬停上浮 + 描边强调 + 箭头位移；底部一条方向色强调短线。 */
@Composable
private fun WorkbenchDirectionCard(
    d: DirectionSpec,
    ready: Int,
    planned: Int,
    onClick: () -> Unit,
) {
    val p = LocalPalette.current
    val color = badgeColor(d.id)
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val pressed by interaction.collectIsPressedAsState()
    val arrowX by animateDpAsState(if (hovered) 3.dp else 0.dp, tween(180), label = "dirArrow")
    val arrowColor by animateColorAsState(if (hovered) p.accent else p.placeholder, tween(180), label = "dirArrowColor")
    val shape = RoundedCornerShape(14.dp)
    val bg by animateColorAsState(if (hovered) p.surfaceHover else p.surface, tween(200), label = "dirBg")
    val border by animateColorAsState(if (hovered) p.accent.copy(alpha = 0.40f) else p.cardBorder, tween(200), label = "dirBorder")
    val lift by animateDpAsState(if (hovered) (-1).dp else 0.dp, tween(180), label = "dirLift")
    // 第 48 轮（v1.13.1）动效打磨：方向卡按下弹性压缩
    val pressScale by animateFloatAsState(
        targetValue = if (pressed) 0.992f else 1f,
        animationSpec = spring(dampingRatio = 0.5f, stiffness = Spring.StiffnessMediumLow),
        label = "dirPress",
    )
    Column(
        Modifier
            .offset(y = lift)
            .graphicsLayer { scaleX = pressScale; scaleY = pressScale }
            .clip(shape)
            .background(bg)
            .border(1.dp, border, shape)
            .clickable(interactionSource = interaction, indication = null, onClick = onClick)
            .padding(18.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            DirectionBadge(d.id, 38.dp)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                BasicText(d.name, style = TextStyle(color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.4.sp))
                Spacer(Modifier.height(2.dp))
                BasicText(
                    "$ready 个可用" + if (planned > 0) " · $planned 个计划中" else " · 全部就绪",
                    style = TextStyle(color = p.subText, fontSize = 12.sp),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            BasicText("→", style = TextStyle(color = arrowColor, fontSize = 14.sp), modifier = Modifier.offset(x = arrowX))
        }
        Spacer(Modifier.height(12.dp))
        Box(Modifier.width(22.dp).height(1.5.dp).clip(RoundedCornerShape(999.dp)).background(color.copy(alpha = 0.6f)))
        Spacer(Modifier.height(9.dp))
        BasicText(
            d.tagline,
            style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 19.sp),
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

// ---------------------------------------------------------------------------
// 方向页（第 8 轮重做：方向卡片 + 搜索 + 该方向的工具卡片网格，不再是整屏文字）
// ---------------------------------------------------------------------------
@Composable
fun DirectionsPage(manifest: ManifestData?, onOpenTool: (String) -> Unit) {
    val p = LocalPalette.current
    if (manifest == null) {
        PageScroll {
            PageTitle("方向")
            BasicText("manifest 未加载。", style = TextStyle(color = p.subText, fontSize = 13.sp))
        }
        return
    }
    var current by remember(manifest) { mutableStateOf(manifest.directions.firstOrNull()?.id ?: "") }
    var query by remember { mutableStateOf("") }
    PageScroll {
        AnimatedEntrance(0) {
            Column {
                BasicText(
                    "DIRECTIONS",
                    style = TextStyle(color = p.accent, fontSize = 10.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 2.sp),
                )
                Spacer(Modifier.height(10.dp))
                BasicText(
                    "方向",
                    style = TextStyle(color = p.text, fontSize = 32.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.5.sp),
                )
                Spacer(Modifier.height(8.dp))
                BasicText(
                    "选一个方向看它的工具；点工具卡片直接进入工具库。",
                    style = TextStyle(color = p.subText, fontSize = 13.sp, lineHeight = 21.sp),
                )
            }
        }
        Spacer(Modifier.height(20.dp))
        AnimatedEntrance(1) {
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                val cols = if (maxWidth >= 760.dp) 4 else 3
                Column(Modifier.fillMaxWidth()) {
                    manifest.directions.chunked(cols).forEach { row ->
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            row.forEach { d ->
                                val tools = manifest.toolsOf(d.id)
                                DirectionPickCard(
                                    d = d,
                                    ready = tools.count { it.status == "ready" },
                                    selected = d.id == current,
                                    modifier = Modifier.weight(1f),
                                ) {
                                    current = d.id
                                    query = ""
                                }
                            }
                            if (row.size < cols) repeat(cols - row.size) { Spacer(Modifier.weight(1f)) }
                        }
                        Spacer(Modifier.height(10.dp))
                    }
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        val dir = manifest.directions.firstOrNull { it.id == current }
        val allTools = manifest.toolsOf(current)
        val shown = if (query.isBlank()) allTools else allTools.filter {
            it.name.contains(query, ignoreCase = true) || it.id.contains(query, ignoreCase = true) || it.desc.contains(query, ignoreCase = true)
        }
        AnimatedEntrance(2) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    BasicText(
                        dir?.name ?: current,
                        style = TextStyle(color = p.text, fontSize = 20.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.3.sp),
                    )
                    Spacer(Modifier.height(3.dp))
                    BasicText(
                        "${allTools.size} 个工具" + if (query.isNotBlank()) "（搜到 ${shown.size} 个）" else "　${dir?.tagline ?: ""}",
                        style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp),
                    )
                }
                Spacer(Modifier.width(12.dp))
                DirectionBadge(current, 40.dp)
            }
        }
        Spacer(Modifier.height(12.dp))
        AnimatedEntrance(3) {
            InputField(value = query, onValueChange = { query = it }, placeholder = "搜这个方向的工具名 / id / 描述…")
        }
        Spacer(Modifier.height(14.dp))
        if (shown.isEmpty()) {
            TechCard(Modifier.fillMaxWidth()) {
                EmptyState(title = "没有匹配的工具", hint = "换个关键词试试，或清空搜索回到该方向全部工具。")
            }
        } else {
            shown.chunked(2).forEachIndexed { rowIdx, pair ->
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    pair.forEach { t ->
                        AnimatedEntrance(4 + rowIdx, Modifier.weight(1f)) {
                            DirectionToolCard(t) { onOpenTool(t.id) }
                        }
                    }
                    if (pair.size < 2) Spacer(Modifier.weight(1f))
                }
                Spacer(Modifier.height(12.dp))
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun DirectionPickCard(
    d: DirectionSpec,
    ready: Int,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val p = LocalPalette.current
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val shape = RoundedCornerShape(12.dp)
    val bg by animateColorAsState(
        when {
            selected -> p.selectedBg
            hovered -> p.surfaceHover
            else -> p.surface
        },
        tween(180),
        label = "pickBg",
    )
    val border by animateColorAsState(
        when {
            selected -> p.accent.copy(alpha = 0.62f)
            hovered -> p.accent.copy(alpha = 0.30f)
            else -> p.cardBorder
        },
        tween(180),
        label = "pickBorder",
    )
    Row(
        modifier = modifier
            .clip(shape)
            .background(bg)
            .border(1.dp, border, shape)
            .clickable(interactionSource = interaction, indication = null, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        DirectionBadge(d.id, 34.dp)
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            BasicText(
                d.name,
                style = TextStyle(
                    color = p.text,
                    fontSize = 13.sp,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                    letterSpacing = 0.2.sp,
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(2.dp))
            BasicText("$ready 个工具", style = TextStyle(color = p.subText, fontSize = 11.sp), maxLines = 1)
        }
        if (selected) {
            Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(p.accent))
        }
    }
}

@Composable
private fun DirectionToolCard(t: ToolSpec, onClick: () -> Unit) {
    val p = LocalPalette.current
    TechCard(modifier = Modifier.fillMaxWidth(), onClick = onClick, padding = PaddingValues(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    BasicText(
                        t.name,
                        style = TextStyle(color = p.text, fontSize = 14.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.2.sp),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    Spacer(Modifier.width(8.dp))
                    MonoChip(t.id)
                }
                Spacer(Modifier.height(6.dp))
                BasicText(
                    t.desc,
                    style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.width(10.dp))
            BasicText("→", style = TextStyle(color = p.placeholder, fontSize = 14.sp))
        }
    }
}

// ---------------------------------------------------------------------------
// 工具页：左侧按方向分组的工具列表（可筛选 / 自动滚到选中项 / 高亮）+ 右侧参数表单 / 运行 / 结果
// ---------------------------------------------------------------------------
private data class NavRow(val cat: String? = null, val tool: ToolSpec? = null, val sub: String? = null)

/** 子类标题（manifest.group 的细分）：左列按子类显示小标题。第 17 轮起 automation 与 traffic/forensics/kernel 三新方向都有子类。 */
private fun autoSubLabel(group: String): String? = when (group) {
    "14_automation_pipeline" -> "流水线编排"      // 第 11 轮：自动分类（triage）并入流水线子类
    "14_automation_files" -> "文件批处理"
    "14_automation_lab" -> "靶场批量调度"
    "14_automation_rpa" -> "桌面 RPA"
    "14_automation_report" -> "报告 / 计划"
    "14_automation_watch" -> "定时 · 巡检"
    "14_automation_study" -> "学习 · 题解"
    "14_automation_ops" -> "运维 · 自愈"      // 第 31 轮：学习计划 / 进度打卡 / 题解导出 / 抽认卡
    // 第 17 轮：流量分析 4 子类
    "30_traffic_pcap" -> "总览 · 基础"
    "30_traffic_http" -> "HTTP / Web 流量"
    "30_traffic_proto" -> "协议取证"
    "30_traffic_detect" -> "还原与异常检测"
    // 第 17 轮：取证 4 子类
    "31_forensics_files" -> "文件与归档"
    "31_forensics_system" -> "系统痕迹"
    "31_forensics_docs" -> "文档与数据"
    "31_forensics_logs" -> "日志 · 库 · 历史"
    // 第 17 轮：内核 4 子类
    "32_kernel_basic" -> "基础信息"
    "32_kernel_plan" -> "保护与利用规划"
    "32_kernel_sym" -> "符号与地址"
    "32_kernel_rop" -> "ROP 与结构"
    // 第 18 轮：web 4 子类
    "40_web_sqli" -> "SQL 注入"
    "41_web_inject" -> "Web 注入与绕过"
    "42_web_recon" -> "信息收集 · 探测 · 审计"
    "43_web_tools" -> "工具 · 报告 · 杂项"
    // 第 18 轮：reverse 4 子类
    "50_rev_ident" -> "识别 · 指纹 · 信息提取"
    "51_rev_static" -> "静态分析 · 格式解析"
    "52_rev_unpack" -> "脱壳 · 反调试 · 动态"
    "53_rev_tools" -> "综合工具 · 批量 · 报告"
    // 第 20 轮：crypto / misc / pwn / ai_security 各 4 子类
    "60_crypto_encode" -> "编码与古典密码"
    "61_crypto_asym" -> "非对称密码（RSA）"
    "62_crypto_sym" -> "对称密码 · 流密码 · 随机数"
    "63_crypto_hash" -> "哈希与校验"
    "70_misc_file" -> "文件与容器"
    "71_misc_stego" -> "图像隐写"
    "72_misc_media" -> "音视频 / 动画"
    "73_misc_text" -> "文本与编码小工具"
    "80_pwn_triage" -> "侦察 · 保护 · 规划"
    "81_pwn_stack" -> "栈溢出 · ROP"
    "82_pwn_advanced" -> "进阶利用（SROP / csu / dlresolve）"
    "83_pwn_fmt_shellcode" -> "格式化串 · Shellcode · Canary"
    "90_ai_prompt" -> "提示注入与越狱"
    "91_ai_leak" -> "数据泄露与隐私"
    "92_ai_rag_agent" -> "RAG 与 Agent 安全"
    "93_ai_supply" -> "模型供应链与治理"
    // 第 21 轮：blockchain 首批 2 子类 → 第 22 轮扩到 16 重排 4 子类×4；新增 mobile 2 子类
    "100_bc_encode" -> "编码 · 哈希 · ABI"
    "101_bc_key" -> "密钥 · 签名 · 地址"
    "102_bc_tx" -> "交易 · 字节码 · 事件"
    "103_bc_state" -> "存储 · 证明 · 地址 · 值"
    // 第 22/23 轮：mobile 扩到 16 → 4 子类×4；第 23 轮新方向 cloud 2 子类×4
    "110_mobile_apk" -> "APK · 安装包 · 签名"
    "111_mobile_dex" -> "DEX · smali · 加固特征"
    "112_mobile_native" -> "原生库 · 动态 · iOS"
    "113_mobile_forensics" -> "备份 · 深链 · 日志 · 存储"
    "120_cloud_recon" -> "凭证 · 存储 · 元数据 · IaC"
    "121_cloud_workload" -> "IAM · K8s · 容器"
    else -> null
}

@Composable
fun ToolboxPage(
    manifest: ManifestData?,
    runnerPort: Int,
    runnerToken: String,
    initialToolId: String?,
    categoryFilter: String?,
    initialQuery: String? = null,
    favorites: Set<String> = emptySet(),
    onToggleFavorite: (String) -> Unit = {},
    recentToolIds: List<String> = emptyList(),
    onFilterChange: (String?) -> Unit,
    noPersist: Boolean,
    onRunFinished: () -> Unit,
) {
    val p = LocalPalette.current
    if (manifest == null) {
        // 第 46 轮（v1.12.0）：manifest 未就绪时显示骨架屏 shimmer，而不是一行硬邦邦的错误字
        PageScroll {
            PageTitle("工具")
            Spacer(Modifier.height(12.dp))
            TechCard(Modifier.fillMaxWidth()) {
                BasicText("正在读取工具清单…", style = TextStyle(color = p.subText, fontSize = 12.sp))
                Spacer(Modifier.height(16.dp))
                repeat(5) { i ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                        ShimmerBox(Modifier.size(34.dp), RoundedCornerShape(9.dp))
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            ShimmerBox(Modifier.fillMaxWidth(if (i % 2 == 0) 0.40f else 0.55f).height(13.dp))
                            Spacer(Modifier.height(7.dp))
                            ShimmerBox(Modifier.fillMaxWidth(if (i % 2 == 0) 0.72f else 0.60f).height(10.dp))
                        }
                    }
                }
            }
        }
        return
    }
    val readyTools = remember(manifest) { manifest.tools.filter { it.status == "ready" } }
    // 第 21 轮体验打磨：工具页加搜索框（全部方向视图下 243+ 个工具也能按 名字 / id / 描述 / 使用场景 现场过滤）；第 26 轮支持 initialQuery（工作台巡检入口带入 watch_）
    var query by remember { mutableStateOf(initialQuery ?: "") }
    val filtered = remember(readyTools, categoryFilter, query) {
        val base = if (categoryFilter == null) readyTools else readyTools.filter { it.category == categoryFilter }
        val q = query.trim()
        if (q.isEmpty()) base else base.filter {
            it.name.contains(q, true) || it.id.contains(q, true) || it.desc.contains(q, true) || it.whenText.contains(q, true)
        }
    }
    val rows = remember(filtered, categoryFilter, favorites, recentToolIds, query) {
        val out = ArrayList<NavRow>()
        // 第 29 轮（v1.0.0）工具页体验：无搜索词时把「最近使用」「★ 收藏」置顶成快捷分组
        if (query.isBlank()) {
            if (categoryFilter == null && recentToolIds.isNotEmpty()) {
                val rec = recentToolIds.mapNotNull { id -> filtered.firstOrNull { it.id == id } }
                if (rec.isNotEmpty()) {
                    out.add(NavRow(sub = "最近使用"))
                    rec.forEach { out.add(NavRow(tool = it)) }
                }
            }
            if (favorites.isNotEmpty()) {
                val fav = filtered.filter { it.id in favorites }
                if (fav.isNotEmpty()) {
                    out.add(NavRow(sub = "★ 收藏"))
                    fav.forEach { out.add(NavRow(tool = it)) }
                }
            }
        }
        var lastCat = ""
        var lastSub = ""
        filtered.forEach { t ->
            if (t.category != lastCat) {
                lastCat = t.category
                lastSub = ""
                if (categoryFilter == null) out.add(NavRow(cat = t.category))
            }
            val sub = autoSubLabel(t.group)
            if (sub != null && sub != lastSub) {
                lastSub = sub
                out.add(NavRow(sub = sub))
            }
            out.add(NavRow(tool = t))
        }
        out
    }
    var selectedId by remember { mutableStateOf(initialToolId ?: filtered.firstOrNull()?.id ?: "") }
    // 第 51 轮（v1.13.4）：再次点击当前工具也回到顶部（重置输入区滚动）
    var detailNonce by remember { mutableStateOf(0) }
    LaunchedEffect(initialToolId, categoryFilter) {
        if (initialToolId != null && filtered.any { it.id == initialToolId }) {
            selectedId = initialToolId
        } else if (filtered.none { it.id == selectedId }) {
            selectedId = filtered.firstOrNull()?.id ?: ""
        }
    }
    // 只做修正：搜索词变化把当前选中项过滤掉时改选第一个；清空搜索后不强行跳回最初工具
    LaunchedEffect(query, filtered) {
        if (filtered.none { it.id == selectedId }) {
            selectedId = filtered.firstOrNull()?.id ?: ""
        }
    }
    val tool = manifest.toolById(selectedId)
    val listState = rememberLazyListState()
    val selIndex = rows.indexOfFirst { it.tool?.id == selectedId }
    LaunchedEffect(selIndex, rows) {
        if (selIndex >= 0) listState.animateScrollToItem((selIndex - 1).coerceAtLeast(0))
    }

    Row(Modifier.fillMaxSize(), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        // ---- 左列：工具库导航（玻璃面板 + 高亮选中行） ----
        Column(
            Modifier
                .width(292.dp)
                .fillMaxHeight()
                .clip(RoundedCornerShape(14.dp))
                .background(p.surface.copy(alpha = 0.72f))
                .border(1.dp, p.cardBorder, RoundedCornerShape(14.dp))
                .padding(14.dp)
        ) {
            val dirName = manifest.directions.firstOrNull { it.id == categoryFilter }?.name ?: (categoryFilter ?: "")
            Row(verticalAlignment = Alignment.CenterVertically) {
                BasicText("工具库", style = TextStyle(color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.5.sp))
                Spacer(Modifier.width(8.dp))
                Pill("${filtered.size}/${readyTools.size}", p.accent)
                Spacer(Modifier.weight(1f))
                if (categoryFilter != null) {
                    UiButton("← 全部", onClick = { onFilterChange(null) }, kind = UiButtonKind.Ghost, compact = true)
                }
            }
            Spacer(Modifier.height(4.dp))
            BasicText(
                when {
                    categoryFilter == null && query.isBlank() -> "全部方向 · 按子类分组 · 最近与收藏置顶"
                    categoryFilter == null -> "搜索「${query.trim()}」· ${filtered.size} 个结果"
                    query.isNotBlank() -> "$dirName · 搜索「${query.trim()}」· ${filtered.size} 个结果"
                    else -> "$dirName · ${filtered.size} 个工具"
                },
                style = TextStyle(color = p.subText, fontSize = 11.sp),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(10.dp))
            InputField(value = query, onValueChange = { query = it }, placeholder = "搜索工具名 / id / 描述…")
            if (query.isNotBlank()) {
                Spacer(Modifier.height(6.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    BasicText(
                        "关键词「${query.trim()}」",
                        style = TextStyle(color = p.accent2, fontSize = 11.sp),
                        modifier = Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    UiButton("清空搜索", onClick = { query = "" }, kind = UiButtonKind.Ghost, compact = true)
                }
            }
            Spacer(Modifier.height(6.dp))
            LazyColumn(state = listState, modifier = Modifier.fillMaxSize()) {
                // 第 23 轮体验打磨：搜索/筛选没有结果时给空状态提示（此前左列一片空白，右侧还停在旧提示）
                if (rows.isEmpty()) {
                    item {
                        EmptyState(
                            title = if (query.isNotBlank()) "没有匹配的工具" else "这个方向暂无可用工具",
                            hint = if (query.isNotBlank()) "换个关键词，或点「清空搜索」回到全部工具" else "稍后再来看看",
                        )
                    }
                }
                itemsIndexed(rows) { _, row ->
                    val t = row.tool
                    if (t == null) {
                        val sub = row.sub
                        if (sub != null) {
                            Row(
                                Modifier.fillMaxWidth().padding(start = 6.dp, top = 10.dp, bottom = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Box(Modifier.size(4.dp).clip(RoundedCornerShape(999.dp)).background(p.accent2.copy(alpha = 0.85f)))
                                Spacer(Modifier.width(6.dp))
                                BasicText(
                                    sub,
                                    style = TextStyle(color = p.subText, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.3.sp),
                                )
                            }
                        } else {
                            val cat = row.cat ?: ""
                            Row(Modifier.fillMaxWidth().padding(top = 12.dp, bottom = 4.dp, start = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                                DirectionBadge(cat, 20.dp)
                                Spacer(Modifier.width(7.dp))
                                BasicText(
                                    manifest.directions.firstOrNull { it.id == cat }?.name ?: cat,
                                    style = TextStyle(color = p.subText, fontSize = 12.sp, fontWeight = FontWeight.SemiBold),
                                )
                            }
                        }
                    } else {
                        ToolListRow(tool = t, selected = t.id == selectedId, favorite = t.id in favorites) { if (t.id == selectedId) detailNonce++ else selectedId = t.id }
                    }
                }
            }
        }
        // ---- 右列：工具详情（整列滚动；第 51 轮 v1.13.4 修 bug：按 selectedId key 重建滚动容器，切工具必回到顶部） ----
        key(selectedId, detailNonce) {
            Column(Modifier.weight(1f).fillMaxHeight()) {
                if (tool == null) {
                    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                        EmptyState(
                            title = if (query.isNotBlank() && rows.isEmpty()) "没有匹配「${query.trim()}」的工具" else "在左侧选一个工具",
                            hint = if (query.isNotBlank() && rows.isEmpty()) "换个关键词，或点「清空搜索」回到全部工具" else "选择后这里会显示说明、参数表单、等价命令行与运行输出",
                            modifier = Modifier.padding(top = 48.dp),
                        )
                    }
                } else {
                    ToolDetail(tool, runnerPort, runnerToken, noPersist, onRunFinished, isFavorite = tool.id in favorites, onToggleFavorite = { onToggleFavorite(tool.id) })
                }
            }
        }
    }
}

/** 工具列表单行：选中时靛蓝底 + 左边渐变指示条，悬停时表面层提亮。 */
@Composable
private fun ToolListRow(tool: ToolSpec, selected: Boolean, favorite: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val pressed by interaction.collectIsPressedAsState()
    val shape = RoundedCornerShape(9.dp)
    val bg by animateColorAsState(
        when {
            selected -> p.selectedBg
            hovered -> p.surfaceHover
            else -> Color.Transparent
        },
        tween(150),
        label = "toolRowBg",
    )
    val border by animateColorAsState(
        when {
            selected -> p.accent.copy(alpha = 0.42f)
            hovered -> p.cardBorder.copy(alpha = 0.8f)
            else -> Color.Transparent
        },
        tween(150),
        label = "toolRowBorder",
    )
    // 第 48 轮（v1.13.1）动效打磨：悬停时左侧指示条渐显 + 按下弹性压缩
    val indicator by animateColorAsState(
        when {
            selected -> p.accent
            hovered -> p.accent.copy(alpha = 0.35f)
            else -> Color.Transparent
        },
        tween(150),
        label = "toolRowIndicator",
    )
    val pressScale by animateFloatAsState(
        targetValue = if (pressed) 0.985f else 1f,
        animationSpec = spring(dampingRatio = 0.5f, stiffness = Spring.StiffnessMediumLow),
        label = "toolRowPress",
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp)
            .graphicsLayer { scaleX = pressScale; scaleY = pressScale }
            .clip(shape)
            .background(bg)
            .border(1.dp, border, shape)
            .clickable(interactionSource = interaction, indication = null, onClick = onClick)
            .padding(horizontal = 9.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier
                .width(3.dp)
                .height(16.dp)
                .clip(RoundedCornerShape(999.dp))
                .background(indicator)
        )
        Spacer(Modifier.width(8.dp))
        Column(Modifier.weight(1f)) {
            BasicText(
                tool.name,
                style = TextStyle(
                    color = if (selected) p.text else if (hovered) p.text else p.text.copy(alpha = 0.86f),
                    fontSize = 13.sp,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(2.dp))
            BasicText(
                tool.id,
                style = TextStyle(
                    color = if (selected) p.subText else p.placeholder,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (favorite) {
            Spacer(Modifier.width(6.dp))
            BasicText("★", style = TextStyle(color = p.warning, fontSize = 11.sp))
        }
    }
}

/**
 * 下拉选择（第 19 轮修过 Popup 宽度约束；第 44 轮改为深色科技感样式）。
 */
@Composable
private fun SelectDropdown(
    options: List<ArgOption>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    defaultLabel: String = "默认（不传）",
    modifier: Modifier = Modifier,
) {
    val p = LocalPalette.current
    val density = LocalDensity.current
    var open by remember { mutableStateOf(false) }
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val cur = if (selectedIndex in options.indices) selectedIndex else -1
    val curLabel = if (cur >= 0) options[cur].label else defaultLabel
    val shape = RoundedCornerShape(9.dp)
    val border by animateColorAsState(if (open) p.accent else if (hovered) p.accent.copy(alpha = 0.45f) else p.fieldBorder, tween(140), label = "selBorder")
    Box(modifier) {
        Row(
            Modifier
                .fillMaxWidth()
                .clip(shape)
                .background(p.fieldBg)
                .border(1.dp, border, shape)
                .clickable(interactionSource = interaction, indication = null) { open = !open }
                .padding(horizontal = 11.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            BasicText(
                curLabel,
                style = TextStyle(color = p.text, fontSize = 13.sp),
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.width(6.dp))
            BasicText(if (open) "▴" else "▾", style = TextStyle(color = p.subText, fontSize = 12.sp))
        }
        if (open) {
            Popup(
                alignment = Alignment.TopStart,
                offset = IntOffset(0, with(density) { 42.dp.roundToPx() }),
                onDismissRequest = { open = false },
                properties = PopupProperties(focusable = true),
            ) {
                Column(
                    Modifier
                        // Popup 的约束是整窗宽度：不设上限会让选项行撑满整窗（r19 实拍发现），这里钉死菜单宽 260~380dp
                        .widthIn(min = 260.dp, max = 380.dp)
                        .heightIn(max = 320.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(p.surfaceHigh)
                        .border(1.dp, p.cardBorder, RoundedCornerShape(12.dp))
                        .verticalScroll(rememberScrollState())
                        .padding(vertical = 4.dp),
                ) {
                    val items = ArrayList<Pair<Int, String>>(options.size + 1)
                    items.add(-1 to defaultLabel)
                    options.forEachIndexed { i, o -> items.add(i to o.label) }
                    items.forEach { (idx, text) ->
                        val active = idx == cur
                        val itemInteraction = remember(idx) { MutableInteractionSource() }
                        val itemHovered by itemInteraction.collectIsHoveredAsState()
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .background(
                                    when {
                                        active -> p.selectedBg
                                        itemHovered -> p.surfaceHover
                                        else -> Color.Transparent
                                    }
                                )
                                .clickable(interactionSource = itemInteraction, indication = null) {
                                    onSelect(idx)
                                    open = false
                                }
                                .padding(horizontal = 12.dp, vertical = 9.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            BasicText(
                                if (active) "✓" else " ",
                                style = TextStyle(color = p.accent, fontSize = 12.sp, fontWeight = FontWeight.Bold),
                                modifier = Modifier.width(14.dp),
                            )
                            BasicText(
                                text,
                                style = TextStyle(
                                    color = if (active) p.accent else p.text,
                                    fontSize = 13.sp,
                                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                ),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            }
        }
    }
}

// 第 43 轮（v1.10.1）：表单默认值统一从 manifest 初始化（含 check 默认勾选与 select 默认选项），「重置参数」也复用同一套逻辑
private fun initialValues(tool: ToolSpec): Map<String, String> = mutableMapOf<String, String>().apply {
    tool.args.forEach { a -> if (a.type != "select" && a.type != "check" && !a.default.isNullOrEmpty()) put(a.key, a.default!!) }
}

private fun initialChecks(tool: ToolSpec): Map<String, Boolean> = mutableMapOf<String, Boolean>().apply {
    tool.args.forEach { a ->
        if (a.type == "check") {
            val v = a.default?.trim()?.lowercase()
            if (v == "true" || v == "1" || v == "yes") put(a.key, true)
        }
    }
}

private fun initialSelects(tool: ToolSpec): Map<String, Int> = mutableMapOf<String, Int>().apply {
    tool.args.forEach { a ->
        if (a.type == "select" && !a.default.isNullOrEmpty()) {
            val idx = a.options.indexOfFirst { it.value == a.default }
            if (idx >= 0) put(a.key, idx)
        }
    }
}

/** 大输出只显示尾部 N 行，避免把整段十万行日志塞进 Compose 文本导致界面卡死；复制输出仍是完整内容。 */
private fun tailForDisplay(text: String, maxLines: Int): String {
    val body = text.trimEnd()
    val lines = body.lines()
    if (lines.size <= maxLines) return body
    return "… 已省略前 ${lines.size - maxLines} 行（复制输出仍为完整内容）\n" + lines.takeLast(maxLines).joinToString("\n")
}

/** 自定义开关（参数 check 用）：轨道颜色 + 滑块 160ms 缓动，点击整行切换。 */
@Composable
private fun TechSwitch(checked: Boolean, onChange: () -> Unit, text: String) {
    val p = LocalPalette.current
    val thumb by animateDpAsState(if (checked) 16.dp else 2.dp, tween(160), label = "switchThumb")
    val track by animateColorAsState(if (checked) p.accent else p.cardBorder, tween(160), label = "switchTrack")
    val shape = RoundedCornerShape(9.dp)
    Row(
        Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(p.fieldBg)
            .border(1.dp, if (checked) p.accent.copy(alpha = 0.38f) else p.fieldBorder, shape)
            .clickable(onClick = onChange)
            .padding(horizontal = 11.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier.width(34.dp).height(20.dp).clip(RoundedCornerShape(999.dp)).background(track),
            contentAlignment = Alignment.CenterStart,
        ) {
            Box(Modifier.offset(x = thumb).size(16.dp).clip(RoundedCornerShape(999.dp)).background(Color.White))
        }
        Spacer(Modifier.width(10.dp))
        BasicText(text, style = TextStyle(color = p.text, fontSize = 12.sp))
    }
}

/** 代码/输出块：等宽字体 + 深色底 + 可选中文本。 */
@Composable
private fun CodeBlock(text: String, borderColor: Color = LocalPalette.current.cardBorder) {
    val p = LocalPalette.current
    Box(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(p.fieldBg)
            .border(1.dp, borderColor, RoundedCornerShape(10.dp))
            .padding(12.dp)
    ) {
        SelectionContainer { Mono(text) }
    }
}

/** 第 51 轮（v1.13.4）：单个参数控件（标签 + 必填 + flag + 输入控件），供两列参数网格复用。 */
@Composable
private fun ArgField(
    a: ArgSpec,
    values: MutableMap<String, String>,
    checks: MutableMap<String, Boolean>,
    selects: MutableMap<String, Int>,
) {
    val p = LocalPalette.current
    Row(verticalAlignment = Alignment.CenterVertically) {
        BasicText(a.label, style = TextStyle(color = p.text, fontSize = 12.sp, fontWeight = FontWeight.Medium), maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
        if (a.required) {
            Spacer(Modifier.width(5.dp))
            Pill("必填", p.danger)
        }
        Spacer(Modifier.weight(1f))
        MonoChip(if (a.positional) "位置参数" else a.flag)
    }
    Spacer(Modifier.height(6.dp))
    when (a.type) {
        "check" -> {
            val on = checks[a.key] == true
            TechSwitch(checked = on, onChange = { checks[a.key] = !on }, text = if (on) "已开启" else "未开启")
        }
        "select" -> {
            SelectDropdown(
                options = a.options,
                selectedIndex = selects[a.key] ?: -1,
                onSelect = { selects[a.key] = it },
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(6.dp))
            // 第 51 轮：下拉只是固定预设；下面永远提供自由输入框，填任意字符/表名/列名/引号等，非空时覆盖预设，防止实际题目里的变数
            InputField(
                value = values[a.key] ?: "",
                onValueChange = { values[a.key] = it },
                placeholder = "自定义输入（可选，填了覆盖上面的固定选项）",
            )
        }
        "textarea" -> {
            InputField(
                value = values[a.key] ?: "",
                onValueChange = { values[a.key] = it },
                placeholder = a.placeholder ?: if (a.required) "必填（可多行）" else "",
                singleLine = false,
                minLines = 4,
            )
        }
        "file", "filelist" -> {
            FileField(
                value = values[a.key] ?: "",
                onValueChange = { values[a.key] = it },
                multi = a.type == "filelist",
                placeholder = a.placeholder ?: if (a.required) "文件路径（可选文件或直接拖进来）" else "",
            )
        }
        else -> {
            InputField(
                value = values[a.key] ?: "",
                onValueChange = { values[a.key] = it },
                placeholder = a.placeholder ?: if (a.required) "必填" else "",
            )
        }
    }
}

/** 第 51 轮（v1.13.4）：把「接着该干什么」写进固定头部，跑完输出后也能一眼看到下一步。 */
private fun nextStepHint(tool: ToolSpec, values: Map<String, String>, selects: Map<String, Int>): String? {
    fun choice(key: String): String {
        val arg = tool.args.firstOrNull { it.key == key } ?: return values[key].orEmpty()
        val idx = selects[key] ?: -1
        return if (idx in arg.options.indices) arg.options[idx].value else (values[key] ?: "")
    }
    return when (tool.id) {
        "orderby_probe" -> "记下报错前的列数/报错位置，下一步用 union_probe 找哪几列会回显。"
        "union_probe" -> "记下回显列序号，下一步用 union_extract 先枚举表名（取什么=tables）。"
        "bool_compare", "bool_engine", "bool_probe" -> "先用探测/比较确认布尔盲注成立，再用引擎按条件逐字符猜解目标字段，拿到 flag 去工作台提交。"
        "time_calibrate", "time_engine", "time_probe" -> "先用校准测出延迟基线，再用时间引擎猜字符；输出拿到 flag 后去工作台提交。"
        "union_extract" -> {
            val table = values["table"].orEmpty().ifBlank { "<表名>" }
            when (choice("what").lowercase()) {
                "tables", "" -> "下一步：把「取什么」切到「列名 (columns)」，表名填刚看到的表（如 secrets / users），点 ▶ 运行 枚举列。"
                "columns" -> "下一步：切「取什么=数据 (values)」，表名保持 $table，列名填刚列出的字段（如 username / password），点 ▶ 运行 取内容。"
                "values" -> "下一步：在输出里找 flag{...} 或关键字段；拿到后切到「工作台」提交，或对照题解检查是否需要换表/换列。"
                else -> "先枚举表名（tables），再对目标表跑 columns 找列名，最后用 values 逐列取数据。"
            }
        }
        "dir_scan", "dir_brute" -> "看输出里的状态码/长度异常项，挑出隐藏目录或备份文件；找到入口后换对应 Web 工具继续。"
        else -> null
    }
}

@Composable
private fun ToolDetail(
    tool: ToolSpec,
    runnerPort: Int,
    runnerToken: String,
    noPersist: Boolean,
    onRunFinished: () -> Unit,
    isFavorite: Boolean = false,
    onToggleFavorite: () -> Unit = {},
) {
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    val toolKey = tool.id
    val values = remember(toolKey) { mutableStateMapOf<String, String>().apply { putAll(initialValues(tool)) } }
    val checks = remember(toolKey) { mutableStateMapOf<String, Boolean>().apply { putAll(initialChecks(tool)) } }
    val selects = remember(toolKey) { mutableStateMapOf<String, Int>().apply { putAll(initialSelects(tool)) } }
    var showAdvanced by remember(toolKey) { mutableStateOf(false) }
    var running by remember(toolKey) { mutableStateOf(false) }
    var outcome by remember(toolKey) { mutableStateOf<RunOutcome?>(null) }
    // 第 51 轮（v1.13.4）：把运行逻辑提成 startRun，详情页头部固定放「▶ 运行」主按钮，参数多时也不用滚到底找按钮
    val startRun: () -> Unit = {
        if (!running) {
            val args = buildCliArgs(tool, values, checks, selects)
            running = true
            outcome = null
            scope.launch {
                val r = withContext(Dispatchers.IO) {
                    if (runnerPort == 0) {
                        RunOutcome(false, -1, false, 0, "", "", "", "runner 未启动")
                    } else {
                        RunnerClient.run(runnerPort, runnerToken, tool.id, args)
                    }
                }
                outcome = r
                running = false
                onRunFinished()
            }
        }
    }

    // ---- 第 51 轮（v1.13.4）：头部固定不滚动（标题+描述+下一步+运行始终可见），下方内容单独滚动 ----
    Column(Modifier.fillMaxSize()) {
    Row(verticalAlignment = Alignment.Top) {
        DirectionBadge(tool.category, 44.dp)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                BasicText(
                    tool.name,
                    style = TextStyle(color = p.text, fontSize = 24.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.4.sp),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                Spacer(Modifier.width(8.dp))
                Pill(tool.category.uppercase(), badgeColor(tool.category))
            }
            Spacer(Modifier.height(5.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                MonoChip(tool.id, color = p.accent)
                Spacer(Modifier.width(8.dp))
                BasicText(
                    tool.source.ifBlank { tool.kit.ifBlank { "原创" } },
                    style = TextStyle(color = p.subText, fontSize = 11.sp),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.height(8.dp))
            BasicText(tool.desc, style = TextStyle(color = p.subText, fontSize = 13.sp, lineHeight = 20.sp))
        }
        Spacer(Modifier.width(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            // 第 51 轮（v1.13.4）：主操作「▶ 运行」固定在标题区，打开工具即可看到，不必滚过参数表单
            UiButton(
                text = if (running) "运行中…" else if (runnerPort == 0) "runner 未启动" else "▶ 运行",
                enabled = !running && runnerPort != 0,
                kind = UiButtonKind.Primary,
                compact = true,
                onClick = startRun,
            )
            // 第 29 轮（v1.0.0）：收藏按钮（★ 置顶到左侧「★ 收藏」分组）
            UiButton(
                text = if (isFavorite) "★ 已收藏" else "☆ 收藏",
                onClick = onToggleFavorite,
                kind = if (isFavorite) UiButtonKind.Secondary else UiButtonKind.Ghost,
                compact = true,
            )
        }
    }
    val hintText = nextStepHint(tool, values, selects)
    if (hintText != null) {
        Spacer(Modifier.height(8.dp))
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
            Pill("下一步", p.accent)
            Spacer(Modifier.width(8.dp))
            BasicText(hintText, style = TextStyle(color = p.accent, fontSize = 12.sp, lineHeight = 17.sp), maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
        }
    }
    Spacer(Modifier.height(8.dp))
    Box(Modifier.fillMaxWidth().height(1.dp).background(p.cardBorder.copy(alpha = 0.55f)))
    Spacer(Modifier.height(10.dp))
    val bodyScroll = rememberScrollState()
    Column(Modifier.weight(1f).fillMaxWidth().verticalScroll(bodyScroll)) {
    if (tool.status != "ready") {
        TechCard(modifier = Modifier.fillMaxWidth()) {
            BasicText("这个工具是计划项（${tool.status}），脚本还没落地。", style = TextStyle(color = p.warning, fontSize = 13.sp))
        }
    } else {
    // ---- 参数配置 ----
    val visible = tool.args.filter { showAdvanced || !it.advanced }
    if (tool.args.isNotEmpty()) {
        TechCard(modifier = Modifier.fillMaxWidth()) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    BasicText("参数配置", style = TextStyle(color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.5.sp))
                    Spacer(Modifier.height(3.dp))
                    BasicText(
                        "必填 ${tool.args.count { it.required }} 项 · 高级 ${tool.args.count { it.advanced }} 项 · 默认值已从清单载入",
                        style = TextStyle(color = p.subText, fontSize = 11.sp),
                    )
                }
                // 第 33 轮（v1.4.0）工具页体验：一键重置参数回默认值
                UiButton(
                    text = "重置参数",
                    kind = UiButtonKind.Ghost,
                    compact = true,
                    onClick = {
                        values.clear(); checks.clear(); selects.clear()
                        values.putAll(initialValues(tool)); checks.putAll(initialChecks(tool)); selects.putAll(initialSelects(tool))
                    },
                )
            }
            Spacer(Modifier.height(12.dp))
            if (visible.isEmpty()) {
                BasicText("高级参数已全部收起：点下方「高级选项」展开。", style = TextStyle(color = p.subText, fontSize = 12.sp))
            }
            run {
                // 第 51 轮（v1.13.4）：参数默认两列紧凑排列（textarea/file 占整行），首屏可完整看到文字输入框
                val argRows: List<List<ArgSpec>> = run {
                    val out = mutableListOf<List<ArgSpec>>()
                    var i = 0
                    val fullTypes = setOf("textarea", "file", "filelist")
                    while (i < visible.size) {
                        val cur = visible[i]
                        val nxt = visible.getOrNull(i + 1)
                        if (cur.type in fullTypes || nxt == null || nxt.type in fullTypes) {
                            out.add(listOf(cur)); i += 1
                        } else {
                            out.add(listOf(cur, nxt)); i += 2
                        }
                    }
                    out
                }
                Column(Modifier.fillMaxWidth()) {
                    argRows.forEachIndexed { rIdx, rowArgs ->
                        if (rIdx > 0) Spacer(Modifier.height(12.dp))
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                            rowArgs.forEach { a ->
                                Column(Modifier.weight(1f)) {
                                    ArgField(a, values, checks, selects)
                                }
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(14.dp))
    }

    // ---- 运行按钮 + 高级选项 ----
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
        val runLeading: (@Composable () -> Unit)? = if (running) {
            { PulseDot(Color(0xFF070A0F), size = 5.dp) }
        } else null
        UiButton(
            text = if (running) "运行中…" else if (runnerPort == 0) "runner 未启动" else "运行",
            enabled = !running && runnerPort != 0,
            leading = runLeading,
            onClick = startRun,
        )
        if (tool.args.any { it.advanced }) {
            UiButton(
                text = if (showAdvanced) "收起高级选项 ▴" else "高级选项 ▾",
                kind = UiButtonKind.Secondary,
                onClick = { showAdvanced = !showAdvanced },
            )
        }
    }
    Spacer(Modifier.height(12.dp))

    // ---- 等价命令行 ----
    TechCard(modifier = Modifier.fillMaxWidth(), padding = PaddingValues(14.dp)) {
        val shown = buildCliArgs(tool, values, checks, selects)
        val cmdText = buildCommandPreview(tool.entry, shown)
        var copied by remember(toolKey, cmdText) { mutableStateOf(false) }
        Row(verticalAlignment = Alignment.CenterVertically) {
            BasicText("等价命令行", style = TextStyle(color = p.text, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.3.sp))
            Spacer(Modifier.weight(1f))
            // 第 29 轮（v1.0.0）：一键复制等价命令行（终端里直接粘贴运行）
            UiButton(
                text = if (copied) "已复制 ✓" else "复制命令",
                kind = UiButtonKind.Ghost,
                compact = true,
                onClick = {
                    copied = runCatching {
                        java.awt.Toolkit.getDefaultToolkit().systemClipboard.setContents(java.awt.datatransfer.StringSelection(cmdText), null)
                        true
                    }.getOrDefault(false)
                },
            )
        }
        Spacer(Modifier.height(8.dp))
        CodeBlock(cmdText)
    }
    Spacer(Modifier.height(12.dp))

    // ---- 运行输出 ----
    val o = outcome
    if (o != null) {
        TechCard(modifier = Modifier.fillMaxWidth(), borderAccent = o.error == null && o.exitCode == 0 && !o.timedOut) {
            if (o.error != null) {
                Pill("请求失败", p.danger)
                Spacer(Modifier.height(8.dp))
                BasicText("请求失败：${o.error}", style = TextStyle(color = p.danger, fontSize = 13.sp))
            } else {
                var copiedOut by remember(toolKey, o) { mutableStateOf(false) }
                val (statusText, statusColor) = when {
                    o.timedOut -> "超时被终止" to p.warning
                    o.exitCode == 0 -> "执行成功 · exit 0" to p.success
                    else -> "退出码 ${o.exitCode}" to p.warning
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Pill(statusText, statusColor)
                    Spacer(Modifier.width(10.dp))
                    BasicText("${o.durationMs} ms", style = TextStyle(color = p.subText, fontSize = 12.sp, fontFamily = FontFamily.Monospace))
                    Spacer(Modifier.weight(1f))
                    if (o.stdout.isNotEmpty() || o.stderr.isNotEmpty()) {
                        // 第 33 轮（v1.4.0）工具页体验：一键复制运行输出
                        UiButton(
                            text = if (copiedOut) "已复制输出 ✓" else "复制输出",
                            kind = UiButtonKind.Ghost,
                            compact = true,
                            onClick = {
                                val txt = listOf(o.stdout.trimEnd(), o.stderr.trimEnd()).filter { it.isNotEmpty() }.joinToString("\n")
                                copiedOut = runCatching {
                                    java.awt.Toolkit.getDefaultToolkit().systemClipboard.setContents(java.awt.datatransfer.StringSelection(txt), null)
                                    true
                                }.getOrDefault(false)
                            },
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                if (o.stdout.isNotEmpty()) CodeBlock(tailForDisplay(o.stdout, 300))
                if (o.stderr.isNotEmpty()) {
                    if (o.stdout.isNotEmpty()) Spacer(Modifier.height(8.dp))
                    BasicText("STDERR", style = TextStyle(color = p.danger, fontSize = 10.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 1.sp))
                    Spacer(Modifier.height(4.dp))
                    CodeBlock(tailForDisplay(o.stderr, 120), borderColor = p.danger.copy(alpha = 0.30f))
                }
                if (o.runDir.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    BasicText("任务目录：${o.runDir}", style = TextStyle(color = p.placeholder, fontSize = 11.sp, fontFamily = FontFamily.Monospace), maxLines = 1, overflow = TextOverflow.Ellipsis)
                } else if (noPersist) {
                    Spacer(Modifier.height(8.dp))
                    BasicText("任务目录：不落盘（临时目录已按设置清理）", style = TextStyle(color = p.placeholder, fontSize = 11.sp))
                }
            }
        }
    }
    // ---- 第 51 轮（v1.13.4）：三栏说明后置，首屏优先展示参数输入框 ----
    // ---- 说明三栏：什么时候用 / 需要准备什么 / 会得到什么 ----
    val metaItems = listOf("什么时候用" to tool.whenText, "需要准备什么" to tool.need, "会得到什么" to tool.got).filter { it.second.isNotBlank() }
    if (metaItems.isNotEmpty()) {
        TechCard(modifier = Modifier.fillMaxWidth(), padding = PaddingValues(0.dp)) {
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                val wideMeta = maxWidth >= 520.dp
                if (wideMeta) {
                    Row(Modifier.fillMaxWidth().padding(16.dp), horizontalArrangement = Arrangement.spacedBy(18.dp)) {
                        metaItems.forEach { (title, body) ->
                            Column(Modifier.weight(1f)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Box(Modifier.size(4.dp).clip(RoundedCornerShape(999.dp)).background(p.accent2))
                                    Spacer(Modifier.width(6.dp))
                                    BasicText(title, style = TextStyle(color = p.accent, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.3.sp))
                                }
                                Spacer(Modifier.height(6.dp))
                                BasicText(body, style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp))
                            }
                        }
                    }
                } else {
                    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        metaItems.forEach { (title, body) ->
                            Column {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Box(Modifier.size(4.dp).clip(RoundedCornerShape(999.dp)).background(p.accent2))
                                    Spacer(Modifier.width(6.dp))
                                    BasicText(title, style = TextStyle(color = p.accent, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.3.sp))
                                }
                                Spacer(Modifier.height(5.dp))
                                BasicText(body, style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp))
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(12.dp))
    }

    Spacer(Modifier.height(16.dp))
    }
    }
    }
}

// ---------------------------------------------------------------------------
// 设置
// ---------------------------------------------------------------------------
@Composable
private fun ChoiceChip(text: String, selected: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val shape = RoundedCornerShape(9.dp)
    val bg by animateColorAsState(
        when {
            selected -> p.selectedBg
            hovered -> p.surfaceHover
            else -> Color.Transparent
        },
        tween(160),
        label = "choiceBg",
    )
    val border by animateColorAsState(if (selected) p.accent.copy(alpha = 0.55f) else p.cardBorder, tween(160), label = "choiceBorder")
    Row(
        modifier = Modifier
            .clip(shape)
            .background(bg)
            .border(1.dp, border, shape)
            .clickable(interactionSource = interaction, indication = null, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (selected) {
            Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(p.accent))
            Spacer(Modifier.width(7.dp))
        }
        BasicText(
            text,
            style = TextStyle(
                color = if (selected) p.text else p.subText,
                fontSize = 12.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            ),
        )
    }
}

@Composable
private fun SettingsCardTitle(title: String, trailing: (@Composable () -> Unit)? = null) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        BasicText(
            title,
            style = TextStyle(color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.2.sp),
            modifier = Modifier.weight(1f),
        )
        if (trailing != null) trailing()
    }
}

@Composable
fun SettingsPage(
    manifest: ManifestData?,
    runnerPort: Int,
    scriptsDir: File,
    runsDir: File,
    themeMode: ThemeMode,
    onThemeMode: (ThemeMode) -> Unit,
    pythonPath: String,
    onPythonPath: (String) -> Unit,
    noPersist: Boolean,
    onNoPersist: (Boolean) -> Unit,
    flagRecords: List<FlagRecord> = emptyList(),
    onClearFlags: () -> Unit = {},
) {
    val p = LocalPalette.current
    var confirmClear by remember { mutableStateOf(false) }
    PageScroll {
        AnimatedEntrance(0) {
            Column {
                BasicText(
                    "SETTINGS",
                    style = TextStyle(color = p.accent, fontSize = 10.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 2.sp),
                )
                Spacer(Modifier.height(10.dp))
                BasicText(
                    "设置",
                    style = TextStyle(color = p.text, fontSize = 32.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.5.sp),
                )
                Spacer(Modifier.height(8.dp))
                BasicText(
                    "外观、运行时与学习记录都集中在这里。",
                    style = TextStyle(color = p.subText, fontSize = 13.sp, lineHeight = 21.sp),
                )
            }
        }
        Spacer(Modifier.height(20.dp))

        // 外观：主题三选（T08，接 ThemeController）
        AnimatedEntrance(1) {
            TechCard(modifier = Modifier.fillMaxWidth()) {
                SettingsCardTitle("外观")
                Spacer(Modifier.height(4.dp))
                BasicText("主题：${themeMode.label}（切换后立即生效）", style = TextStyle(color = p.subText, fontSize = 12.sp))
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    ThemeMode.entries.forEach { m ->
                        ChoiceChip(text = m.label, selected = m == themeMode) { onThemeMode(m) }
                    }
                }
            }
        }
        Spacer(Modifier.height(14.dp))

        // 运行时：Python 自动探测 + 手动指定路径（T08）；v1.9.2：探测放到 IO 线程并做 250ms 防抖，输入路径不再卡界面
        val manual = pythonPath.trim()
        var probe by remember { mutableStateOf<PythonProbe.Probe?>(null) }
        LaunchedEffect(manual) {
            delay(250)
            probe = withContext(Dispatchers.IO) { PythonProbe.detect(manual.ifEmpty { null }) }
        }
        AnimatedEntrance(2) {
            TechCard(modifier = Modifier.fillMaxWidth()) {
                val pr = probe
                SettingsCardTitle("运行时") {
                    when {
                        pr == null -> Pill("检测中", p.placeholder)
                        pr.found -> Pill("已找到", p.success)
                        else -> Pill("未找到", p.danger)
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(
                            when {
                                pr == null -> p.placeholder
                                pr.found -> p.success
                                else -> p.danger
                            }
                        )
                    )
                    Spacer(Modifier.width(8.dp))
                    BasicText(
                        when {
                            pr == null -> "正在检测 Python…"
                            pr.found -> "Python：${pr.version}（${pr.command.joinToString(" ")}）"
                            else -> pr.hint
                        },
                        style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp),
                    )
                }
                Spacer(Modifier.height(14.dp))
                BasicText("手动指定 python.exe 路径（留空 = 自动探测）", style = TextStyle(color = p.subText, fontSize = 12.sp))
                Spacer(Modifier.height(6.dp))
                InputField(
                    value = pythonPath,
                    onValueChange = onPythonPath,
                    placeholder = "C:\\Python313\\python.exe",
                )
                Spacer(Modifier.height(7.dp))
                BasicText(
                    "当前生效：${if (manual.isEmpty()) "自动探测" else manual}",
                    style = TextStyle(color = p.placeholder, fontSize = 11.sp),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        Spacer(Modifier.height(14.dp))

        AnimatedEntrance(3) {
            TechCard(modifier = Modifier.fillMaxWidth()) {
                SettingsCardTitle("本地 runner") {
                    Pill(if (runnerPort > 0) "运行中" else "未启动", if (runnerPort > 0) p.success else p.danger)
                }
                Spacer(Modifier.height(10.dp))
                BasicText(
                    if (runnerPort > 0) "http://127.0.0.1:$runnerPort（随机端口 + 每次启动随机 token，仅本机可访问）"
                    else "未启动（端口被占用或初始化失败）",
                    style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp),
                )
            }
        }
        Spacer(Modifier.height(14.dp))

        AnimatedEntrance(4) {
            TechCard(modifier = Modifier.fillMaxWidth()) {
                SettingsCardTitle("工作目录")
                Spacer(Modifier.height(12.dp))
                BasicText("脚本目录", style = TextStyle(color = p.placeholder, fontSize = 11.sp))
                Spacer(Modifier.height(3.dp))
                BasicText(
                    scriptsDir.absolutePath,
                    style = TextStyle(color = p.mono, fontSize = 11.sp, fontFamily = FontFamily.Monospace),
                )
                Spacer(Modifier.height(10.dp))
                BasicText("任务目录", style = TextStyle(color = p.placeholder, fontSize = 11.sp))
                Spacer(Modifier.height(3.dp))
                BasicText(
                    runsDir.absolutePath + "（runs/run-<时间戳>-<随机>/）",
                    style = TextStyle(color = p.mono, fontSize = 11.sp, fontFamily = FontFamily.Monospace, lineHeight = 17.sp),
                )
                Spacer(Modifier.height(10.dp))
                BasicText(
                    if (manifest != null) {
                        "工具清单：${manifest.tools.size} 条（可用 ${manifest.readyCount} · 计划中 ${manifest.plannedCount}）"
                    } else {
                        "工具清单：未加载（找不到 scripts/manifest.json）"
                    },
                    style = TextStyle(color = p.subText, fontSize = 12.sp),
                )
                Spacer(Modifier.height(16.dp))
                Box(Modifier.fillMaxWidth().height(1.dp).background(p.cardBorder.copy(alpha = 0.6f)))
                Spacer(Modifier.height(14.dp))
                TechSwitch(
                    checked = noPersist,
                    onChange = { onNoPersist(!noPersist) },
                    text = "不落盘敏感输入（新任务放系统临时目录，跑完即删）",
                )
            }
        }
        Spacer(Modifier.height(14.dp))

        // 第 32 轮（v1.3.0）：学习记录（flag 提交记录管理，设置/关于页）
        AnimatedEntrance(5) {
            TechCard(modifier = Modifier.fillMaxWidth()) {
                SettingsCardTitle("学习记录（Flag 提交）") {
                    Pill("${flagRecords.size} 个", p.accent2)
                }
                Spacer(Modifier.height(6.dp))
                BasicText(
                    "已提交 flag：${flagRecords.size} 个（保存在 lab_flags.json；工作台可提交，这里可一键清空）",
                    style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp),
                )
                flagRecords.takeLast(5).reversed().forEach { r ->
                    Spacer(Modifier.height(6.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(4.dp).clip(RoundedCornerShape(999.dp)).background(p.success))
                        Spacer(Modifier.width(8.dp))
                        BasicText(
                            "${r.title}（${r.challengeId}）",
                            style = TextStyle(color = p.text, fontSize = 12.sp),
                            modifier = Modifier.weight(1f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Spacer(Modifier.width(8.dp))
                        BasicText(
                            r.flag,
                            style = TextStyle(color = p.subText, fontSize = 11.sp, fontFamily = FontFamily.Monospace),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                Spacer(Modifier.height(14.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    UiButton(
                        text = if (confirmClear) "再点一次确认清空（不可撤销）" else "清空提交记录（含靶场进度）",
                        kind = if (confirmClear) UiButtonKind.Danger else UiButtonKind.Secondary,
                        compact = true,
                        onClick = {
                            if (!confirmClear) {
                                confirmClear = true
                            } else {
                                confirmClear = false
                                onClearFlags()
                            }
                        },
                    )
                    if (confirmClear) {
                        UiButton("取消", onClick = { confirmClear = false }, kind = UiButtonKind.Ghost, compact = true)
                    }
                }
                if (confirmClear) {
                    Spacer(Modifier.height(7.dp))
                    BasicText("⚠ 再次点击将清空本地 flag 记录，并把靶场进度归零。", style = TextStyle(color = p.danger, fontSize = 11.sp))
                }
            }
        }
        Spacer(Modifier.height(14.dp))

        AnimatedEntrance(6) {
            TechCard(modifier = Modifier.fillMaxWidth()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Image(
                        painter = painterResource("ctfkit_256.png"),
                        contentDescription = "CTFkit",
                        modifier = Modifier.size(48.dp).clip(RoundedCornerShape(12.dp)),
                    )
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        BasicText("关于 CTFkit", style = TextStyle(color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.2.sp))
                        Spacer(Modifier.height(3.dp))
                        BasicText("v1.14.0 · 作者 axiuci · © 2026 axiuci", style = TextStyle(color = p.subText, fontSize = 12.sp))
                    }
                    Pill("MIT", p.accent2)
                }
                Spacer(Modifier.height(14.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Pill("${manifest?.directions?.size ?: 13} 个方向", p.accent)
                    Pill("${manifest?.tools?.size ?: 331} 个工具", p.accent2)
                    Pill("${LabMeta.LEVELS} 关靶场", p.warning)
                    Pill("23 个配方", p.success)
                }
                Spacer(Modifier.height(10.dp))
                BasicText(
                    "本地靶场：${LabMeta.LEVELS} 关 · ${LabMeta.FLAGS} 颗 flag ｜ 学习模式：${LabMeta.GUIDES} 份分步题解 + 下一关推荐 ｜ 校验：${LabMeta.TEST_SUITES} 套 ${LabMeta.TEST_CASES} 条",
                    style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 19.sp),
                )
                Spacer(Modifier.height(14.dp))
                Box(Modifier.fillMaxWidth().height(1.dp).background(p.cardBorder.copy(alpha = 0.6f)))
                Spacer(Modifier.height(12.dp))
                BasicText(
                    "LICENSES 汇总（来自 manifest 的来源注明）",
                    style = TextStyle(color = p.subText, fontSize = 11.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.4.sp),
                )
                Spacer(Modifier.height(8.dp))
                if (manifest != null) {
                    manifest.licenses().forEach { (kit, _source, lic) ->
                        Row(Modifier.padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
                            MonoChip(kit, color = p.accent)
                            Spacer(Modifier.width(9.dp))
                            BasicText(lic, style = TextStyle(color = p.placeholder, fontSize = 11.sp))
                        }
                    }
                } else {
                    BasicText("· （manifest 未加载）", style = TextStyle(color = p.subText, fontSize = 12.sp))
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}
