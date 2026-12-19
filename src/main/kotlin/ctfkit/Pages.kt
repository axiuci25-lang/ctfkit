package ctfkit

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.Text
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

// ---------------------------------------------------------------------------
// 通用小部件（2026-12-17 第 8 轮：配色改走 LocalPalette；输入框加可见描边；支持多行 / 文件拖放）
// ---------------------------------------------------------------------------

@Composable
private fun PageTitle(text: String) {
    Text(text = text)
    Spacer(Modifier.height(4.dp))
}

@Composable
private fun PageScroll(content: @Composable () -> Unit) {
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
    val shape = RoundedCornerShape(8.dp)
    val borderColor = if (focused) p.fieldFocus else p.fieldBorder
    Box(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(p.fieldBg)
            .border(if (focused) 1.5.dp else 1.dp, borderColor, shape)
            .padding(horizontal = 12.dp, vertical = 10.dp),
    ) {
        if (value.isEmpty() && placeholder.isNotEmpty()) {
            BasicText(text = placeholder, style = TextStyle(color = p.placeholder, fontSize = 14.sp))
        }
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = singleLine,
            minLines = if (singleLine) 1 else minLines,
            textStyle = TextStyle(color = p.text, fontSize = 14.sp),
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
            Button(onClick = {
                val picked = pickFiles(multi)
                if (picked.isNotEmpty()) onValueChange(picked.joinToString("\n") { it })
            }) { Text(if (multi) "选择多个文件…" else "选择文件…") }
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
    PageScroll {
        PageTitle("工作台")
        Text(
            if (manifest != null) "${manifest.directions.size} 个方向，点卡片直接进入对应工具；Web 新手可以先照下面的六步走一遍。"
            else "没找到 scripts/manifest.json —— 请在 ctfkit 项目目录下启动（gradle run），或用 -Dctfkit.scripts=... 指定。"
        )
        Spacer(Modifier.height(12.dp))

        // 第 33 轮（v1.4.0）工作台体验：顶部概览条（方向 / 工具 / 靶场 / 提交记录 / 靶场状态）
        Card(modifier = Modifier.fillMaxWidth()) {
            Row(Modifier.padding(14.dp), horizontalArrangement = Arrangement.spacedBy(18.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("概览")
                Text("方向 ${manifest?.directions?.size ?: 13}")
                Text("工具 ${manifest?.readyCount ?: 331}")
                Text("靶场 34 关")
                Text("已提交 ${flagRecords.size} 个 flag")
                Text(if (labState.running) "本地靶场：运行中" else "本地靶场：未启动")
            }
        }
        Spacer(Modifier.height(16.dp))

        if (manifest != null) {
            manifest.directions.chunked(3).forEach { row ->
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    row.forEach { d ->
                        val tools = manifest.toolsOf(d.id)
                        val ready = tools.count { it.status == "ready" }
                        val planned = tools.count { it.status == "planned" }
                        Box(
                            Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(14.dp))
                                .clickable { onOpenDirection(d.id) }
                        ) {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(16.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        DirectionBadge(d.id, 40.dp)
                                        Spacer(Modifier.width(12.dp))
                                        Column(Modifier.weight(1f)) {
                                            BasicText(
                                                d.name,
                                                style = TextStyle(color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold),
                                            )
                                            Spacer(Modifier.height(2.dp))
                                            BasicText(
                                                "$ready 个可用" + if (planned > 0) " · $planned 个计划中" else "",
                                                style = TextStyle(color = p.subText, fontSize = 13.sp),
                                            )
                                        }
                                        BasicText("→", style = TextStyle(color = p.accent, fontSize = 16.sp))
                                    }
                                    Spacer(Modifier.height(10.dp))
                                    // 第 22 轮：tagline 最多 2 行（超长省略）——方向卡在网格里高度一致，不会因文案长短参差
                                    BasicText(
                                        d.tagline,
                                        style = TextStyle(color = p.subText, fontSize = 13.sp),
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        }
                    }
                    if (row.size < 3) repeat(3 - row.size) { Spacer(Modifier.weight(1f)) }
                }
                Spacer(Modifier.height(12.dp))
            }
        }

        Button(onClick = onOpenDirections) { Text("查看方向页") }
        Spacer(Modifier.height(16.dp))

        // 本地靶场一键起停（T08）
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("本地靶场（CTF 新手村 · 34 关 · 127.0.0.1:8899）")
                Spacer(Modifier.height(4.dp))
                Text(labState.hint + if (labState.running) " · 入口 ${labState.url}/（34 关故事地图）" else " · 脚本 scripts/web/lab/vuln_lab.py")
                Spacer(Modifier.height(8.dp))
                Button(onClick = onLabToggle) { Text(if (labState.running) "停止本地靶场" else "启动本地靶场") }
            }
        }
        Spacer(Modifier.height(16.dp))

        // 第 31 轮（v1.2.0）：学习模式入口（题解 / 学习计划 / 进度打卡 / 抽认卡 → 工具页直接打开对应工具）
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("学习模式（题解 / 学习计划 / 进度打卡 / 抽认卡）")
                Spacer(Modifier.height(4.dp))
                Text("靶场学习模式：/guide 分步题解 + 4 个新学习工具（生成学习计划、导出题解 Markdown、打卡进度、按剧情抽认卡）。")
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { onOpenTool("auto_study_plan") }) { Text("学习计划") }
                    Button(onClick = { onOpenTool("auto_guide_export") }) { Text("导出题解") }
                    Button(onClick = { onOpenTool("auto_study_progress") }) { Text("进度打卡") }
                    Button(onClick = { onOpenTool("auto_study_quiz") }) { Text("抽认卡") }
                    // 第 34 轮（v1.5.0）：按靶场进度推荐下一关（/api/next）
                    Button(onClick = {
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
                    }) { Text(if (nextBusy) "获取中..." else "下一关推荐") }
                }
                if (nextMsg.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(nextMsg)
                }
            }
        }
        Spacer(Modifier.height(16.dp))

        // 第 32 轮（v1.3.0）：Flag 提交界面（校验正确 → 显示完成 → 本地记录 + 同步靶场进度；可清空记录）
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Flag 提交（学习模式）")
                Spacer(Modifier.height(4.dp))
                Text("把页面/题解里拿到的 flag 粘进来提交：本地靶场校验通过会显示完成并计入记录（lab_flags.json），同时把进度同步到靶场 /progress；清空提交记录会连同靶场进度一起清零。")
                Spacer(Modifier.height(6.dp))
                Text("已提交记录：${flagRecords.size} 个 flag" + if (flagRecords.isEmpty()) "（还没有提交记录）" else "")
                flagRecords.takeLast(5).reversed().forEach { r ->
                    Text("· 已完成「${r.title}」（${r.challengeId}）· ${r.flag}")
                }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("所属关卡（提交错误时记入错题本）")
                    SelectDropdown(
                        options = challengeOptions,
                        selectedIndex = challengeSel,
                        onSelect = { challengeSel = it },
                        defaultLabel = "不指定（未归因）",
                    )
                    Button(onClick = { challengeRefresh++ }) { Text("刷新关卡") }
                }
                if (labState.running && challengeOptions.isEmpty()) {
                    Spacer(Modifier.height(4.dp))
                    Text("关卡列表还没加载出来：点「刷新关卡」重试（不影响提交，只是错题归属下拉暂空）。")
                }
                Spacer(Modifier.height(6.dp))
                InputField(value = flagInput, onValueChange = { flagInput = it }, placeholder = "flag{...}")
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Button(onClick = {
                        val txt = flagInput.trim()
                        if (flagBusy) return@Button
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
                    }) { Text(if (flagBusy) "提交中…" else "提交 Flag") }
                    Button(onClick = {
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
                    }) { Text(if (confirmClearFlags) "再点一次确认清空" else "清空提交记录") }
                    if (confirmClearFlags) {
                        Button(onClick = { confirmClearFlags = false }) { Text("取消") }
                    }
                }
                if (confirmClearFlags) {
                    Spacer(Modifier.height(4.dp))
                    Text("⚠ 再次点击「再点一次确认清空」将清空本地 flag 记录，并同步把靶场进度归零（不可撤销）。")
                }
                if (flagMsg.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(flagMsg)
                }
            }
        }
        Spacer(Modifier.height(16.dp))

        // 第 26 轮：工作台定时巡检入口（→ 工具页并搜索 watch_，列出 11 个巡检工具）
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("定时巡检入口（URL / 靶场定时巡检）")
                Spacer(Modifier.height(4.dp))
                Text("14 个巡检工具：指纹快照 / 清单 / 到期判定 / 执行器 / 循环 / 报告 / 靶场巡检 / 告警 / 响应体 diff / 通知 / 报告对比 / 状态管理 / 趋势 / 定时任务")
                Spacer(Modifier.height(8.dp))
                Button(onClick = onOpenWatch) { Text("打开巡检工具") }
            }
        }
        Spacer(Modifier.height(16.dp))

        // 第 27 轮：巡检概览面板（读 watch_history.jsonl / watch_state.json，空态给提示）
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("巡检概览")
                    Spacer(Modifier.width(12.dp))
                    Button(onClick = { watchRefresh++ }) { Text("刷新") }
                }
                Spacer(Modifier.height(6.dp))
                if (!watchOv.historyFound) {
                    Text("还没有巡检历史：运行 watch_run / watch_loop 后，这里会显示事件数 / 变更 / 失败与最近 5 条事件（watch_history.jsonl）。")
                } else {
                    val fmt = remember { SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault()) }
                    Text("事件 ${watchOv.events} 条 · 目标 ${watchOv.targetCount} 个 · 变更 ${watchOv.changeEvents} 次 · 失败 ${watchOv.failEvents} 次" + if (watchOv.stateTargets > 0) " · 状态里 ${watchOv.stateTargets} 个目标" else "")
                    if (watchOv.lastTs > 0) Text("最近事件时间：${fmt.format(Date(watchOv.lastTs * 1000))}")
                    Spacer(Modifier.height(6.dp))
                    if (watchOv.recent.isEmpty()) {
                        Text("历史里还没有有效事件。")
                    }
                    watchOv.recent.forEach { e ->
                        val tag = if (!e.ok) "FAIL" else if (e.changed.isNotEmpty()) "变更" else "OK"
                        val chg = if (e.changed.isNotEmpty()) " [" + e.changed.joinToString(",") + "]" else ""
                        val nm = if (e.name.isNotBlank()) "（${e.name}）" else ""
                        val head = if (e.ts > 0) fmt.format(Date(e.ts * 1000)) + " · " else ""
                        Text("${head}[${e.status}] $tag · ${e.url}$nm$chg")
                    }
                }
                Spacer(Modifier.height(8.dp))
                // 第 28 轮：巡检概览交互按钮（直接打开对应巡检工具）
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { onOpenTool("auto_watch_report") }) { Text("报告工具") }
                    Button(onClick = { onOpenTool("auto_watch_alert") }) { Text("告警工具") }
                    Button(onClick = { onOpenTool("auto_watch_trend") }) { Text("趋势") }
                    Button(onClick = { onOpenTool("auto_lab_patrol") }) { Text("靶场巡检") }
                }
            }
        }
        Spacer(Modifier.height(16.dp))

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("新手路径 · Web 六步")
                Spacer(Modifier.height(8.dp))
                newcomerSteps.forEachIndexed { i, step ->
                    Text("${i + 1}. $step")
                    Spacer(Modifier.height(4.dp))
                }
            }
        }
        Spacer(Modifier.height(16.dp))

        val records = recentRecords
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("最近任务" + if (noPersist) "（不落盘已开启：新任务不写入 runs/）" else "")
                Spacer(Modifier.height(4.dp))
                if (records.isEmpty()) {
                    Text("还没有运行记录。跑过的任务会出现在这里（runs/run-*/）。")
                } else {
                    val fmt = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }
                    records.take(8).forEach { r ->
                        val status = if (r.timedOut) "超时" else "exit ${r.exitCode}"
                        // 第 21 轮体验打磨：历史任务显示工具中文名（拿不到再退回 id）
                        val tName = manifest?.tools?.firstOrNull { it.id == r.toolId }?.name ?: r.toolId
                        Text("${fmt.format(Date(r.startedAt))} · $tName（${r.toolId}） · $status · ${r.durationMs} ms")
                        val firstLine = r.stdout().trim().lines().firstOrNull { it.isNotBlank() } ?: ""
                        if (firstLine.isNotBlank()) {
                            Mono(firstLine.take(160))
                        }
                        Spacer(Modifier.height(6.dp))
                    }
                    if (records.size > 8) {
                        Text("… 共 ${records.size} 条，仅显示最近 8 条")
                        Spacer(Modifier.height(4.dp))
                    }
                    Button(onClick = {
                        val n = RunsStore.clear(runsDir)
                        // 删完复查一次：如果还有剩余（比如文件被占用），明确告诉用户，而不是假装清空了
                        val left = RunsStore.list(runsDir).size
                        clearNote = if (left == 0) "已清空历史任务（删除 $n 条）" else "还有 $left 条未能删除（可能被其他程序占用，关掉占用后重试）"
                        onRunsChanged()
                    }) { Text("清空历史（${records.size} 条）") }
                    if (clearNote.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        BasicText(clearNote, style = TextStyle(color = p.subText, fontSize = 13.sp))
                    }
                }
            }
        }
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
            Text("manifest 未加载。")
        }
        return
    }
    var current by remember(manifest) { mutableStateOf(manifest.directions.firstOrNull()?.id ?: "") }
    var query by remember { mutableStateOf("") }
    PageScroll {
        PageTitle("方向")
        Text("选一个方向看它的工具；点工具卡片直接进入工具页。")
        Spacer(Modifier.height(12.dp))

        manifest.directions.chunked(3).forEach { row ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                row.forEach { d ->
                    val sel = d.id == current
                    val tools = manifest.toolsOf(d.id)
                    Box(
                        Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(14.dp))
                            .then(if (sel) Modifier.border(2.dp, p.accent, RoundedCornerShape(14.dp)) else Modifier)
                            .clickable {
                                current = d.id
                                query = ""
                            }
                    ) {
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                                DirectionBadge(d.id, 42.dp)
                                Spacer(Modifier.width(12.dp))
                                Column(Modifier.weight(1f)) {
                                    BasicText(
                                        d.name,
                                        style = TextStyle(
                                            color = if (sel) p.accent else p.text,
                                            fontSize = 16.sp,
                                            fontWeight = FontWeight.SemiBold,
                                        ),
                                    )
                                    Spacer(Modifier.height(2.dp))
                                    BasicText("${tools.count { it.status == "ready" }} 个工具", style = TextStyle(color = p.subText, fontSize = 13.sp))
                                }
                            }
                        }
                    }
                }
                if (row.size < 3) repeat(3 - row.size) { Spacer(Modifier.weight(1f)) }
            }
            Spacer(Modifier.height(10.dp))
        }

        Spacer(Modifier.height(6.dp))
        val dir = manifest.directions.firstOrNull { it.id == current }
        val allTools = manifest.toolsOf(current)
        val shown = if (query.isBlank()) allTools else allTools.filter {
            it.name.contains(query, ignoreCase = true) || it.id.contains(query, ignoreCase = true) || it.desc.contains(query, ignoreCase = true)
        }
        BasicText(
            "${dir?.name ?: current} · ${allTools.size} 个工具" + if (query.isNotBlank()) "（搜到 ${shown.size} 个）" else "　${dir?.tagline ?: ""}",
            style = TextStyle(color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold),
        )
        Spacer(Modifier.height(8.dp))
        InputField(value = query, onValueChange = { query = it }, placeholder = "搜这个方向的工具名 / id / 描述…")
        Spacer(Modifier.height(12.dp))

        if (shown.isEmpty()) {
            BasicText("没有匹配的工具。", style = TextStyle(color = p.subText, fontSize = 13.sp))
        }
        shown.chunked(2).forEach { pair ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                pair.forEach { t ->
                    Box(
                        Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(14.dp))
                            .clickable { onOpenTool(t.id) }
                    ) {
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(14.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    BasicText(
                                        t.name,
                                        style = TextStyle(color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold),
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    BasicText(t.id, style = TextStyle(color = p.subText, fontSize = 12.sp))
                                    Spacer(Modifier.weight(1f))
                                    BasicText("→", style = TextStyle(color = p.accent, fontSize = 14.sp))
                                }
                                Spacer(Modifier.height(6.dp))
                                BasicText(t.desc, style = TextStyle(color = p.subText, fontSize = 13.sp))
                            }
                        }
                    }
                }
                if (pair.size < 2) Spacer(Modifier.weight(1f))
            }
            Spacer(Modifier.height(10.dp))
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
        PageTitle("工具")
        Text("manifest 未加载。")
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

    Row(Modifier.fillMaxSize()) {
        Column(Modifier.width(320.dp)) {
            val dirName = manifest.directions.firstOrNull { it.id == categoryFilter }?.name ?: (categoryFilter ?: "")
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                BasicText(
                    when {
                        categoryFilter == null && query.isBlank() -> "可用工具（${readyTools.size}）"
                        categoryFilter == null -> "搜索「${query.trim()}」· ${filtered.size} 个"
                        // 第 22 轮：在某方向里搜索时也把关键词显示出来（此前只显示「方向 · N 个」看不出是过滤后的）
                        query.isNotBlank() -> "$dirName · 搜索「${query.trim()}」· ${filtered.size} 个"
                        else -> "$dirName · ${filtered.size} 个"
                    },
                    style = TextStyle(color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold),
                )
                Spacer(Modifier.weight(1f))
                if (categoryFilter != null) {
                    Button(onClick = { onFilterChange(null) }) { Text("← 全部方向") }
                }
            }
            Spacer(Modifier.height(6.dp))
            InputField(value = query, onValueChange = { query = it }, placeholder = "搜工具名 / id / 描述…")
            if (query.isNotBlank()) {
                Spacer(Modifier.height(4.dp))
                Button(onClick = { query = "" }) { Text("清空搜索") }
            }
            Spacer(Modifier.height(6.dp))
            LazyColumn(state = listState, modifier = Modifier.fillMaxSize()) {
                // 第 23 轮体验打磨：搜索/筛选没有结果时给空状态提示（此前左列一片空白，右侧还停在旧提示）
                if (rows.isEmpty()) {
                    item {
                        BasicText(
                            if (query.isNotBlank()) "没有匹配「${query.trim()}」的工具\n换个关键词或点「清空搜索」"
                            else "这个方向暂无可用工具",
                            style = TextStyle(color = p.subText, fontSize = 13.sp),
                            modifier = Modifier.padding(12.dp),
                        )
                    }
                }
                itemsIndexed(rows) { _, row ->
                    val t = row.tool
                    if (t == null) {
                        val sub = row.sub
                        if (sub != null) {
                            Row(
                                Modifier.fillMaxWidth().padding(start = 8.dp, top = 8.dp, bottom = 2.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                BasicText(
                                    "▸ $sub",
                                    style = TextStyle(color = p.subText, fontSize = 12.sp, fontWeight = FontWeight.SemiBold),
                                )
                            }
                        } else {
                            val cat = row.cat ?: ""
                            Row(Modifier.fillMaxWidth().padding(top = 8.dp, bottom = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                                DirectionBadge(cat, 22.dp)
                                Spacer(Modifier.width(8.dp))
                                BasicText(
                                    "— ${manifest.directions.firstOrNull { it.id == cat }?.name ?: cat} —",
                                    style = TextStyle(color = p.subText, fontSize = 13.sp, fontWeight = FontWeight.SemiBold),
                                )
                            }
                        }
                    } else {
                        val sel = t.id == selectedId
                        val shape = RoundedCornerShape(12.dp)
                        Box(
                            Modifier
                                .fillMaxWidth()
                                .padding(vertical = 3.dp)
                                .clip(shape)
                                .then(if (sel) Modifier.border(2.dp, p.accent, shape) else Modifier)
                                .clickable { selectedId = t.id }
                        ) {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    Modifier
                                        .fillMaxWidth()
                                        .then(if (sel) Modifier.background(p.selectedBg) else Modifier)
                                        .padding(10.dp)
                                ) {
                                    BasicText(
                                        (if (sel) "● " else "") + t.name,
                                        style = TextStyle(
                                            color = if (sel) p.accent else p.text,
                                            fontSize = 14.sp,
                                            fontWeight = if (sel) FontWeight.SemiBold else FontWeight.Normal,
                                        ),
                                    )
                                    Spacer(Modifier.height(2.dp))
                                    BasicText(t.id, style = TextStyle(color = p.subText, fontSize = 12.sp))
                                }
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.width(16.dp))
        Column(Modifier.weight(1f).fillMaxSize().verticalScroll(rememberScrollState())) {
            if (tool == null) {
                Text(
                    if (query.isNotBlank() && rows.isEmpty()) "没有匹配「${query.trim()}」的工具（左侧换个关键词，或点「清空搜索」回到全部工具）"
                    else "在左侧选一个工具。"
                )
            } else {
                ToolDetail(tool, runnerPort, runnerToken, noPersist, onRunFinished, isFavorite = tool.id in favorites, onToggleFavorite = { onToggleFavorite(tool.id) })
            }
        }
    }
}

/**
 * 第 19 轮（v0.8.0）修「下拉没有二级菜单」：原实现点击只是静默循环切换选项，看不见有哪些可选。
 * 现在点击展开 Popup 选项列表（「默认（不传）」+ 各 option），点某项即选中并收起；点外面收起。
 */
@Composable
private fun SelectDropdown(
    options: List<ArgOption>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    defaultLabel: String = "默认（不传）",
) {
    val p = LocalPalette.current
    val density = LocalDensity.current
    var open by remember { mutableStateOf(false) }
    val cur = if (selectedIndex in options.indices) selectedIndex else -1
    val curLabel = if (cur >= 0) options[cur].label else defaultLabel
    Box {
        Button(onClick = { open = !open }) { Text("$curLabel  ${if (open) "▴" else "▾"}") }
        if (open) {
            Popup(
                alignment = Alignment.TopStart,
                offset = IntOffset(0, with(density) { 46.dp.roundToPx() }),
                onDismissRequest = { open = false },
                properties = PopupProperties(focusable = true),
            ) {
                Column(
                    Modifier
                        // Popup 的约束是整窗宽度：不设上限会让选项行撑满整窗（r19 实拍发现），这里钉死菜单宽 260~380dp
                        .widthIn(min = 260.dp, max = 380.dp)
                        .heightIn(max = 320.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(if (p.dark) Color(0xFF23262B) else Color(0xFFF6F7F9))
                        .border(1.dp, p.cardBorder, RoundedCornerShape(12.dp))
                        .verticalScroll(rememberScrollState())
                        .padding(vertical = 4.dp),
                ) {
                    val items = ArrayList<Pair<Int, String>>(options.size + 1)
                    items.add(-1 to defaultLabel)
                    options.forEachIndexed { i, o -> items.add(i to o.label) }
                    items.forEach { (idx, text) ->
                        val active = idx == cur
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .background(if (active) p.selectedBg else Color.Transparent)
                                .clickable {
                                    onSelect(idx)
                                    open = false
                                }
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            BasicText(
                                (if (active) "✓  " else "     ") + text,
                                style = TextStyle(
                                    color = if (active) p.accent else p.text,
                                    fontSize = 13.sp,
                                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                ),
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

    Row(verticalAlignment = Alignment.CenterVertically) {
        DirectionBadge(tool.category, 34.dp)
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            BasicText(
                "${tool.name}（${tool.id}）",
                style = TextStyle(color = p.text, fontSize = 17.sp, fontWeight = FontWeight.SemiBold),
            )
            Spacer(Modifier.height(2.dp))
            BasicText(tool.desc, style = TextStyle(color = p.subText, fontSize = 13.sp))
        }
        Spacer(Modifier.width(8.dp))
        // 第 29 轮（v1.0.0）：收藏按钮（★ 置顶到左侧「★ 收藏」分组）
        Button(onClick = onToggleFavorite) { Text(if (isFavorite) "★ 已收藏" else "☆ 收藏") }
    }
    Spacer(Modifier.height(10.dp))

    listOf("什么时候用" to tool.whenText, "需要准备什么" to tool.need, "会得到什么" to tool.got).forEach { (title, body) ->
        if (body.isNotBlank()) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text(title)
                    Spacer(Modifier.height(2.dp))
                    Text(body)
                }
            }
            Spacer(Modifier.height(8.dp))
        }
    }

    if (tool.status != "ready") {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("这个工具是计划项（${tool.status}），脚本还没落地。")
            }
        }
        return
    }

    val visible = tool.args.filter { showAdvanced || !it.advanced }
    if (visible.isNotEmpty()) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("参数（* 为必填；高级参数 ${tool.args.count { it.advanced }} 个）")
                    Spacer(Modifier.width(12.dp))
                    // 第 33 轮（v1.4.0）工具页体验：一键重置参数回默认值
                    Button(onClick = {
                        values.clear(); checks.clear(); selects.clear()
                        values.putAll(initialValues(tool)); checks.putAll(initialChecks(tool)); selects.putAll(initialSelects(tool))
                    }) { Text("重置参数") }
                }
                Spacer(Modifier.height(10.dp))
                visible.forEach { a ->
                    val tag = if (a.positional) "（位置参数）" else a.flag
                    Text(a.label + (if (a.required) " *" else "") + "    " + tag)
                    Spacer(Modifier.height(6.dp))
                    when (a.type) {
                        "check" -> {
                            val on = checks[a.key] == true
                            Button(onClick = { checks[a.key] = !on }) { Text((if (on) "☑ " else "☐ ") + a.label) }
                        }
                        "select" -> {
                            SelectDropdown(
                                options = a.options,
                                selectedIndex = selects[a.key] ?: -1,
                                onSelect = { selects[a.key] = it },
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
                    Spacer(Modifier.height(10.dp))
                }
            }
        }
        Spacer(Modifier.height(10.dp))
    }

    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Button(onClick = {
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
        }) {
            Text(if (running) "运行中…" else if (runnerPort == 0) "runner 未启动" else "运行")
        }
        if (tool.args.any { it.advanced }) {
            Button(onClick = { showAdvanced = !showAdvanced }) { Text(if (showAdvanced) "收起高级选项 ▴" else "高级选项 ▾") }
        }
    }
    Spacer(Modifier.height(12.dp))

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            val shown = buildCliArgs(tool, values, checks, selects)
            val cmdText = buildCommandPreview(tool.entry, shown)
            var copied by remember(toolKey, cmdText) { mutableStateOf(false) }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("等价命令行")
                Spacer(Modifier.width(12.dp))
                // 第 29 轮（v1.0.0）：一键复制等价命令行（终端里直接粘贴运行）
                Button(onClick = {
                    copied = runCatching {
                        java.awt.Toolkit.getDefaultToolkit().systemClipboard.setContents(java.awt.datatransfer.StringSelection(cmdText), null)
                        true
                    }.getOrDefault(false)
                }) { Text(if (copied) "已复制 ✓" else "复制命令") }
            }
            Spacer(Modifier.height(4.dp))
            Mono(cmdText)
        }
    }
    Spacer(Modifier.height(12.dp))

    val o = outcome
    if (o != null) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                if (o.error != null) {
                    Text("请求失败：${o.error}")
                } else {
                    var copiedOut by remember(toolKey, o) { mutableStateOf(false) }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            when {
                                o.timedOut -> "超时被终止 · ${o.durationMs} ms"
                                o.exitCode == 0 -> "完成 · exit 0 · ${o.durationMs} ms"
                                else -> "退出码 ${o.exitCode} · ${o.durationMs} ms"
                            }
                        )
                        if (o.stdout.isNotEmpty() || o.stderr.isNotEmpty()) {
                            Spacer(Modifier.width(12.dp))
                            // 第 33 轮（v1.4.0）工具页体验：一键复制运行输出
                            Button(onClick = {
                                val txt = listOf(o.stdout.trimEnd(), o.stderr.trimEnd()).filter { it.isNotEmpty() }.joinToString("\n")
                                copiedOut = runCatching {
                                    java.awt.Toolkit.getDefaultToolkit().systemClipboard.setContents(java.awt.datatransfer.StringSelection(txt), null)
                                    true
                                }.getOrDefault(false)
                            }) { Text(if (copiedOut) "已复制输出 ✓" else "复制输出") }
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    if (o.stdout.isNotEmpty()) Mono(tailForDisplay(o.stdout, 300))
                    if (o.stderr.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        Text("stderr")
                        Mono(tailForDisplay(o.stderr, 120))
                    }
                    if (o.runDir.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        Text("任务目录：${o.runDir}")
                    } else if (noPersist) {
                        Spacer(Modifier.height(6.dp))
                        Text("任务目录：不落盘（临时目录已按设置清理）")
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 设置
// ---------------------------------------------------------------------------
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
    var confirmClear by remember { mutableStateOf(false) }
    PageScroll {
        PageTitle("设置")
        Spacer(Modifier.height(8.dp))

        // 外观：主题三选（T08，接 ThemeController）
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("外观")
                Spacer(Modifier.height(4.dp))
                Text("主题：${themeMode.label}（切换后立即生效）")
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ThemeMode.entries.forEach { m ->
                        Button(onClick = { onThemeMode(m) }) {
                            Text((if (m == themeMode) "● " else "○ ") + m.label)
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(10.dp))

        // 运行时：Python 自动探测 + 手动指定路径（T08）；v1.9.2：探测放到 IO 线程并做 250ms 防抖，输入路径不再卡界面
        val manual = pythonPath.trim()
        var probe by remember { mutableStateOf<PythonProbe.Probe?>(null) }
        LaunchedEffect(manual) {
            delay(250)
            probe = withContext(Dispatchers.IO) { PythonProbe.detect(manual.ifEmpty { null }) }
        }
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("运行时")
                Spacer(Modifier.height(4.dp))
                val pr = probe
                Text(
                    when {
                        pr == null -> "正在检测 Python…"
                        pr.found -> "Python：${pr.version}（${pr.command.joinToString(" ")}）"
                        else -> pr.hint
                    }
                )
                Spacer(Modifier.height(8.dp))
                Text("手动指定 python.exe 路径（留空 = 自动探测）")
                Spacer(Modifier.height(6.dp))
                InputField(
                    value = pythonPath,
                    onValueChange = onPythonPath,
                    placeholder = "C:\\Python313\\python.exe",
                )
                Spacer(Modifier.height(4.dp))
                Text("当前生效：${if (manual.isEmpty()) "自动探测" else manual}")
            }
        }
        Spacer(Modifier.height(10.dp))

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("本地 runner")
                Spacer(Modifier.height(4.dp))
                Text(
                    if (runnerPort > 0) "运行中：http://127.0.0.1:$runnerPort（随机端口 + 每次启动随机 token，仅本机可访问）"
                    else "未启动（端口被占用或初始化失败）"
                )
            }
        }
        Spacer(Modifier.height(10.dp))

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("工作目录")
                Spacer(Modifier.height(4.dp))
                Text("脚本目录：${scriptsDir.absolutePath}")
                Text("任务目录：${runsDir.absolutePath}（runs/run-<时间戳>-<随机>/）")
                if (manifest != null) {
                    Text("工具清单：${manifest.tools.size} 条（可用 ${manifest.readyCount} · 计划中 ${manifest.plannedCount}）")
                } else {
                    Text("工具清单：未加载（找不到 scripts/manifest.json）")
                }
                Spacer(Modifier.height(8.dp))
                Button(onClick = { onNoPersist(!noPersist) }) {
                    Text((if (noPersist) "☑ " else "☐ ") + "不落盘敏感输入（新任务放系统临时目录，跑完即删）")
                }
            }
        }
        Spacer(Modifier.height(10.dp))

        // 第 32 轮（v1.3.0）：学习记录（flag 提交记录管理，设置/关于页）
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("学习记录（Flag 提交）")
                Spacer(Modifier.height(4.dp))
                Text("已提交 flag：${flagRecords.size} 个（保存在 lab_flags.json；工作台可提交，这里可一键清空）")
                flagRecords.takeLast(5).reversed().forEach { r ->
                    Text("· ${r.title}（${r.challengeId}）· ${r.flag}")
                }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Button(onClick = {
                        if (!confirmClear) {
                            confirmClear = true
                        } else {
                            confirmClear = false
                            onClearFlags()
                        }
                    }) { Text(if (confirmClear) "再点一次确认清空（不可撤销）" else "清空提交记录（含靶场进度）") }
                    if (confirmClear) {
                        Button(onClick = { confirmClear = false }) { Text("取消") }
                    }
                }
                if (confirmClear) {
                    Spacer(Modifier.height(4.dp))
                    Text("⚠ 再次点击将清空本地 flag 记录，并把靶场进度归零。")
                }
            }
        }
        Spacer(Modifier.height(10.dp))

        Card(modifier = Modifier.fillMaxWidth()) {
            Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Image(
                    painter = painterResource("ctfkit_256.png"),
                    contentDescription = "CTFkit",
                    modifier = Modifier.size(64.dp),
                )
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text("关于 CTFkit")
                    Spacer(Modifier.height(2.dp))
                    Text("v1.10.1 · 作者 axiuci · © 2026 axiuci")
                    Spacer(Modifier.height(2.dp))
                    Text("方向：${manifest?.directions?.size ?: 13} 个 ｜ 工具：${manifest?.tools?.size ?: 331} 个（全部 ready） ｜ 配方：23 个")
                    Text("本地靶场：34 关 · 33 颗 flag ｜ 学习模式：34 份分步题解 + 下一关推荐 ｜ 校验：67 套 482 条")
                    Spacer(Modifier.height(6.dp))
                    Text("LICENSES 汇总（来自 manifest 的来源注明）")
                    if (manifest != null) {
                        manifest.licenses().forEach { (kit, _source, lic) ->
                            Text("· $kit：$lic")
                        }
                    } else {
                        Text("· （manifest 未加载）")
                    }
                }
            }
        }
        Spacer(Modifier.height(10.dp))
    }
}