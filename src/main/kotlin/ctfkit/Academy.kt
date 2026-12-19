package ctfkit

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import ctfkit.runner.JVal
import ctfkit.runner.arr
import ctfkit.runner.obj
import ctfkit.runner.parseJson
import ctfkit.runner.str
import java.io.File

/** 第 45 轮（v1.11.0）：新手学院数据源（scripts/academy/academy.json，App 与文档唯一源头）。 */
data class AcademyStep(
    val n: Int,
    val title: String,
    val body: String,
    val pitfall: String,
    val tools: List<String>,
    val challenges: List<String>,
)

data class AcademyDirection(
    val id: String,
    val name: String,
    val tagline: String,
    val status: String,
    val steps: List<AcademyStep>,
)

data class AcademyArenaItem(
    val id: String,
    val direction: String,
    val title: String,
    val difficulty: String,
    val tag: String,
)

data class AcademyData(
    val directions: List<AcademyDirection>,
    val arena: List<AcademyArenaItem>,
) {
    fun direction(id: String): AcademyDirection? = directions.firstOrNull { it.id == id }
    fun arenaOf(dirId: String): List<AcademyArenaItem> = arena.filter { it.direction == dirId }
}

object AcademyLoader {
    fun load(file: File): AcademyData? = runCatching {
        val root = parseJson(file.readText(Charsets.UTF_8)).obj() ?: return null
        val dirs = root["directions"].arr()?.mapNotNull { it.obj() }?.map { d ->
            val steps = d["steps"].arr()?.mapNotNull { it.obj() }?.map { s ->
                AcademyStep(
                    n = ((s["n"]) as? JVal.Num)?.value?.toInt() ?: 0,
                    title = s["title"].str() ?: "",
                    body = s["body"].str() ?: "",
                    pitfall = s["pitfall"].str() ?: "",
                    tools = s["tools"].arr()?.mapNotNull { it.str() } ?: emptyList(),
                    challenges = s["challenges"].arr()?.mapNotNull { it.str() } ?: emptyList(),
                )
            } ?: emptyList()
            AcademyDirection(
                id = d["id"].str() ?: "",
                name = d["name"].str() ?: "",
                tagline = d["tagline"].str() ?: "",
                status = d["status"].str() ?: "ready",
                steps = steps,
            )
        } ?: emptyList()
        val arena = root["arena"].arr()?.mapNotNull { it.obj() }?.map { a ->
            AcademyArenaItem(
                id = a["id"].str() ?: "",
                direction = a["direction"].str() ?: "",
                title = a["title"].str() ?: "",
                difficulty = a["difficulty"].str() ?: "",
                tag = a["tag"].str() ?: "",
            )
        } ?: emptyList()
        AcademyData(directions = dirs, arena = arena)
    }.getOrNull()
}

fun resolveAcademyFile(scriptsDir: File): File = File(scriptsDir, "academy/academy.json")

/** 第 46 轮（v1.12.0）：新手学院六步打卡持久化（academy_progress.json，-Dctfkit.academyProgress 可覆盖）。 */
object AcademyProgress {
    fun resolveFile(): File =
        System.getProperty("ctfkit.academyProgress")?.let { File(it) } ?: File("academy_progress.json")

    fun load(file: File): Set<String> = runCatching {
        if (!file.isFile) return emptySet()
        val root = parseJson(file.readText(Charsets.UTF_8)).obj() ?: return emptySet()
        root["done"].arr()?.mapNotNull { it.str() }?.filter { it.contains(":") }?.toSet() ?: emptySet()
    }.getOrDefault(emptySet())

    fun save(file: File, done: Set<String>) {
        runCatching {
            val arr = done.sorted().joinToString(",", "[", "]") { k ->
                "\"" + k.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
            }
            file.writeText("{\n  \"done\": $arr\n}\n", Charsets.UTF_8)
        }
    }
}

@Composable
fun AcademyPage(
    academy: AcademyData?,
    manifest: ManifestData?,
    labRunning: Boolean,
    onBack: () -> Unit,
    onOpenTool: (String) -> Unit,
    onOpenChallenge: (String) -> Unit,
    doneSteps: Set<String> = emptySet(),
    onToggleStep: (String) -> Unit = {},
) {
    val p = LocalPalette.current
    var selectedId by remember { mutableStateOf("overview") }
    PageScroll {
        AnimatedEntrance(0) {
            Column {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    UiButton("← 返回工作台", onClick = onBack, kind = UiButtonKind.Ghost, compact = true)
                    Spacer(Modifier.weight(1f))
                    BasicText(
                        "数据源 · scripts/academy/academy.json",
                        style = TextStyle(color = p.placeholder, fontSize = 11.sp, fontFamily = FontFamily.Monospace),
                    )
                }
                Spacer(Modifier.height(16.dp))
                BasicText(
                    "ACADEMY · 新手学院",
                    style = TextStyle(color = p.accent, fontSize = 10.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 2.sp),
                )
                Spacer(Modifier.height(10.dp))
                BasicText(
                    "新手学院",
                    style = TextStyle(color = p.text, fontSize = 32.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.5.sp),
                )
                Spacer(Modifier.height(8.dp))
                BasicText(
                    "汇总到一个源头：选方向 → 六步入门 → 工具直链 → 靶场实战。",
                    style = TextStyle(color = p.subText, fontSize = 13.sp, lineHeight = 21.sp),
                )
            }
        }
        Spacer(Modifier.height(18.dp))
        if (academy == null) {
            AnimatedEntrance(1) {
                TechCard(Modifier.fillMaxWidth()) {
                    EmptyState(title = "没有找到学院数据", hint = "确认 scripts/academy/academy.json 存在（安装包内已内置）。")
                }
            }
            return@PageScroll
        }
        AnimatedEntrance(1) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                academy.directions.forEach { dir ->
                    AcademyTab(dir = dir, selected = dir.id == selectedId) { selectedId = dir.id }
                }
            }
        }
        Spacer(Modifier.height(16.dp))
        val currentDir = academy.direction(selectedId) ?: academy.directions.firstOrNull()
        AnimatedContent(
            targetState = currentDir?.id ?: "",
            transitionSpec = {
                (fadeIn(tween(220)) + slideInHorizontally(tween(240)) { it / 30 }) togetherWith fadeOut(tween(120))
            },
            label = "academyDirection",
        ) { dirId ->
            val dir = academy.direction(dirId)
            Column(Modifier.fillMaxWidth()) {
                if (dir == null) {
                    TechCard(Modifier.fillMaxWidth()) {
                        EmptyState(title = "没有这个方向", hint = "从上方二级菜单重新选一个方向。")
                    }
                } else if (dir.status != "ready" || dir.steps.isEmpty()) {
                    TechCard(Modifier.fillMaxWidth(), borderAccent = true) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            BasicText(
                                "${dir.name} · 教程筹备中",
                                style = TextStyle(color = p.text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold),
                            )
                            Spacer(Modifier.width(8.dp))
                            Pill("COMING SOON", p.placeholder)
                        }
                        Spacer(Modifier.height(8.dp))
                        BasicText(
                            "${dir.tagline} 该方向的六步教程还在打磨，先看看已经就绪的方向吧。",
                            style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 19.sp),
                        )
                    }
                } else {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            BasicText(
                                "${dir.name} · 入门六步",
                                style = TextStyle(color = p.text, fontSize = 21.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.3.sp),
                            )
                            Spacer(Modifier.height(4.dp))
                            BasicText(dir.tagline, style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp))
                        }
                        Spacer(Modifier.width(12.dp))
                        val dirDone = dir.steps.count { "${dir.id}:${it.n}" in doneSteps }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            Pill("已完成 $dirDone / ${dir.steps.size}", if (dirDone == dir.steps.size) p.accent2 else p.accent)
                            Pill("6 STEPS", p.accent)
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                    BoxWithConstraints(Modifier.fillMaxWidth()) {
                        val wide = maxWidth >= 820.dp
                        val stepsGrid: @Composable () -> Unit = {
                            Column(Modifier.fillMaxWidth()) {
                                dir.steps.chunked(2).forEachIndexed { rowIdx, pair ->
                                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                        pair.forEachIndexed { i, step ->
                                            AnimatedEntrance(rowIdx * 2 + i, Modifier.weight(1f)) {
                                                val stepKey = "${dir.id}:${step.n}"
                                                AcademyStepCard(
                                                    step = step,
                                                    directionId = dir.id,
                                                    manifest = manifest,
                                                    onOpenTool = onOpenTool,
                                                    done = stepKey in doneSteps,
                                                    onToggleDone = { onToggleStep(stepKey) },
                                                )
                                            }
                                        }
                                        if (pair.size < 2) Spacer(Modifier.weight(1f))
                                    }
                                    Spacer(Modifier.height(12.dp))
                                }
                            }
                        }
                        val sideCards: @Composable () -> Unit = {
                            Column(Modifier.fillMaxWidth()) {
                                AcademyToolsCard(dir, manifest, onOpenTool)
                                // 总览方向没有配套新题时不渲染空的「配套练习 0 关」卡
                                if (academy.arenaOf(dir.id).isNotEmpty()) {
                                    Spacer(Modifier.height(12.dp))
                                    AcademyArenaCard(academy, dir, labRunning, onOpenChallenge)
                                }
                            }
                        }
                        if (wide) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.Top) {
                                Column(Modifier.weight(1.06f)) { stepsGrid() }
                                Column(Modifier.weight(0.94f)) { sideCards() }
                            }
                        } else {
                            Column(Modifier.fillMaxWidth()) {
                                stepsGrid()
                                sideCards()
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun AcademyTab(dir: AcademyDirection, selected: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(10.dp)
    val planned = dir.status != "ready"
    // 第 48 轮（v1.13.1）动效打磨：标签悬停提亮 + 描边过渡 + 按下弹性压缩 + 选中圆点弹入
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val pressed by interaction.collectIsPressedAsState()
    val bg by animateColorAsState(
        when {
            selected -> p.selectedBg
            hovered -> p.surfaceHover.copy(alpha = 0.72f)
            else -> Color.Transparent
        },
        tween(180),
        label = "academyTabBg",
    )
    val borderColor by animateColorAsState(
        when {
            selected -> p.accent.copy(alpha = 0.55f)
            hovered -> p.accent.copy(alpha = 0.30f)
            else -> p.cardBorder
        },
        tween(180),
        label = "academyTabBorder",
    )
    val textColor by animateColorAsState(
        when {
            selected -> p.text
            planned -> p.placeholder
            hovered -> p.text
            else -> p.subText
        },
        tween(160),
        label = "academyTabText",
    )
    val pressScale by animateFloatAsState(
        targetValue = if (pressed) 0.96f else 1f,
        animationSpec = spring(dampingRatio = 0.5f, stiffness = Spring.StiffnessMediumLow),
        label = "academyTabPress",
    )
    val dotScale by animateFloatAsState(
        targetValue = if (selected) 1f else 0.2f,
        animationSpec = spring(dampingRatio = 0.42f, stiffness = Spring.StiffnessMediumLow),
        label = "academyTabDot",
    )
    Row(
        modifier = Modifier
            .graphicsLayer { scaleX = pressScale; scaleY = pressScale }
            .clip(shape)
            .background(bg)
            .border(1.dp, borderColor, shape)
            .clickable(interactionSource = interaction, indication = null, onClick = onClick)
            .padding(horizontal = 13.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (selected) {
            Box(Modifier.size(5.dp).graphicsLayer { scaleX = dotScale; scaleY = dotScale }.clip(RoundedCornerShape(999.dp)).background(p.accent))
            Spacer(Modifier.width(7.dp))
        }
        BasicText(
            dir.name,
            style = TextStyle(
                color = textColor,
                fontSize = 13.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            ),
        )
        if (planned) {
            Spacer(Modifier.width(5.dp))
            BasicText("·", style = TextStyle(color = p.placeholder.copy(alpha = 0.7f), fontSize = 12.sp))
        }
    }
}

@Composable
private fun AcademyStepCard(
    step: AcademyStep,
    directionId: String,
    manifest: ManifestData?,
    onOpenTool: (String) -> Unit,
    done: Boolean = false,
    onToggleDone: () -> Unit = {},
) {
    val p = LocalPalette.current
    // 第 48 轮（v1.13.1）动效打磨：打卡状态切换时编号徽标颜色缓动 + ✓ 弹性放大
    val badgeBg by animateColorAsState(if (done) p.accent2.copy(alpha = 0.18f) else p.accent.copy(alpha = 0.15f), tween(220), label = "stepBadgeBg")
    val badgeFg by animateColorAsState(if (done) p.accent2 else p.accent, tween(220), label = "stepBadgeFg")
    val badgeScale by animateFloatAsState(
        targetValue = if (done) 1f else 0.94f,
        animationSpec = spring(dampingRatio = 0.42f, stiffness = Spring.StiffnessMediumLow),
        label = "stepBadgePop",
    )
    TechCard(
        modifier = Modifier.fillMaxWidth().heightIn(min = 206.dp),
        padding = PaddingValues(16.dp),
        borderAccent = done,
    ) {
        Row(verticalAlignment = Alignment.Top) {
            Box(
                Modifier.size(28.dp).graphicsLayer { scaleX = badgeScale; scaleY = badgeScale }.clip(RoundedCornerShape(8.dp)).background(badgeBg),
                contentAlignment = Alignment.Center,
            ) {
                BasicText(
                    if (done) "✓" else "${step.n}",
                    style = TextStyle(color = badgeFg, fontSize = 12.sp, fontWeight = FontWeight.Bold),
                )
            }
            Spacer(Modifier.width(10.dp))
            BasicText(
                step.title,
                style = TextStyle(color = p.text, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.2.sp),
                modifier = Modifier.weight(1f),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.height(8.dp))
        BasicText(
            step.body,
            style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp),
            maxLines = 3,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(6.dp))
        BasicText(
            "坑 · ${step.pitfall}",
            style = TextStyle(color = p.placeholder, fontSize = 11.sp, lineHeight = 16.sp),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(10.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            step.tools.take(2).forEach { tid ->
                val nm = manifest?.toolById(tid)?.name ?: tid
                AcademyToolChip(label = nm, onClick = { onOpenTool(tid) })
            }
        }
        Spacer(Modifier.height(8.dp))
        // 第 46 轮（v1.12.0）：六步打卡按钮单独占一行（避免和两个工具 chip 挤在一起被截断），写入 academy_progress.json
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            BasicText(
                if (done) "这一步已打卡" else "学完可以打卡",
                style = TextStyle(color = p.placeholder, fontSize = 10.sp),
            )
            Spacer(Modifier.weight(1f))
            AcademyDoneToggle(done = done, onToggleDone = onToggleDone)
        }
    }
}

/** 第 48 轮（v1.13.1）动效打磨：打卡按钮悬停描边提亮 + 按下弹性回弹 + 状态色过渡。 */
@Composable
private fun AcademyDoneToggle(done: Boolean, onToggleDone: () -> Unit) {
    val p = LocalPalette.current
    val chipShape = RoundedCornerShape(7.dp)
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val pressed by interaction.collectIsPressedAsState()
    val bg by animateColorAsState(
        when {
            done -> p.accent2.copy(alpha = 0.16f)
            hovered -> p.surfaceHover
            else -> Color.Transparent
        },
        tween(160),
        label = "doneToggleBg",
    )
    val border by animateColorAsState(
        when {
            done -> p.accent2.copy(alpha = 0.55f)
            hovered -> p.accent.copy(alpha = 0.40f)
            else -> p.cardBorder
        },
        tween(160),
        label = "doneToggleBorder",
    )
    val fg by animateColorAsState(
        when {
            done -> p.accent2
            hovered -> p.text
            else -> p.subText
        },
        tween(160),
        label = "doneToggleFg",
    )
    val scale by animateFloatAsState(
        targetValue = if (pressed) 0.93f else 1f,
        animationSpec = spring(dampingRatio = 0.45f, stiffness = Spring.StiffnessMedium),
        label = "doneToggleScale",
    )
    Box(
        modifier = Modifier
            .graphicsLayer { scaleX = scale; scaleY = scale }
            .clip(chipShape)
            .background(bg)
            .border(1.dp, border, chipShape)
            .clickable(interactionSource = interaction, indication = null, onClick = onToggleDone)
            .padding(horizontal = 10.dp, vertical = 5.dp),
    ) {
        BasicText(
            if (done) "✓ 已完成" else "标记完成",
            style = TextStyle(
                color = fg,
                fontSize = 10.5.sp,
                fontWeight = if (done) FontWeight.SemiBold else FontWeight.Medium,
            ),
            maxLines = 1,
        )
    }
}

@Composable
private fun AcademyToolChip(label: String, onClick: () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(7.dp)
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val pressed by interaction.collectIsPressedAsState()
    val bg by animateColorAsState(if (hovered) p.surfaceHover else p.fieldBg, tween(160), label = "toolChipBg")
    val border by animateColorAsState(if (hovered) p.accent.copy(alpha = 0.45f) else p.cardBorder, tween(160), label = "toolChipBorder")
    val scale by animateFloatAsState(if (pressed) 0.94f else 1f, spring(dampingRatio = 0.48f, stiffness = Spring.StiffnessMedium), label = "toolChipScale")
    Box(
        modifier = Modifier
            .graphicsLayer { scaleX = scale; scaleY = scale }
            .clip(shape)
            .background(bg)
            .border(1.dp, border, shape)
            .clickable(interactionSource = interaction, indication = null, onClick = onClick)
            .padding(horizontal = 9.dp, vertical = 5.dp),
    ) {
        BasicText(
            label,
            style = TextStyle(color = p.accent, fontSize = 11.sp, fontWeight = FontWeight.Medium),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun AcademyToolsCard(dir: AcademyDirection, manifest: ManifestData?, onOpenTool: (String) -> Unit) {
    val p = LocalPalette.current
    val ids = dir.steps.flatMap { it.tools }.distinct()
    TechCard(modifier = Modifier.fillMaxWidth(), padding = PaddingValues(18.dp)) {
        BasicText(
            "本方向工具直链",
            style = TextStyle(color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.2.sp),
        )
        Spacer(Modifier.height(3.dp))
        BasicText("点击在工具库中打开并自动选中", style = TextStyle(color = p.placeholder, fontSize = 11.sp))
        Spacer(Modifier.height(12.dp))
        ids.chunked(2).forEach { pair ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                pair.forEach { tid ->
                    val nm = manifest?.toolById(tid)?.name ?: tid
                    AcademyToolLink(name = nm, id = tid, modifier = Modifier.weight(1f), onClick = { onOpenTool(tid) })
                }
                if (pair.size < 2) Spacer(Modifier.weight(1f))
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}

/** 第 48 轮（v1.13.1）动效打磨：右栏工具直链悬停提亮 + 描边；名称与 id 分两行显示，避免长 id 把中文名挤成「R…」。 */
@Composable
private fun AcademyToolLink(name: String, id: String, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(8.dp)
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val bg by animateColorAsState(if (hovered) p.surfaceHover else p.surfaceHigh.copy(alpha = 0.78f), tween(160), label = "toolLinkBg")
    val border by animateColorAsState(if (hovered) p.accent.copy(alpha = 0.32f) else Color.Transparent, tween(160), label = "toolLinkBorder")
    Column(
        modifier = modifier
            .clip(shape)
            .background(bg)
            .border(1.dp, border, shape)
            .clickable(interactionSource = interaction, indication = null, onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 7.dp),
    ) {
        BasicText(
            name,
            style = TextStyle(color = p.text, fontSize = 12.sp, fontWeight = FontWeight.Medium),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(2.dp))
        BasicText(
            id,
            style = TextStyle(color = p.accent, fontSize = 9.5.sp, fontFamily = FontFamily.Monospace),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun AcademyArenaCard(
    academy: AcademyData,
    dir: AcademyDirection,
    labRunning: Boolean,
    onOpenChallenge: (String) -> Unit,
) {
    val p = LocalPalette.current
    val items = academy.arenaOf(dir.id)
    TechCard(modifier = Modifier.fillMaxWidth(), padding = PaddingValues(18.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            BasicText(
                "配套练习 · ${dir.name} ${items.size} 关",
                style = TextStyle(color = p.text, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.2.sp),
            )
            Spacer(Modifier.weight(1f))
            Pill("新版图", p.accent2)
        }
        Spacer(Modifier.height(4.dp))
        BasicText(
            if (labRunning) "本地靶场运行中 · 点击题目直接打开浏览器挑战页"
            else "先在「工作台」启动本地靶场，再点题目直接打开挑战页",
            style = TextStyle(color = p.placeholder, fontSize = 11.sp),
        )
        Spacer(Modifier.height(12.dp))
        items.forEach { item ->
            AcademyArenaRow(item = item, onClick = { onOpenChallenge(item.id) })
            Spacer(Modifier.height(7.dp))
        }
    }
}

/** 第 48 轮（v1.13.1）动效打磨：配套练习行悬停提亮 + 描边 + 箭头轻移。 */
@Composable
private fun AcademyArenaRow(item: AcademyArenaItem, onClick: () -> Unit) {
    val p = LocalPalette.current
    val diffColor = when (item.difficulty) {
        "进阶" -> p.warning
        "简单" -> p.accent2
        else -> p.accent
    }
    val shape = RoundedCornerShape(9.dp)
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val bg by animateColorAsState(if (hovered) p.surfaceHover else p.surfaceHigh.copy(alpha = 0.72f), tween(160), label = "arenaRowBg")
    val border by animateColorAsState(if (hovered) p.accent.copy(alpha = 0.30f) else Color.Transparent, tween(160), label = "arenaRowBorder")
    val arrowX by animateDpAsState(if (hovered) 2.dp else 0.dp, tween(160, easing = FastOutSlowInEasing), label = "arenaRowArrow")
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(bg)
            .border(1.dp, border, shape)
            .clickable(interactionSource = interaction, indication = null, onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(p.accent))
        Spacer(Modifier.width(8.dp))
        BasicText(
            item.title,
            style = TextStyle(color = p.text, fontSize = 12.sp, fontWeight = FontWeight.Medium),
            modifier = Modifier.weight(1f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.width(8.dp))
        Pill(item.difficulty, diffColor)
        Spacer(Modifier.width(6.dp))
        BasicText(
            item.tag,
            style = TextStyle(color = p.placeholder, fontSize = 10.sp),
            maxLines = 1,
        )
        Spacer(Modifier.width(5.dp))
        BasicText(
            "→",
            style = TextStyle(color = if (hovered) p.accent else p.placeholder, fontSize = 11.sp),
            modifier = Modifier.offset(x = arrowX),
        )
    }
}