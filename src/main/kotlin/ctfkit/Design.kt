package ctfkit

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsHoveredAsState
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.rememberVectorPainter
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay

/**
 * 第 44 轮（样张 v2，全量落地）：Apple 式克制 + SamePursuit 暮色暖光；字体统一无衬线（苹方/微软雅黑风）。
 * 设计原则：
 *  - 深蓝夜空底 + 暖米色文字 + 琥珀金点缀（取自 samepursuit.top 的配色与衬线标题气质）；
 *  - Apple 式留白与层级：少用框、少用彩色渐变，靠字号/间距/细描边界定层级；
 *  - 动效 180–300ms 的淡入、位移、颜色过渡，平滑缓动，不抢注意力。
 */
val DisplayFont: FontFamily = FontFamily.SansSerif

/** 全屏背景：暮色深蓝底 + 极淡的暖光晕（右上琥珀、左下鼠尾草），无点阵无霓虹。 */
@Composable
fun AppBackground(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    val p = LocalPalette.current
    // 第 48 轮（v1.13.1）动效打磨：两团暮色光晕 9s 极慢呼吸漂移（幅度 <3% 屏宽），只做氛围不抢注意力
    val ambient = rememberInfiniteTransition(label = "ambient")
    val drift by ambient.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(9000, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "ambientDrift",
    )
    val glowAlpha = 0.82f + 0.18f * drift
    Box(
        modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(
                        p.bg,
                        if (p.dark) Color(0xFF070B11) else Color(0xFFF2F0EB),
                    )
                )
            )
    ) {
        Canvas(Modifier.matchParentSize()) {
            drawRect(
                Brush.radialGradient(
                    colors = listOf(p.accent.copy(alpha = (if (p.dark) 0.075f else 0.05f) * glowAlpha), Color.Transparent),
                    center = Offset(size.width * (0.62f + 0.025f * (drift - 0.5f)), size.height * (-0.10f + 0.02f * (drift - 0.5f))),
                    radius = size.width * 0.62f,
                )
            )
            drawRect(
                Brush.radialGradient(
                    colors = listOf(p.accent2.copy(alpha = (if (p.dark) 0.035f else 0.03f) * (1.64f - glowAlpha)), Color.Transparent),
                    center = Offset(size.width * (0.08f - 0.02f * (drift - 0.5f)), size.height * (1.08f - 0.015f * (drift - 0.5f))),
                    radius = size.width * 0.5f,
                )
            )
        }
        content()
    }
}

/** 统一卡片：细描边 + 安静表面；可点击时悬停提亮并上浮 1dp。 */
@Composable
fun TechCard(
    modifier: Modifier = Modifier,
    shape: Shape = RoundedCornerShape(14.dp),
    onClick: (() -> Unit)? = null,
    hoverable: Boolean = onClick != null,
    padding: PaddingValues = PaddingValues(20.dp),
    borderAccent: Boolean = false,
    content: @Composable ColumnScope.() -> Unit,
) {
    val p = LocalPalette.current
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val pressed by interaction.collectIsPressedAsState()
    val active = hoverable && hovered
    val bg by animateColorAsState(if (active) p.surfaceHover else p.surface, tween(200), label = "cardBg")
    val border by animateColorAsState(
        when {
            active -> p.accent.copy(alpha = 0.42f)
            borderAccent -> p.accent.copy(alpha = 0.28f)
            else -> p.cardBorder
        },
        tween(200),
        label = "cardBorder",
    )
    val lift by animateDpAsState(if (active) (-1).dp else 0.dp, tween(180), label = "cardLift")
    // 第 48 轮（v1.13.1）动效打磨：可点击卡片按下轻压缩 + 松手弹性回弹
    val pressScale by animateFloatAsState(
        targetValue = if (pressed && onClick != null) 0.992f else 1f,
        animationSpec = spring(dampingRatio = 0.5f, stiffness = Spring.StiffnessMediumLow),
        label = "cardPress",
    )
    val clickMod = if (onClick != null) {
        Modifier.clickable(interactionSource = interaction, indication = null, onClick = onClick)
    } else {
        Modifier
    }
    Column(
        modifier = modifier
            .offset(y = lift)
            .graphicsLayer { scaleX = pressScale; scaleY = pressScale }
            .clip(shape)
            .background(bg)
            .border(1.dp, border, shape)
            .then(clickMod)
            .padding(padding),
        content = content,
    )
}

enum class UiButtonKind { Primary, Secondary, Ghost, Danger }

/** 统一按钮：主按钮琥珀金实心（Apple 式单一强调色）；次要按钮透明细描边；幽灵按钮纯文字。 */
@Composable
fun UiButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    kind: UiButtonKind = UiButtonKind.Primary,
    enabled: Boolean = true,
    compact: Boolean = false,
    leading: (@Composable () -> Unit)? = null,
) {
    val p = LocalPalette.current
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    // 第 45 轮（v1.11.0）动效增强：按下轻微压缩 + 松手弹性回弹（spring，0.955 → 1）
    val pressed by interaction.collectIsPressedAsState()
    val pressScale by animateFloatAsState(
        targetValue = if (pressed && enabled) 0.955f else 1f,
        animationSpec = spring(dampingRatio = 0.45f, stiffness = Spring.StiffnessMediumLow),
        label = "btnPress",
    )
    val shape = RoundedCornerShape(if (compact) 8.dp else 10.dp)
    val alpha by animateFloatAsState(if (enabled) 1f else 0.40f, tween(160), label = "btnAlpha")
    val primaryHover = if (p.dark) Color(0xFFFFC584) else Color(0xFFA0561F)
    val baseBg by animateColorAsState(
        when (kind) {
            UiButtonKind.Primary -> if (hovered) primaryHover else p.accent
            UiButtonKind.Secondary -> if (hovered) p.surfaceHover else Color.Transparent
            UiButtonKind.Ghost -> if (hovered) p.surfaceHover else Color.Transparent
            UiButtonKind.Danger -> if (hovered) p.danger.copy(alpha = 0.18f) else p.danger.copy(alpha = 0.10f)
        },
        tween(160),
        label = "btnBg",
    )
    val borderColor by animateColorAsState(
        when (kind) {
            UiButtonKind.Secondary -> if (hovered) p.accent.copy(alpha = 0.40f) else p.cardBorder
            UiButtonKind.Danger -> p.danger.copy(alpha = 0.32f)
            else -> Color.Transparent
        },
        tween(160),
        label = "btnBorder",
    )
    val textColor = when (kind) {
        UiButtonKind.Primary -> if (p.dark) Color(0xFF1B140C) else Color(0xFFFFFBF5)
        UiButtonKind.Secondary -> p.text
        UiButtonKind.Ghost -> if (hovered) p.text else p.subText
        UiButtonKind.Danger -> p.danger
    }
    val hPad = if (compact) 11.dp else 17.dp
    val vPad = if (compact) 6.dp else 10.dp
    Box(
        modifier = modifier
            .graphicsLayer { this.alpha = alpha; scaleX = pressScale; scaleY = pressScale }
            .clip(shape)
            .background(baseBg)
            .border(1.dp, borderColor, shape)
            .clickable(interactionSource = interaction, indication = null, enabled = enabled, onClick = onClick)
            .padding(horizontal = hPad, vertical = vPad),
        contentAlignment = Alignment.Center,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
            if (leading != null) {
                leading()
                Spacer(Modifier.width(6.dp))
            }
            BasicText(
                text = text,
                style = TextStyle(
                    color = textColor,
                    fontSize = if (compact) 12.sp else 13.sp,
                    fontWeight = if (kind == UiButtonKind.Primary) FontWeight.SemiBold else FontWeight.Medium,
                    letterSpacing = 0.2.sp,
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

/** 小标签：无重描边，只用淡色底与同色文字（Apple 式 tag）。 */
@Composable
fun Pill(text: String, color: Color = LocalPalette.current.accent, modifier: Modifier = Modifier, filled: Boolean = true) {
    val shape = RoundedCornerShape(999.dp)
    Box(
        modifier = modifier
            .clip(shape)
            .background(if (filled) color.copy(alpha = 0.10f) else Color.Transparent)
            .padding(horizontal = 8.dp, vertical = 3.dp),
        contentAlignment = Alignment.Center,
    ) {
        BasicText(
            text = text,
            style = TextStyle(color = color, fontSize = 10.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.4.sp),
            maxLines = 1,
        )
    }
}

/** 区块标题：衬线标题（SamePursuit 气质）+ 灰色副标题，右侧可放操作。 */
@Composable
fun SectionHeader(
    title: String,
    subtitle: String = "",
    modifier: Modifier = Modifier,
    trailing: (@Composable () -> Unit)? = null,
) {
    val p = LocalPalette.current
    Row(modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            BasicText(
                title,
                style = TextStyle(color = p.text, fontSize = 18.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = 0.3.sp),
            )
            if (subtitle.isNotBlank()) {
                Spacer(Modifier.height(4.dp))
                BasicText(subtitle, style = TextStyle(color = p.subText, fontSize = 12.sp, letterSpacing = 0.2.sp))
            }
        }
        if (trailing != null) trailing()
    }
}

/** 入场动效：淡入 + 上移 8dp；按 index 做 40ms 错峰。 */
@Composable
fun AnimatedEntrance(index: Int = 0, modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    var shown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        if (index > 0) delay(index * 40L)
        shown = true
    }
    val alpha by animateFloatAsState(if (shown) 1f else 0f, tween(260), label = "enterAlpha")
    val ty by animateDpAsState(if (shown) 0.dp else 8.dp, tween(300, easing = FastOutSlowInEasing), label = "enterTy")
    Box(modifier.offset(y = ty).graphicsLayer { this.alpha = alpha }) { content() }
}

/** 呼吸圆点：运行中状态指示（只做透明度呼吸，柔和光晕）。 */
@Composable
fun PulseDot(color: Color, size: Dp = 6.dp) {
    val transition = rememberInfiniteTransition(label = "pulse")
    val a by transition.animateFloat(
        initialValue = 0.45f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(1100), RepeatMode.Reverse),
        label = "pulseAlpha",
    )
    Box(
        modifier = Modifier.size(size * 2.4f).clip(RoundedCornerShape(999.dp)).background(color.copy(alpha = 0.12f * a)),
        contentAlignment = Alignment.Center,
    ) {
        Box(Modifier.size(size).clip(RoundedCornerShape(999.dp)).background(color.copy(alpha = a)))
    }
}

/** 进度条：宽度缓动 700ms，琥珀→暖金渐变。 */
@Composable
fun ProgressBar(fraction: Float, modifier: Modifier = Modifier, height: Dp = 5.dp) {
    val p = LocalPalette.current
    val f by animateFloatAsState(fraction.coerceIn(0f, 1f), tween(700, easing = FastOutSlowInEasing), label = "barFill")
    Box(modifier.fillMaxWidth().height(height).clip(RoundedCornerShape(999.dp)).background(p.cardBorder.copy(alpha = 0.7f))) {
        if (f > 0f) {
            Box(
                Modifier
                    .fillMaxHeight()
                    .fillMaxWidth(f)
                    .clip(RoundedCornerShape(999.dp))
                    .background(Brush.horizontalGradient(listOf(p.accent, p.warning)))
            )
        }
    }
}

/** 环形进度：细弧线 800ms 缓动，衬线数字居中。 */
@Composable
fun ProgressRing(
    progress: Float,
    centerLabel: String,
    centerSub: String,
    size: Dp = 92.dp,
    stroke: Dp = 5.dp,
) {
    val p = LocalPalette.current
    val f by animateFloatAsState(progress.coerceIn(0f, 1f), tween(800, easing = FastOutSlowInEasing), label = "ring")
    Box(Modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val sw = stroke.toPx()
            val topLeft = Offset(sw / 2f, sw / 2f)
            val arcSize = Size(this.size.width - sw, this.size.height - sw)
            drawArc(color = p.cardBorder.copy(alpha = 0.85f), startAngle = -90f, sweepAngle = 360f, useCenter = false, topLeft = topLeft, size = arcSize, style = Stroke(sw, cap = StrokeCap.Round))
            if (f > 0.001f) {
                drawArc(
                    brush = Brush.sweepGradient(listOf(p.accent, p.warning, p.accent)),
                    startAngle = -90f,
                    sweepAngle = 360f * f,
                    useCenter = false,
                    topLeft = topLeft,
                    size = arcSize,
                    style = Stroke(sw, cap = StrokeCap.Round),
                )
            }
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            BasicText(centerLabel, style = TextStyle(color = p.text, fontSize = 22.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont))
            Spacer(Modifier.height(2.dp))
            BasicText(centerSub, style = TextStyle(color = p.subText, fontSize = 9.sp, letterSpacing = 1.4.sp, fontWeight = FontWeight.Medium))
        }
    }
}

/** 统计指标：无卡片，衬线大数字 + 小标签（放在一条细描边容器里，Apple 规格条风格）。 */
@Composable
fun StatTile(
    label: String,
    value: Int,
    hint: String,
    color: Color,
    modifier: Modifier = Modifier,
) {
    val p = LocalPalette.current
    val shown by animateIntAsState(value, tween(700, easing = FastOutSlowInEasing), label = "statValue")
    Column(modifier.padding(horizontal = 20.dp, vertical = 18.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(color))
            Spacer(Modifier.width(7.dp))
            BasicText(label, style = TextStyle(color = p.subText, fontSize = 12.sp, letterSpacing = 0.3.sp))
        }
        Spacer(Modifier.height(9.dp))
        Row(verticalAlignment = Alignment.Bottom) {
            BasicText(
                "$shown",
                style = TextStyle(color = p.text, fontSize = 30.sp, fontWeight = FontWeight.SemiBold, fontFamily = DisplayFont, letterSpacing = (-0.4).sp),
            )
            Spacer(Modifier.width(7.dp))
            BasicText(
                hint,
                style = TextStyle(color = p.placeholder, fontSize = 11.sp, letterSpacing = 0.5.sp),
                modifier = Modifier.padding(bottom = 5.dp),
                maxLines = 1,
            )
        }
    }
}

/** 空状态：极简圆环 + 两行文字，无花哨图标。 */
@Composable
fun EmptyState(title: String, hint: String, modifier: Modifier = Modifier, extra: (@Composable () -> Unit)? = null) {
    val p = LocalPalette.current
    Column(
        modifier = modifier.fillMaxWidth().padding(vertical = 18.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            Modifier.size(26.dp).clip(RoundedCornerShape(999.dp)).border(1.dp, p.cardBorder, RoundedCornerShape(999.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(p.accent.copy(alpha = 0.7f)))
        }
        Spacer(Modifier.height(12.dp))
        BasicText(title, style = TextStyle(color = p.text, fontSize = 13.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.2.sp))
        Spacer(Modifier.height(5.dp))
        BasicText(hint, style = TextStyle(color = p.subText, fontSize = 12.sp, lineHeight = 18.sp), modifier = Modifier.padding(horizontal = 12.dp))
        if (extra != null) {
            Spacer(Modifier.height(10.dp))
            extra()
        }
    }
}

/** 等宽小标签（flag / 参数名 / id）。 */
@Composable
fun MonoChip(text: String, modifier: Modifier = Modifier, color: Color = LocalPalette.current.subText) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(6.dp)
    Box(
        modifier = modifier
            .clip(shape)
            .background(p.surfaceHigh.copy(alpha = 0.65f))
            .border(1.dp, p.cardBorder.copy(alpha = 0.8f), shape)
            .padding(horizontal = 7.dp, vertical = 2.dp),
    ) {
        BasicText(
            text,
            style = TextStyle(color = color, fontSize = 11.sp, fontFamily = FontFamily.Monospace),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** 顶部细线：暖金渐隐。 */
@Composable
fun GradientHairline(modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    Box(
        modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(Brush.horizontalGradient(listOf(p.accent.copy(alpha = 0.55f), p.accent.copy(alpha = 0.12f), Color.Transparent)))
    )
}

/** 导航图标：ImageVector 着色。 */
@Composable
fun NavGlyph(tab: Tab, selected: Boolean, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    Image(
        painter = rememberVectorPainter(tabIcon(tab)),
        contentDescription = tab.label,
        modifier = modifier.size(17.dp),
        colorFilter = ColorFilter.tint(if (selected) p.accent else p.subText.copy(alpha = 0.85f)),
    )
}

/** 通用横向悬停容器。 */
@Composable
fun HoverBox(
    modifier: Modifier = Modifier,
    hoverable: Boolean = true,
    shape: Shape = RoundedCornerShape(10.dp),
    onClick: (() -> Unit)? = null,
    content: @Composable BoxScope.() -> Unit,
) {
    val p = LocalPalette.current
    val interaction = remember { MutableInteractionSource() }
    val hovered by interaction.collectIsHoveredAsState()
    val bg by animateColorAsState(if (hoverable && hovered) p.surfaceHover else Color.Transparent, tween(180), label = "hoverBg")
    val clickMod = if (onClick != null) Modifier.clickable(interactionSource = interaction, indication = null, onClick = onClick) else Modifier
    Box(modifier.clip(shape).background(bg).then(clickMod), content = content)
}

/** 第 46 轮（v1.12.0）动效：骨架屏 shimmer（manifest 未就绪时占位，线性高光 1.3s 循环）。 */
@Composable
fun ShimmerBox(modifier: Modifier = Modifier, shape: Shape = RoundedCornerShape(8.dp)) {
    val p = LocalPalette.current
    val transition = rememberInfiniteTransition(label = "shimmer")
    val x by transition.animateFloat(
        initialValue = -380f,
        targetValue = 900f,
        animationSpec = infiniteRepeatable(tween(1300, easing = FastOutSlowInEasing), RepeatMode.Restart),
        label = "shimmerX",
    )
    val base = if (p.dark) p.surfaceHigh else p.surfaceHigh.copy(alpha = 0.9f)
    val brush = Brush.linearGradient(
        colors = listOf(base.copy(alpha = 0.45f), p.surfaceHover.copy(alpha = 0.95f), base.copy(alpha = 0.45f)),
        start = Offset(x, 0f),
        end = Offset(x + 240f, 0f),
    )
    Box(modifier.clip(shape).background(brush))
}

/** 第 46 轮（v1.12.0）动效：底部轻提示；第 48 轮（v1.13.1）打磨：底部 2dp 暖金倒计时细线（与 1.9s 自动淡出同步，progressKey 变化重置）。 */
@Composable
fun ToastBanner(message: String, progressKey: Any? = message, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(999.dp)
    var started by remember(progressKey) { mutableStateOf(false) }
    LaunchedEffect(progressKey) { started = true }
    val remain by animateFloatAsState(
        targetValue = if (started) 0f else 1f,
        animationSpec = tween(1900, easing = LinearEasing),
        label = "toastRemain",
    )
    Box(
        modifier = modifier
            .clip(shape)
            .background(p.surfaceHigh)
            .border(1.dp, p.accent.copy(alpha = 0.35f), shape),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(Modifier.size(5.dp).clip(RoundedCornerShape(999.dp)).background(p.accent))
            Spacer(Modifier.width(8.dp))
            BasicText(message, style = TextStyle(color = p.text, fontSize = 12.sp, fontWeight = FontWeight.Medium, letterSpacing = 0.2.sp))
        }
        if (remain > 0.002f) {
            Box(
                Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth(remain.coerceIn(0f, 1f))
                    .height(2.dp)
                    .background(Brush.horizontalGradient(listOf(p.accent, p.warning))),
            )
        }
    }
}
