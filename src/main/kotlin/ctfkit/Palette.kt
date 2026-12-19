package ctfkit

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * 自己的一套配色：
 * 第 44 轮（前端高保真样张）：深色科技感（类 Linear / Vercel）——
 * 近黑画布、细描边卡片、靛蓝→薄荷青渐变强调色；浅色主题保留同结构的高对比配色。
 */
data class Palette(
    val dark: Boolean,
    val text: Color,
    val subText: Color,
    val placeholder: Color,
    val fieldBg: Color,
    val fieldBorder: Color,
    val fieldFocus: Color,
    val mono: Color,
    val accent: Color,
    val selectedBg: Color,
    val cardBorder: Color,
    // 第 44 轮：设计系统 token（背景 / 表面层 / 渐变强调 / 语义色）
    val bg: Color = Color(0xFF08090C),
    val bgElevated: Color = Color(0xFF0C0E13),
    val surface: Color = Color(0xFF101218),
    val surfaceHover: Color = Color(0xFF151822),
    val surfaceHigh: Color = Color(0xFF181C26),
    val accent2: Color = Color(0xFF5EEAD4),
    val success: Color = Color(0xFF34D399),
    val warning: Color = Color(0xFFFBBF24),
    val danger: Color = Color(0xFFF87171),
)

private val BadgeColors = mapOf(
    "web" to Color(0xFF58A6FF),
    "reverse" to Color(0xFFBC8CFF),
    "crypto" to Color(0xFFE3B341),
    "pwn" to Color(0xFFFF7B72),
    "ai_security" to Color(0xFF3FB68B),
    "misc" to Color(0xFFA5ADBA),
    "traffic" to Color(0xFF39C5CF),
    "forensics" to Color(0xFFF778BA),
    "kernel" to Color(0xFF9ECE6A),
    "automation" to Color(0xFFFF9E64),
    "blockchain" to Color(0xFF9AA5FF),
    "mobile" to Color(0xFF7EE2C8),
    "cloud" to Color(0xFF66C2FF),
)

val DarkPalette = Palette(
    dark = true,
    bg = Color(0xFF080C12),
    bgElevated = Color(0xFF0B1018),
    surface = Color(0xFF10151E),
    surfaceHover = Color(0xFF141A25),
    surfaceHigh = Color(0xFF1A212E),
    text = Color(0xFFF4EEE2),
    subText = Color(0xFFA19F96),
    placeholder = Color(0xFF6B6D68),
    fieldBg = Color(0xFF0A0F17),
    fieldBorder = Color(0xFF262E3A),
    fieldFocus = Color(0xFFF2B36B),
    mono = Color(0xFFD8D1C2),
    accent = Color(0xFFF2B36B),
    accent2 = Color(0xFF9BC4A0),
    selectedBg = Color(0xFF221B14),
    cardBorder = Color(0xFF1D2530),
    success = Color(0xFF97C49D),
    warning = Color(0xFFFFDA83),
    danger = Color(0xFFE58B7A),
)

val LightPalette = Palette(
    dark = false,
    bg = Color(0xFFF5F4F0),
    bgElevated = Color(0xFFEFEDE6),
    surface = Color(0xFFFDFCFA),
    surfaceHover = Color(0xFFF7F5F0),
    surfaceHigh = Color(0xFFEFECE4),
    text = Color(0xFF1D1D1F),
    subText = Color(0xFF6E6A63),
    placeholder = Color(0xFF99958C),
    fieldBg = Color(0xFFFFFFFF),
    fieldBorder = Color(0xFFDAD6CC),
    fieldFocus = Color(0xFFB8652A),
    mono = Color(0xFF3A352D),
    accent = Color(0xFFB8652A),
    accent2 = Color(0xFF557A5E),
    selectedBg = Color(0xFFF1E6D9),
    cardBorder = Color(0xFFE3DED3),
    success = Color(0xFF3F7A52),
    warning = Color(0xFFB7791F),
    danger = Color(0xFFC0453A),
)

val LocalPalette = staticCompositionLocalOf { DarkPalette }

fun badgeColor(category: String): Color = BadgeColors[category] ?: Color(0xFF8AB4F8)

fun badgeText(category: String): String = when (category) {
    "web" -> "W"
    "reverse" -> "R"
    "crypto" -> "C"
    "pwn" -> "P"
    "ai_security" -> "AI"
    "misc" -> "M"
    "traffic" -> "TR"
    "forensics" -> "FO"
    "kernel" -> "KE"
    "automation" -> "AU"
    "blockchain" -> "BC"
    "mobile" -> "MO"
    "cloud" -> "CL"
    else -> category.take(2).uppercase()
}

/** 方向的彩色徽标（字母缩写）。工作台卡片、方向页、工具页左列方向头都用它，一眼能分出方向。 */
@Composable
fun DirectionBadge(category: String, size: Dp = 38.dp) {
    val color = badgeColor(category)
    Box(
        modifier = Modifier
            .size(size)
            .clip(RoundedCornerShape(11.dp))
            .background(color.copy(alpha = 0.12f))
            .border(1.dp, color.copy(alpha = 0.34f), RoundedCornerShape(11.dp)),
        contentAlignment = Alignment.Center,
    ) {
        BasicText(
            text = badgeText(category),
            style = TextStyle(color = color, fontSize = (size.value * 0.34f).sp, fontWeight = FontWeight.SemiBold),
        )
    }
}