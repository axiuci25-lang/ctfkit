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
 * 自己的一套配色（2026-12-17 第 8 轮加）：
 * 之前 InputField / Mono 的颜色写死成深色主题色（白字浅灰），切浅色主题后白底浅字看不清。
 * 这里按深/浅两套给出正文、次要文字、输入框底色/描边/聚焦色、等宽输出色、方向徽标色。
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
    text = Color(0xFFECEEF1),
    subText = Color(0xFFB4BAC3),
    placeholder = Color(0xFF7C828C),
    fieldBg = Color(0xFF15171A),
    fieldBorder = Color(0xFF4A505A),
    fieldFocus = Color(0xFF8AB4F8),
    mono = Color(0xFFD7DADF),
    accent = Color(0xFF8AB4F8),
    selectedBg = Color(0xFF1E2530),
    cardBorder = Color(0xFF3B414B),
)

val LightPalette = Palette(
    dark = false,
    text = Color(0xFF1A1C20),
    subText = Color(0xFF525862),
    placeholder = Color(0xFF878D97),
    fieldBg = Color(0xFFFFFFFF),
    fieldBorder = Color(0xFFAEB5C0),
    fieldFocus = Color(0xFF2F6FED),
    mono = Color(0xFF1F2328),
    accent = Color(0xFF2F6FED),
    selectedBg = Color(0xFFE6EEFD),
    cardBorder = Color(0xFFC2C8D2),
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
            .clip(RoundedCornerShape(10.dp))
            .background(color.copy(alpha = 0.20f))
            .border(1.5.dp, color, RoundedCornerShape(10.dp)),
        contentAlignment = Alignment.Center,
    ) {
        BasicText(
            text = badgeText(category),
            style = TextStyle(color = color, fontSize = (size.value * 0.36f).sp, fontWeight = FontWeight.Bold),
        )
    }
}