package ctfkit

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/**
 * 四个导航图标：不依赖 miuix-icons-symbol（该制品 0.9.4 不存在，只有 0.9.5-rc 才有），
 * 用 Compose 自带的 ImageVector.Builder 手画，颜色由 Miuix 的 Icon 自动 tint。
 *
 * 2026-12-17 第 8 轮重画（用户反馈「图标有空白」）：
 *  - 工作台：四宫格（保留，略放大到 3..21，四块更饱满）
 *  - 方向：旗子 → 改成「指南针」（圆环 + 菱形指针），指引方向的语义更直观
 *  - 工具：终端窗口 + >_（保留）
 *  - 设置：三条滑杆 → 改成「齿轮」（圆环 + 8 个齿）
 * 所有图形都在 24×24 viewport 内，无悬空/残缺路径。
 */
private fun vector(name: String, block: ImageVector.Builder.() -> Unit): ImageVector =
    ImageVector.Builder(
        name = name,
        defaultWidth = 24.dp,
        defaultHeight = 24.dp,
        viewportWidth = 24f,
        viewportHeight = 24f,
    ).apply(block).build()

private val iconWorkbench: ImageVector = vector("ctfkit-workbench") {
    path(fill = SolidColor(Color.Black)) {
        // 四宫格
        moveTo(3f, 3f); lineTo(10.5f, 3f); lineTo(10.5f, 10.5f); lineTo(3f, 10.5f); close()
        moveTo(13.5f, 3f); lineTo(21f, 3f); lineTo(21f, 10.5f); lineTo(13.5f, 10.5f); close()
        moveTo(3f, 13.5f); lineTo(10.5f, 13.5f); lineTo(10.5f, 21f); lineTo(3f, 21f); close()
        moveTo(13.5f, 13.5f); lineTo(21f, 13.5f); lineTo(21f, 21f); lineTo(13.5f, 21f); close()
    }
}

private val iconDirections: ImageVector = vector("ctfkit-directions") {
    // 指南针：圆环（两段半圆弧）+ 菱形指针（指向右上）
    path(stroke = SolidColor(Color.Black), strokeLineWidth = 2f) {
        moveTo(21f, 12f)
        arcTo(9f, 9f, 0f, false, true, 3f, 12f)
        arcTo(9f, 9f, 0f, false, true, 21f, 12f)
        close()
    }
    path(fill = SolidColor(Color.Black)) {
        moveTo(16.4f, 7.6f); lineTo(13.2f, 13.2f); lineTo(7.6f, 16.4f); lineTo(10.8f, 10.8f); close()
    }
}

private val iconToolbox: ImageVector = vector("ctfkit-toolbox") {
    path(stroke = SolidColor(Color.Black), strokeLineWidth = 2f) {
        // 终端窗口 + ">_" 提示符
        moveTo(4f, 5f); lineTo(20f, 5f); lineTo(20f, 19f); lineTo(4f, 19f); close()
        moveTo(8f, 10f); lineTo(11f, 12.5f); lineTo(8f, 15f)
        moveTo(13f, 15f); lineTo(16.5f, 15f)
    }
}

private val iconSettings: ImageVector = vector("ctfkit-settings") {
    // 齿轮：圆环（r=4.4）+ 8 个梯形齿（rIn=5.2 → rOut=9.0，每齿张角 ±10°）
    path(stroke = SolidColor(Color.Black), strokeLineWidth = 2.2f, strokeLineCap = StrokeCap.Round) {
        moveTo(16.4f, 12f)
        arcTo(4.4f, 4.4f, 0f, false, true, 7.6f, 12f)
        arcTo(4.4f, 4.4f, 0f, false, true, 16.4f, 12f)
        close()
    }
    path(fill = SolidColor(Color.Black)) {
        for (i in 0 until 8) {
            val a = Math.toRadians((i * 45).toDouble())
            val a1 = a - Math.toRadians(10.0)
            val a2 = a + Math.toRadians(10.0)
            val r0 = 5.2
            val r1 = 9.0
            moveTo((12.0 + r0 * Math.cos(a1)).toFloat(), (12.0 + r0 * Math.sin(a1)).toFloat())
            lineTo((12.0 + r1 * Math.cos(a1)).toFloat(), (12.0 + r1 * Math.sin(a1)).toFloat())
            lineTo((12.0 + r1 * Math.cos(a2)).toFloat(), (12.0 + r1 * Math.sin(a2)).toFloat())
            lineTo((12.0 + r0 * Math.cos(a2)).toFloat(), (12.0 + r0 * Math.sin(a2)).toFloat())
            close()
        }
    }
}

fun tabIcon(tab: Tab): ImageVector = when (tab) {
    Tab.Workbench -> iconWorkbench
    Tab.Directions -> iconDirections
    Tab.Toolbox -> iconToolbox
    Tab.Settings -> iconSettings
}