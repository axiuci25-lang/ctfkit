package ctfkit

import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.WindowPosition
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import java.awt.Dimension
import java.awt.GraphicsEnvironment

fun main() = application {
    val windowState = rememberWindowState(
        size = initialWindowSize(),
        position = WindowPosition(Alignment.Center),
    )
    Window(
        onCloseRequest = ::exitApplication,
        title = "CTFkit",
        state = windowState,
        icon = painterResource("ctfkit_256.png"),
    ) {
        // 第 43 轮（v1.10.1）：限制窗口最小尺寸，避免侧栏 320dp 工具列表 + 右侧详情被压到不可读
        LaunchedEffect(Unit) { window.minimumSize = Dimension(960, 640) }
        // 窗口级文件拖放（文件参数框能把拖进来的文件路径填进去）
        FileDrop.install(window)
        App()
    }
}

/**
 * 默认 1200×780；屏幕工作区放不下时按工作区收缩（四周留 40dp 余量）。
 * 实测本机 1920×1200 @150% → 工作区 1280×752 用户坐标单位：原来 1200×780 会被任务栏/屏幕顶裁掉标题栏，
 * 收缩到 1200×672 后居中正好完整显示。单位按 Windows 用户坐标 ≈ dp（Compose Desktop 在 150% 缩放下 1dp=1.5px）。
 */
private fun initialWindowSize(): DpSize {
    var w = 1200
    var h = 780
    try {
        val wa = GraphicsEnvironment.getLocalGraphicsEnvironment().maximumWindowBounds
        if (wa.width > 0 && wa.height > 0) {
            w = minOf(w, wa.width - 80)
            h = minOf(h, wa.height - 80)
        }
    } catch (_: Exception) {
    }
    return DpSize(w.coerceAtLeast(760).dp, h.coerceAtLeast(520).dp)
}