package ctfkit

import java.awt.datatransfer.DataFlavor
import java.awt.dnd.DnDConstants
import java.awt.dnd.DropTarget
import java.awt.dnd.DropTargetAdapter
import java.awt.dnd.DropTargetDropEvent
import java.io.File

/**
 * 窗口级文件拖放（2026-12-17 第 8 轮加）：
 * Compose Desktop 1.12 跨平台 dragAndDropTarget API 在桌面端拿文件路径比较绕，这里直接用 AWT 的 DropTarget
 * 挂在 ComposeWindow 上：把拖进窗口的文件列表交给当前注册的接收器（文件参数框），全窗口都能接。
 */
object FileDrop {
    /** 当前接收器：返回 true 表示已消费（填进了某个文件参数框）。 */
    @Volatile
    var receiver: ((List<File>) -> Boolean)? = null

    private var installed = false

    fun install(window: java.awt.Window) {
        if (installed) return
        installed = true
        try {
            val target = DropTarget(
                window,
                DnDConstants.ACTION_COPY,
                object : DropTargetAdapter() {
                    override fun drop(dtde: DropTargetDropEvent) {
                        try {
                            dtde.acceptDrop(DnDConstants.ACTION_COPY)
                            val tr = dtde.transferable
                            @Suppress("UNCHECKED_CAST")
                            val files = (tr.getTransferData(DataFlavor.javaFileListFlavor) as? List<File>) ?: emptyList()
                            val ok = files.isNotEmpty() && (receiver?.invoke(files) ?: false)
                            dtde.dropComplete(ok)
                        } catch (_: Exception) {
                            try {
                                dtde.dropComplete(false)
                            } catch (_: Exception) {
                            }
                        }
                    }
                },
                true,
            )
            window.dropTarget = target
        } catch (_: Exception) {
        }
    }
}