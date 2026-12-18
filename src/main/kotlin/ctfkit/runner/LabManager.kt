package ctfkit.runner

import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/** 本地靶场（scripts/web/lab/vuln_lab.py）一键起停（T08）。 */
class LabManager(
    private val scriptsDir: File,
    private val runsDir: File,
    private val pythonPath: () -> String?,
) {
    data class LabState(val running: Boolean, val port: Int, val url: String, val hint: String)

    private var proc: Process? = null
    private var currentPort: Int = 8899

    fun state(): LabState {
        val p = proc
        return if (p != null && p.isAlive) {
            LabState(true, currentPort, "http://127.0.0.1:$currentPort", "本地靶场运行中（pid ${p.pid()}）")
        } else {
            LabState(false, 0, "", "本地靶场未启动")
        }
    }

    fun start(port: Int = 8899): LabState {
        val old = proc
        if (old != null && old.isAlive) return state()
        val lab = File(scriptsDir, "web/lab/vuln_lab.py")
        if (!lab.isFile) return LabState(false, 0, "", "找不到靶场脚本：${lab.absolutePath}")
        val probe = PythonProbe.detect(pythonPath())
        if (!probe.found) return LabState(false, 0, "", probe.hint)
        return try {
            runsDir.mkdirs()
            val log = File(runsDir, "lab.log")
            val cmd = probe.command + lab.absolutePath + "--port" + port.toString()
            val np = ProcessBuilder(cmd)
                .directory(File(scriptsDir, "web"))
                .redirectErrorStream(true)
                .redirectOutput(log)
                .start()
            proc = np
            currentPort = port
            // 最多等 ~3 秒看端口是否起来
            var up = false
            val deadline = System.currentTimeMillis() + 3000
            while (System.currentTimeMillis() < deadline) {
                if (!np.isAlive) break
                if (canConnect(port)) {
                    up = true
                    break
                }
                Thread.sleep(120)
            }
            if (!np.isAlive) {
                proc = null
                LabState(false, 0, "", "靶场启动失败，退出码 ${np.exitValue()}（日志 runs/lab.log）")
            } else {
                LabState(true, port, "http://127.0.0.1:$port", "本地靶场已启动（pid ${np.pid()}${if (up) "" else "，端口响应稍慢"}）")
            }
        } catch (e: Exception) {
            proc = null
            LabState(false, 0, "", "启动失败：${e.message ?: e.javaClass.simpleName}")
        }
    }

    fun stop(): LabState {
        val p = proc
        if (p != null && p.isAlive) {
            p.destroy()
            try {
                if (!p.waitFor(2, TimeUnit.SECONDS)) p.destroyForcibly()
            } catch (_: Exception) {
                p.destroyForcibly()
            }
        }
        proc = null
        return LabState(false, 0, "", "本地靶场已停止")
    }

    private fun canConnect(port: Int): Boolean {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", port), 300)
                true
            }
        } catch (_: Exception) {
            false
        }
    }
}