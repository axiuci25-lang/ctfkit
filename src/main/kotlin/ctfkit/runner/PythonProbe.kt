package ctfkit.runner

import java.util.concurrent.TimeUnit

/** 探测本机 Python 3（Q6=B：不内嵌，用户自装；找不到就给出指引，不崩）。 */
object PythonProbe {
    data class Probe(val found: Boolean, val command: List<String>, val version: String?, val hint: String)

    fun candidates(): List<List<String>> = listOf(
        listOf("python"),
        listOf("python3"),
        listOf("py", "-3"),
    )

    private fun runVersion(cmd: List<String>, timeoutSec: Long = 6): Pair<Int, String> {
        return try {
            val p = ProcessBuilder(cmd + "--version").redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            if (!p.waitFor(timeoutSec, TimeUnit.SECONDS)) {
                p.destroyForcibly()
                return -1 to out
            }
            p.exitValue() to out.trim()
        } catch (e: Exception) {
            -1 to (e.message ?: e.javaClass.simpleName)
        }
    }

    fun detect(preferred: String? = null): Probe {
        val list = ArrayList<List<String>>()
        if (!preferred.isNullOrBlank()) list.add(listOf(preferred.trim()))
        list.addAll(candidates())
        for (cmd in list) {
            val (code, out) = runVersion(cmd)
            if (code == 0 && out.contains("Python 3")) {
                val ver = out.lines().firstOrNull { it.contains("Python") }?.trim()
                return Probe(true, cmd, ver, "已找到 Python：${cmd.joinToString(" ")}（$ver）")
            }
        }
        return Probe(
            false, emptyList(), null,
            "未找到 Python 3。请安装 Python 3.9+，再到「设置 → 运行时」指定 python.exe 的完整路径。"
        )
    }
}