package ctfkit.runner

import java.io.File

/** 一次历史运行的摘要（来自 runs/run-xxx/meta.json）。 */
data class RunRecord(
    val runId: String,
    val toolId: String,
    val args: List<String>,
    val exitCode: Int,
    val timedOut: Boolean,
    val durationMs: Long,
    val startedAt: Long,
    val dir: File,
) {
    fun stdout(): String = try {
        File(dir, "stdout.txt").takeIf { it.isFile }?.readText(Charsets.UTF_8) ?: ""
    } catch (_: Exception) {
        ""
    }
}

/** runs/ 目录的读取与清理（T08「最近任务」）。 */
object RunsStore {
    fun list(runsDir: File): List<RunRecord> {
        val dirs = runsDir.listFiles { f -> f.isDirectory && f.name.startsWith("run-") } ?: return emptyList()
        val out = ArrayList<RunRecord>()
        for (d in dirs) {
            val meta = File(d, "meta.json")
            if (!meta.isFile) continue
            val o = try {
                parseJson(meta.readText(Charsets.UTF_8)).obj()
            } catch (_: Exception) {
                null
            } ?: continue
            out.add(
                RunRecord(
                    runId = o["run_id"].str() ?: d.name,
                    toolId = o["tool_id"].str() ?: "?",
                    args = o["args"].arr()?.mapNotNull { it.str() } ?: emptyList(),
                    exitCode = (o["exit_code"] as? JVal.Num)?.value?.toInt() ?: -1,
                    timedOut = (o["timed_out"] as? JVal.Bool)?.value ?: false,
                    durationMs = (o["duration_ms"] as? JVal.Num)?.value?.toLong() ?: 0,
                    startedAt = (o["started_at"] as? JVal.Num)?.value?.toLong() ?: d.lastModified(),
                    dir = d,
                )
            )
        }
        return out.sortedByDescending { it.startedAt }
    }

    /** 删除 runs/ 下所有 run-* 目录/文件（不动 lab.log 等其他文件）；返回删除个数。 */
    fun clear(runsDir: File): Int {
        val files = runsDir.listFiles { f -> f.name.startsWith("run-") } ?: return 0
        var n = 0
        for (f in files) {
            val ok = if (f.isDirectory) f.deleteRecursively() else f.delete()
            if (ok) n++
        }
        return n
    }
}