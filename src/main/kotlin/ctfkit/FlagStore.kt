package ctfkit

import ctfkit.runner.JVal
import ctfkit.runner.arr
import ctfkit.runner.obj
import ctfkit.runner.parseJson
import ctfkit.runner.str
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/** 第 32 轮（v1.3.0）：Flag 提交记录（本地持久化到 lab_flags.json，可一键清空）。 */
data class FlagRecord(
    val flag: String,
    val challengeId: String,
    val title: String,
    val at: Long,
)

data class FlagSubmitResult(
    val ok: Boolean,
    val message: String,
    val challengeId: String = "",
    val title: String = "",
)

fun resolveFlagsFile(): File {
    return System.getProperty("ctfkit.flags")?.let { File(it) } ?: File("lab_flags.json")
}

private fun jsonEsc(s: String): String = buildString {
    for (ch in s) {
        when (ch) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (ch.code < 0x20) append("\\u%04x".format(ch.code)) else append(ch)
        }
    }
}

fun loadFlagRecords(file: File): List<FlagRecord> {
    if (!file.isFile) return emptyList()
    return runCatching {
        val arr = parseJson(file.readText(Charsets.UTF_8)).arr() ?: return@runCatching emptyList()
        arr.mapNotNull { e ->
            val o = e.obj() ?: return@mapNotNull null
            val flag = o["flag"].str() ?: ""
            val cid = o["challenge_id"].str() ?: ""
            val title = o["title"].str() ?: ""
            val at = (o["at"] as? JVal.Num)?.value?.toLong() ?: 0L
            if (flag.isEmpty() || cid.isEmpty()) null else FlagRecord(flag, cid, title, at)
        }
    }.getOrDefault(emptyList())
}

fun saveFlagRecords(file: File, records: List<FlagRecord>) {
    val json = records.joinToString(",", "[", "]") { r ->
        "{\"flag\":\"${jsonEsc(r.flag)}\",\"challenge_id\":\"${jsonEsc(r.challengeId)}\",\"title\":\"${jsonEsc(r.title)}\",\"at\":${r.at}}"
    }
    runCatching { file.writeText(json, Charsets.UTF_8) }
}

/** 第 39 轮（v1.9.0）：从本地靶场 GET /challenges 拉 34 关列表，供 Flag 提交卡「关卡下拉」使用；失败返回空列表。 */
fun fetchChallengesFromLab(labUrl: String): List<ArgOption> {
    return runCatching {
        val conn = URL("${labUrl.trimEnd('/')}/challenges").openConnection() as HttpURLConnection
        conn.requestMethod = "GET"
        conn.connectTimeout = 2500
        conn.readTimeout = 4000
        val code = conn.responseCode
        if (code !in 200..299) return@runCatching emptyList()
        val text = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        val arr = parseJson(text).obj()?.get("challenges")?.arr() ?: return@runCatching emptyList()
        arr.mapNotNull { e ->
            val o = e.obj() ?: return@mapNotNull null
            val id = o["id"].str() ?: return@mapNotNull null
            val title = o["title"].str() ?: id
            val diff = o["difficulty"].str() ?: ""
            ArgOption(id, "【$diff】$title（$id）")
        }
    }.getOrDefault(emptyList())
}

/** 把 flag 提交给本地靶场校验（POST /api/submit）。失败/未启动都返回可读 message，不抛异常。
 *  第 39 轮（v1.9.0）：可选 challengeId —— 错误提交时靶场据此把这次失败记到对应关卡的错题本；空串 = 记「未归因」。 */
fun submitFlagToLab(labUrl: String, flag: String, challengeId: String = ""): FlagSubmitResult {
    return runCatching {
        val conn = URL("${labUrl.trimEnd('/')}/api/submit").openConnection() as HttpURLConnection
        conn.requestMethod = "POST"
        conn.connectTimeout = 4000
        conn.readTimeout = 6000
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
        val body = if (challengeId.isBlank()) "{\"flag\":\"${jsonEsc(flag)}\"}"
                   else "{\"flag\":\"${jsonEsc(flag)}\",\"challenge_id\":\"${jsonEsc(challengeId)}\"}"
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
        val o = runCatching { parseJson(text).obj() }.getOrNull()
        val ok = (o?.get("ok") as? JVal.Bool)?.value ?: false
        val msg = o?.get("message")?.str() ?: if (code in 200..299) "提交完成" else "提交失败（HTTP $code）"
        FlagSubmitResult(ok, msg, o?.get("challenge_id")?.str() ?: "", o?.get("title")?.str() ?: "")
    }.getOrElse { FlagSubmitResult(false, "连不上本地靶场：${it.message ?: "未知错误"}（先启动本地靶场）") }
}

// ── 第 33 轮（v1.4.0）：工具收藏持久化（重启不丢收藏） ──────────────────────────────
fun resolveFavoritesFile(): File {
    return System.getProperty("ctfkit.favorites")?.let { File(it) } ?: File("tool_favorites.json")
}

fun loadFavoriteIds(file: File): Set<String> {
    if (!file.isFile) return emptySet()
    return runCatching {
        parseJson(file.readText(Charsets.UTF_8)).arr()?.mapNotNull { it.str() }?.toSet() ?: emptySet()
    }.getOrDefault(emptySet())
}

fun saveFavoriteIds(file: File, ids: Set<String>) {
    val json = ids.sorted().joinToString(",", "[", "]") { "\"${jsonEsc(it)}\"" }
    runCatching { file.writeText(json, Charsets.UTF_8) }
}

/** 第 34 轮（v1.5.0）：向本地靶场 GET /api/next 取「下一关推荐」文案。 */
data class NextChallengeResult(val ok: Boolean, val message: String)

fun fetchNextFromLab(labUrl: String): NextChallengeResult {
    return runCatching {
        val conn = URL("${labUrl.trimEnd('/')}/api/next").openConnection() as HttpURLConnection
        conn.requestMethod = "GET"
        conn.connectTimeout = 2500
        conn.readTimeout = 4000
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
        if (code !in 200..299) return@runCatching NextChallengeResult(false, "获取推荐失败（HTTP $code）")
        val o = parseJson(text).obj()
        val ok = (o?.get("ok") as? JVal.Bool)?.value ?: false
        val prog = o?.get("progress")?.obj()
        val count = (prog?.get("count") as? JVal.Num)?.value?.toInt() ?: 0
        val total = (prog?.get("total") as? JVal.Num)?.value?.toInt() ?: 34
        val next = o?.get("next")?.obj()
        val msg = if (next == null) {
            "🎉 全部 $total 关已完成（$count/$total）"
        } else {
            val id = next["id"].str() ?: "?"
            val title = next["title"].str() ?: id
            val diff = next["difficulty"].str() ?: ""
            val path = next["path"].str() ?: ""
            "下一关推荐：$title（$id · $diff · $path）｜ 进度 $count/$total"
        }
        NextChallengeResult(ok, msg)
    }.getOrElse { NextChallengeResult(false, "连不上本地靶场：${it.message ?: "未知错误"}（先启动本地靶场）") }
}

/** 把已完成关卡 id 列表同步到靶场 /api/progress（空列表 = 清零靶场进度）。 */
fun syncProgressToLab(labUrl: String, doneIds: List<String>): Boolean {
    return runCatching {
        val conn = URL("${labUrl.trimEnd('/')}/api/progress").openConnection() as HttpURLConnection
        conn.requestMethod = "POST"
        conn.connectTimeout = 2500
        conn.readTimeout = 4000
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
        val body = "{\"done\":[" + doneIds.distinct().joinToString(",") { "\"${jsonEsc(it)}\"" } + "]}"
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val code = conn.responseCode
        if (code !in 200..299) return@runCatching false
        val text = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        val o = runCatching { parseJson(text).obj() }.getOrNull()
        (o?.get("ok") as? JVal.Bool)?.value ?: false
    }.getOrDefault(false)
}