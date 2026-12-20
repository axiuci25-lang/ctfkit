package ctfkit

import ctfkit.runner.JVal
import ctfkit.runner.arr
import ctfkit.runner.obj
import ctfkit.runner.parseJson
import ctfkit.runner.str
import java.io.File

/** 第 48 轮（v1.13.1）修 bug：工作台/关于页曾硬编码旧口径关卡数与 flag 数；统一收口到这里避免再次漂移。 */
object LabMeta {
    const val LEVELS = 54
    const val FLAGS = 53
    const val GUIDES = 54
    const val TEST_SUITES = 71
    const val TEST_CASES = 500
    const val ACADEMY_TOTAL = 36
}

/** manifest 里的一个参数（对应脚本的 CLI 开关；positional=true 时是位置参数，不带 --flag）。 */
data class ArgSpec(
    val key: String,
    val label: String,
    val type: String,
    val required: Boolean,
    val advanced: Boolean,
    val default: String?,
    val placeholder: String?,
    val options: List<ArgOption>,
    val positional: Boolean = false,
) {
    /** CLI 开关：`-n` 这种本来就带横线的原样用，其余加 `--`（如 `max-cols` → `--max-cols`）；位置参数为空串。 */
    val flag: String get() = if (positional) "" else if (key.startsWith("-")) key else "--$key"
}

data class ArgOption(val value: String, val label: String)

/** manifest 里的一个工具。 */
data class ToolSpec(
    val id: String,
    val category: String,
    val kit: String,
    val group: String,
    val name: String,
    val desc: String,
    val whenText: String,
    val need: String,
    val got: String,
    val entry: String?,
    val status: String,
    val args: List<ArgSpec>,
    val deps: List<String>,
    val source: String,
    val author: String,
    val license: String,
    val changes: String,
    val risk: String,
    val network: Boolean,
    val writesFiles: Boolean,
)

data class DirectionSpec(val id: String, val name: String, val tagline: String, val kits: List<String>)

data class ManifestData(
    val appName: String,
    val appVersion: String,
    val author: String,
    val directions: List<DirectionSpec>,
    val tools: List<ToolSpec>,
) {
    // 第 29 轮性能整理：方向卡/工具页每次重组都 filter 297 个工具 → 改为按方向预分组缓存 + 按 id 查表
    private val toolsByCategory: Map<String, List<ToolSpec>> by lazy { tools.groupBy { it.category } }
    private val toolsById: Map<String, ToolSpec> by lazy { tools.associateBy { it.id } }
    fun toolsOf(category: String): List<ToolSpec> = toolsByCategory[category] ?: emptyList()
    fun toolById(id: String): ToolSpec? = toolsById[id]
    val readyCount: Int get() = tools.count { it.status == "ready" }
    val plannedCount: Int get() = tools.count { it.status == "planned" }

    /** 关于页 LICENSES 汇总（Q20=B）：按 kit/source/license 去重。 */
    fun licenses(): List<Triple<String, String, String>> =
        tools.map { Triple(it.kit, it.source, it.license) }.distinct()
}

/** 读 scripts/manifest.json（T05 生成，T07 起前端不再用演示数据）。 */
object ManifestLoader {
    fun load(file: File): ManifestData {
        val root = parseJson(file.readText(Charsets.UTF_8)).obj() ?: error("manifest 根不是对象")
        val app = root["app"].obj() ?: emptyMap()
        val dirs = root["directions"].arr()?.mapNotNull { it.obj() }?.map { d ->
            DirectionSpec(
                id = d["id"].str() ?: "",
                name = d["name"].str() ?: "",
                tagline = d["tagline"].str() ?: "",
                kits = d["kits"].arr()?.mapNotNull { it.str() } ?: emptyList(),
            )
        } ?: emptyList()
        val tools = root["tools"].arr()?.mapNotNull { it.obj() }?.map { t ->
            ToolSpec(
                id = t["id"].str() ?: "",
                category = t["category"].str() ?: "",
                kit = t["kit"].str() ?: "",
                group = t["group"].str() ?: "",
                name = t["name"].str() ?: "",
                desc = t["desc"].str() ?: "",
                whenText = t["when"].str() ?: "",
                need = t["need"].str() ?: "",
                got = t["got"].str() ?: "",
                entry = t["entry"].str(),
                status = t["status"].str() ?: "",
                args = t["args"].arr()?.mapNotNull { it.obj() }?.map { a ->
                    ArgSpec(
                        key = a["key"].str() ?: "",
                        label = a["label"].str() ?: "",
                        type = a["type"].str() ?: "text",
                        required = (a["required"] as? JVal.Bool)?.value ?: false,
                        advanced = (a["advanced"] as? JVal.Bool)?.value ?: false,
                        default = a["default"].str(),
                        placeholder = a["placeholder"].str(),
                        options = a["options"].arr()?.mapNotNull { it.obj() }?.mapNotNull { o ->
                            val v = o["value"].str() ?: return@mapNotNull null
                            ArgOption(v, o["label"].str() ?: v)
                        } ?: emptyList(),
                        positional = (a["positional"] as? JVal.Bool)?.value ?: false,
                    )
                } ?: emptyList(),
                deps = t["deps"].arr()?.mapNotNull { it.str() } ?: emptyList(),
                source = t["source"].str() ?: "",
                author = t["author"].str() ?: "",
                license = t["license"].str() ?: "",
                changes = t["changes"].str() ?: "",
                risk = t["risk"].str() ?: "low",
                network = (t["network"] as? JVal.Bool)?.value ?: false,
                writesFiles = (t["writes_files"] as? JVal.Bool)?.value ?: false,
            )
        } ?: emptyList()
        return ManifestData(
            appName = app["name"].str() ?: "CTFkit",
            appVersion = app["version"].str() ?: "1.13.4",
            author = app["author"].str() ?: "axiuci",
            directions = dirs,
            tools = tools,
        )
    }
}

/**
 * 把表单值翻译成脚本的 CLI 参数表（顺序与 manifest.args 一致）：
 *  - check：勾选 → 只加开关本身（如 `--json`）；不勾 → 不加
 *  - select：索引 -1 表示「默认（不传）」；否则 `--key value`
 *  - positional（位置参数，如 reverse 脚本的文件路径）：只加值本身，不加 --flag（manifest 里排在最前 → 落在 argv[1]）
 *  - filelist：值按行拆成多个参数
 *  - text / number 等：去首尾空白后非空才传
 */
fun buildCliArgs(tool: ToolSpec, values: Map<String, String>, checks: Map<String, Boolean>, selects: Map<String, Int>): List<String> {
    val out = ArrayList<String>()
    fun parts(v: String) = v.split("\n").map { it.trim() }.filter { it.isNotEmpty() }
    for (a in tool.args) {
        when (a.type) {
            "check" -> if (checks[a.key] == true) out.add(a.flag)
            "select" -> {
                // 第 51 轮（防空变数）：下拉预设之外允许手动输入任意字符；非空自定义值优先生效
                val custom = values[a.key]?.trim().orEmpty()
                if (custom.isNotEmpty()) {
                    out.add(a.flag)
                    out.add(custom)
                } else {
                    val idx = selects[a.key] ?: -1
                    if (idx >= 0 && idx < a.options.size) {
                        out.add(a.flag)
                        out.add(a.options[idx].value)
                    }
                }
            }
            else -> {
                val v = values[a.key]?.trim().orEmpty()
                if (v.isEmpty()) continue
                if (a.positional) {
                    if (a.type == "filelist") out.addAll(parts(v)) else out.add(v)
                } else if (a.type == "filelist") {
                    out.add(a.flag)
                    out.addAll(parts(v))
                } else {
                    out.add(a.flag)
                    out.add(v)
                }
            }
        }
    }
    return out
}

/** 等价命令行展示用（Windows PowerShell 口径：含空格/引号的参数用双引号包起来）。 */
fun buildCommandPreview(entry: String?, args: List<String>): String {
    val script = entry ?: "(planned)"
    return (listOf("python", "scripts/$script") + args.joinToString(" ") { arg ->
        if (arg.isEmpty() || arg.any { it.isWhitespace() || it in "\"'&|<>^" }) "\"" + arg.replace("\"", "\\\"") + "\"" else arg
    }.let { if (it.isEmpty()) emptyList() else listOf(it) }).joinToString(" ")
}

/** 新手路径（Web 六步）。 */
val newcomerSteps: List<String> = listOf(
    "判类型：给参数加个单引号，看报错认出数据库和闭合符",
    "找注入点：param_scan 自动打分，挑分最高的参数",
    "定列数：ORDER BY 二分，第一次报错的 n 减 1 就是列数",
    "找回显：清空左查询（-1 或 AND 1=2）再 UNION SELECT",
    "换判据：不回显就试报错 / 布尔 / 时间盲注",
    "出数据：查表名 → 查列名 → group_concat 把 flag 拉出来",
)


// ── 第 27 轮：工作台「巡检概览」面板（读 ctfkit 工作目录下 watch_history.jsonl / watch_state.json） ──
data class WatchEventLine(
    val ts: Long,
    val url: String,
    val name: String,
    val status: Int,
    val ok: Boolean,
    val changed: List<String>,
    val error: String,
)

data class WatchOverview(
    val historyFound: Boolean,
    val events: Int,
    val targetCount: Int,
    val changeEvents: Int,
    val failEvents: Int,
    val lastTs: Long,
    val recent: List<WatchEventLine>,
    val stateTargets: Int,
)

fun loadWatchOverview(dir: File): WatchOverview {
    val hist = File(dir, "watch_history.jsonl")
    val state = File(dir, "watch_state.json")
    var events = 0
    val urls = LinkedHashSet<String>()
    var changeEvents = 0
    var failEvents = 0
    var lastTs = 0L
    val recent = ArrayList<WatchEventLine>()
    if (hist.isFile) {
        runCatching {
            hist.forEachLine { raw ->
                val line = raw.trim()
                if (line.isNotEmpty()) {
                    val o = runCatching { parseJson(line).obj() }.getOrNull()
                    val url = o?.get("url")?.str()
                    if (o != null && url != null) {
                        events++
                        urls.add(url)
                        val ch = o["changed"].arr()?.mapNotNull { it.str() } ?: emptyList()
                        if (ch.isNotEmpty()) changeEvents++
                        val ok = (o["ok"] as? JVal.Bool)?.value ?: false
                        if (!ok) failEvents++
                        val ts = (o["ts"] as? JVal.Num)?.value?.toLong() ?: 0L
                        if (ts > lastTs) lastTs = ts
                        val status = (o["status"] as? JVal.Num)?.value?.toInt() ?: 0
                        recent.add(WatchEventLine(ts, url, o["name"].str() ?: "", status, ok, ch, o["error"].str() ?: ""))
                    }
                }
            }
        }
    }
    var stateTargets = 0
    if (state.isFile) {
        runCatching {
            stateTargets = parseJson(state.readText()).obj()?.get("targets")?.obj()?.size ?: 0
        }
    }
    return WatchOverview(hist.isFile, events, urls.size, changeEvents, failEvents, lastTs, recent.takeLast(5).reversed(), stateTargets)
}
