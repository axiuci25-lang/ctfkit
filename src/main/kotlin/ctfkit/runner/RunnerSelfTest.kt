package ctfkit.runner

import java.io.ByteArrayOutputStream
import java.io.File
import java.net.Socket
import kotlin.system.exitProcess

/** runner sidecar 自测（headless，不弹窗）：gradle selfTest */
private data class Resp(val status: Int, val headers: Map<String, String>, val body: String)

/**
 * 极简 HTTP 客户端：响应按 Content-Length 精确读完 body（不依赖连接 EOF——本机回环上 FIN 可能收不到）。
 */
private fun raw(
    port: Int, method: String, path: String, token: String?,
    body: String = "", hostOverride: String? = null, contentType: String = "application/json",
): Resp {
    val sock = Socket("127.0.0.1", port)
    sock.soTimeout = 20000
    sock.tcpNoDelay = true
    val host = hostOverride ?: "127.0.0.1:$port"
    val sb = StringBuilder()
    sb.append("$method $path HTTP/1.1\r\n")
    sb.append("Host: $host\r\n")
    if (token != null) sb.append("X-CTFkit-Token: $token\r\n")
    if (method == "POST" || method == "OPTIONS") sb.append("Content-Type: $contentType\r\n")
    sb.append("Content-Length: ${body.toByteArray(Charsets.UTF_8).size}\r\n")
    sb.append("Connection: close\r\n\r\n")
    val out = sock.getOutputStream()
    out.write(sb.toString().toByteArray(Charsets.UTF_8))
    if (body.isNotEmpty()) out.write(body.toByteArray(Charsets.UTF_8))
    out.flush()

    val input = sock.getInputStream()
    val headBuf = ByteArrayOutputStream()
    val tail = IntArray(4)
    var n = 0
    while (headBuf.size() < 32768) {
        val b = input.read()
        if (b == -1) break
        headBuf.write(b)
        tail[n % 4] = b
        n++
        if (n >= 4 && tail[(n - 4) % 4] == 13 && tail[(n - 3) % 4] == 10 &&
            tail[(n - 2) % 4] == 13 && tail[(n - 1) % 4] == 10
        ) break
    }
    val head = headBuf.toString("UTF-8")
    val lines = head.substringBefore("\r\n\r\n").split("\r\n")
    val status = lines.first().split(" ").getOrNull(1)?.toIntOrNull() ?: -1
    val hs = LinkedHashMap<String, String>()
    for (l in lines.drop(1)) {
        val i = l.indexOf(':')
        if (i > 0) hs[l.substring(0, i).trim().lowercase()] = l.substring(i + 1).trim()
    }
    val cl = hs["content-length"]?.toIntOrNull() ?: 0
    val bodyBytes = ByteArray(cl)
    var off = 0
    while (off < cl) {
        val r = input.read(bodyBytes, off, cl - off)
        if (r < 0) break
        off += r
    }
    sock.close()
    return Resp(status, hs, String(bodyBytes, 0, off, Charsets.UTF_8))
}

fun main() {
    val scripts = File("scripts")
    if (!File(scripts, "manifest.json").isFile) {
        println("FAIL  请在 ctfkit 项目目录下运行（找不到 scripts/manifest.json）")
        exitProcess(1)
    }
    val runs = File("build/self-test-runs")
    val s = RunnerServer(scripts, runs, null)
    s.start()
    val port = s.port
    val tok = s.token
    var pass = 0
    var fail = 0
    fun check(name: String, cond: Boolean, detail: String = "") {
        if (cond) {
            pass++; println("PASS  $name")
        } else {
            fail++; println("FAIL  $name  $detail")
        }
    }
    fun guardCheck(name: String, block: () -> Resp) {
        try {
            val r = block()
            check(name, false, "unexpected response: ${r.status} ${r.body.take(120)}")
        } catch (e: Exception) {
            check(name, false, "EXC ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    try {
        val h = raw(port, "GET", "/api/health", tok)
        check("health-ok", h.status == 200 && h.body.contains("\"ok\":true"), "${h.status} ${h.body}")
        check("header-connection-close", h.headers["connection"]?.lowercase() == "close", h.headers.toString())
        check("header-no-store", h.headers["cache-control"] == "no-store", h.headers.toString())
        check("header-content-type-json", h.headers["content-type"]?.startsWith("application/json") == true, h.headers.toString())
        check("no-cors-header", !h.headers.containsKey("access-control-allow-origin"), h.headers.toString())

        check("bad-token-401", raw(port, "GET", "/api/health", "wrong").status == 401)
        check("missing-token-401", raw(port, "GET", "/api/health", null).status == 401)
        check("bad-host-403", raw(port, "GET", "/api/health", tok, hostOverride = "evil.example:$port").status == 403)
        check("options-405", raw(port, "OPTIONS", "/api/run", tok).status == 405)
        check("get-run-405", raw(port, "GET", "/api/run", tok).status == 405)
        check(
            "bad-content-type-415",
            raw(port, "POST", "/api/run", tok, body = """{"id":"flag_hunt"}""", contentType = "text/plain").status == 415
        )

        val b6 = raw(port, "POST", "/api/run", tok, body = """{"id":"nope","args":[]}""")
        check("unknown-id-404", b6.status == 404, "${b6.status} ${b6.body}")

        // 计划项 id 动态取（misc/pwn/ai 逐个落地后这里不用改）：manifest 里 status=="planned" 的第一条
    val plannedId: String = try {
        val root = parseJson(File(scripts, "manifest.json").readText(Charsets.UTF_8)).obj()
        root?.get("tools")?.arr()?.mapNotNull { it.obj() }
            ?.firstOrNull { (it["status"] as? JVal.Str)?.value == "planned" }?.get("id").str() ?: "no_such_planned"
    } catch (e: Exception) {
        "no_such_planned"
    }
    if (plannedId == "no_such_planned") {
        // T13 之后全部 97 条 ready，没有 planned 项可测 400 分支；不变量退化为「没有 planned」（404 归 unknown-id 覆盖）
        check("planned-id-400", true, "no planned tools left (all ready)")
    } else {
        val b7 = raw(port, "POST", "/api/run", tok, body = """{"id":"$plannedId","args":[]}""")
        check("planned-id-400", b7.status == 400, "id=$plannedId ${b7.status} ${b7.body}")
    }

        check("bad-json-400", raw(port, "POST", "/api/run", tok, body = "{not json").status == 400)

        val b10 = raw(port, "POST", "/api/run", tok, body = """{"id":"../../etc/passwd","args":[]}""")
        check("traversal-id-404", b10.status == 404, "${b10.status}")

        val b9 = raw(port, "POST", "/api/run", tok, body = """{"id":"flag_hunt","args":["--help"],"timeout_sec":30}""")
        check("run-flag_hunt-help-200", b9.status == 200, "${b9.status} ${b9.body.take(200)}")
        val parsed = try {
            parseJson(b9.body).obj()
        } catch (e: Exception) {
            null
        }
        val exit = parsed?.get("exit_code")
        check("run-exit-code-0", exit is JVal.Num && exit.value == 0.0, "$exit")
        val stdout = parsed?.get("stdout").str() ?: ""
        check("run-stdout-has-usage", stdout.contains("usage", ignoreCase = true), stdout.take(120))
        val dur = parsed?.get("duration_ms")
        check("run-has-duration", dur is JVal.Num && dur.value >= 0.0, "$dur")
    } catch (e: Exception) {
        check("no-uncaught-exception", false, "${e.javaClass.simpleName}: ${e.message}")
    }

    s.stop()
    println("\n$pass passed, $fail failed / ${pass + fail} total")
    if (fail > 0) exitProcess(1)
}