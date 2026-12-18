package ctfkit.runner

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * 本地 runner sidecar（T06）：
 *  - 只绑 127.0.0.1，随机端口 + 启动随机 token（X-CTFkit-Token）
 *  - 每个请求校验 Host == 127.0.0.1:<port>；不发 CORS 头；/api/run 只收 POST + application/json
 *  - 所有响应带 Content-Length + Cache-Control: no-store + Connection: close，写完即关
 *  - 只允许执行 scripts/manifest.json 里登记的 id（白名单）；entry 必须在 scripts/ 根内（防路径穿越）
 *  - 每次运行建独立任务目录 runs/<runId>/ 作 cwd；stdout/stderr 分开捕获；UTF-8 严格解码失败回退 GBK
 *  - 默认超时 180s（1..600 可调），超时 destroyForcibly
 *
 * 实现说明（踩过的坑）：不用 JDK 自带的 com.sun.net.httpserver——它把响应头、响应体分两次 write，
 * 在"回环上只有第一次 write 能到达对端"的环境里（本机实测，连 Python 的 echo 都这样）客户端会只收到
 * 响应头、收不到 body。这里用 ServerSocket 手写极简 HTTP/1.1：请求头解析 + Content-Length 读体，
 * 响应「头+体」拼成一个 ByteArray 后一次 write 发出。
 */
class RunnerServer(
    private val scriptsDir: File,
    private val runsDir: File,
    pythonPath: String? = null,
) {
    /** 设置页可运行时修改：python.exe 路径；null = 自动探测（python / python3 / py -3）。 */
    @Volatile
    var pythonPath: String? = pythonPath

    /** 「不落盘敏感输入」开关（T08）：true 时每次运行放系统临时目录、跑完即删，不写 runs/。 */
    @Volatile
    var noPersist: Boolean = false

    data class ToolEntry(val id: String, val entry: String?, val status: String)

    val token: String = run {
        val b = ByteArray(24)
        SecureRandom().nextBytes(b)
        Base64.getUrlEncoder().withoutPadding().encodeToString(b)
    }

    var port: Int = 0
        private set

    private var serverSocket: ServerSocket? = null
    @Volatile
    private var running = false
    private val pool = Executors.newFixedThreadPool(4)
    private val tools: Map<String, ToolEntry> by lazy { loadManifest() }

    fun start() {
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 50)
        serverSocket = ss
        port = ss.localPort
        running = true
        val t = Thread { acceptLoop(ss) }
        t.isDaemon = true
        t.name = "ctfkit-runner-accept"
        t.start()
    }

    fun stop() {
        running = false
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        pool.shutdownNow()
    }

    fun toolCount(): Int = tools.size

    private fun acceptLoop(ss: ServerSocket) {
        while (running) {
            val sock = try {
                ss.accept()
            } catch (e: Exception) {
                if (!running) break else continue
            }
            try {
                pool.execute { handleConn(sock) }
            } catch (_: Exception) {
                try {
                    sock.close()
                } catch (_: Exception) {
                }
            }
        }
    }

    private data class ReqHead(val method: String, val path: String, val headers: Map<String, String>)

    private fun handleConn(sock: Socket) {
        try {
            sock.soTimeout = 15_000
            sock.tcpNoDelay = true
            val input = sock.getInputStream()

            val headText = readHead(input)
            if (headText == null) {
                respond(sock, 400, errJson("bad request"))
                return
            }
            val req = parseHead(headText)
            if (req == null) {
                respond(sock, 400, errJson("bad request"))
                return
            }
            val clRaw = req.headers["content-length"]
            val bodyLen = if (clRaw == null) 0L else (clRaw.toLongOrNull() ?: -1L)
            if (bodyLen < 0) {
                respond(sock, 400, errJson("bad content-length"))
                return
            }
            if (bodyLen > MAX_BODY) {
                drain(input, minOf(bodyLen, MAX_BODY * 2))
                respond(sock, 413, errJson("body too large"))
                return
            }
            val body = if (bodyLen > 0) readN(input, bodyLen.toInt()) else ByteArray(0)
            if (body == null) {
                respond(sock, 400, errJson("truncated body"))
                return
            }
            when (req.path) {
                "/api/health" -> handleHealth(sock, req)
                "/api/run" -> handleRun(sock, req, body)
                else -> respond(sock, 404, errJson("not found"))
            }
        } catch (e: Exception) {
            try {
                respond(sock, 500, errJson(e.message ?: e.javaClass.simpleName))
            } catch (_: Exception) {
            }
        } finally {
            try {
                sock.close()
            } catch (_: Exception) {
            }
        }
    }

    /** 逐字节读到 \r\n\r\n 为止（含），最多 32KB；连接提前断/超限返回 null。 */
    private fun readHead(input: InputStream): String? {
        val buf = ByteArrayOutputStream()
        val tail = IntArray(4)
        var n = 0
        while (buf.size() < 32768) {
            val b = input.read()
            if (b == -1) return null
            buf.write(b)
            tail[n % 4] = b
            n++
            if (n >= 4 &&
                tail[(n - 4) % 4] == 13 && tail[(n - 3) % 4] == 10 &&
                tail[(n - 2) % 4] == 13 && tail[(n - 1) % 4] == 10
            ) {
                return buf.toString("UTF-8")
            }
        }
        return null
    }

    private fun parseHead(head: String): ReqHead? {
        val lines = head.split("\r\n")
        val first = lines.firstOrNull() ?: return null
        val parts = first.split(" ")
        if (parts.size < 3) return null
        val headers = HashMap<String, String>()
        for (l in lines.drop(1)) {
            val i = l.indexOf(':')
            if (i > 0) headers[l.substring(0, i).trim().lowercase()] = l.substring(i + 1).trim()
        }
        return ReqHead(parts[0].uppercase(), parts[1].substringBefore('?'), headers)
    }

    /** 精确读 n 字节；对端提前关闭返回 null。 */
    private fun readN(input: InputStream, n: Int): ByteArray? {
        val out = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = input.read(out, off, n - off)
            if (r < 0) return null
            off += r
        }
        return out
    }

    private fun drain(input: InputStream, n: Long) {
        try {
            var left = n
            val buf = ByteArray(8192)
            while (left > 0) {
                val r = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                if (r < 0) break
                left -= r
            }
        } catch (_: Exception) {
        }
    }

    private fun loadManifest(): Map<String, ToolEntry> {
        val f = File(scriptsDir, "manifest.json")
        if (!f.isFile) return emptyMap()
        val root = parseJson(f.readText(Charsets.UTF_8))
        val arr = root.obj()?.get("tools")?.arr() ?: return emptyMap()
        val m = LinkedHashMap<String, ToolEntry>()
        for (t in arr) {
            val o = t.obj() ?: continue
            val id = o["id"].str() ?: continue
            m[id] = ToolEntry(id, o["entry"].str(), o["status"].str() ?: "")
        }
        return m
    }

    /** 返回 null = 通过；否则 (状态码, 原因)。 */
    private fun guard(req: ReqHead): Pair<Int, String>? {
        val host = req.headers["host"] ?: ""
        if (host != "127.0.0.1:$port") return 403 to "bad Host header (DNS rebinding guard)"
        val tok = req.headers["x-ctfkit-token"] ?: ""
        if (!MessageDigest.isEqual(tok.toByteArray(Charsets.UTF_8), token.toByteArray(Charsets.UTF_8))) {
            return 401 to "bad token"
        }
        return null
    }

    private fun errJson(msg: String): String = """{"ok":false,"error":${jsonEscape(msg)}}"""

    private fun reason(code: Int): String = when (code) {
        200 -> "OK"
        400 -> "Bad Request"
        401 -> "Unauthorized"
        403 -> "Forbidden"
        404 -> "Not Found"
        405 -> "Method Not Allowed"
        413 -> "Payload Too Large"
        415 -> "Unsupported Media Type"
        503 -> "Service Unavailable"
        else -> "Internal Server Error"
    }

    /** 响应头 + 响应体拼成一个数组，一次 write 发出（否则在回环限流环境下 body 会丢）。 */
    private fun respond(sock: Socket, code: Int, json: String) {
        val bodyBytes = json.toByteArray(Charsets.UTF_8)
        val head = "HTTP/1.1 $code ${reason(code)}\r\n" +
            "Content-Type: application/json; charset=utf-8\r\n" +
            "Content-Length: ${bodyBytes.size}\r\n" +
            "Cache-Control: no-store\r\n" +
            "Connection: close\r\n\r\n"
        val headBytes = head.toByteArray(Charsets.US_ASCII)
        val all = ByteArray(headBytes.size + bodyBytes.size)
        System.arraycopy(headBytes, 0, all, 0, headBytes.size)
        System.arraycopy(bodyBytes, 0, all, headBytes.size, bodyBytes.size)
        val o = sock.getOutputStream()
        o.write(all)
        o.flush()
        try {
            sock.shutdownOutput()
        } catch (_: Exception) {
        }
    }

    private fun handleHealth(sock: Socket, req: ReqHead) {
        if (req.method != "GET") {
            respond(sock, 405, errJson("method not allowed"))
            return
        }
        val g = guard(req)
        if (g != null) {
            respond(sock, g.first, errJson(g.second))
            return
        }
        respond(sock, 200, """{"ok":true,"service":"ctfkit-runner","tools":${tools.size}}""")
    }

    private fun handleRun(sock: Socket, req: ReqHead, body: ByteArray) {
        if (req.method == "OPTIONS") {
            respond(sock, 405, errJson("no CORS"))
            return
        }
        if (req.method != "POST") {
            respond(sock, 405, errJson("POST only"))
            return
        }
        val g = guard(req)
        if (g != null) {
            respond(sock, g.first, errJson(g.second))
            return
        }
        val ct = (req.headers["content-type"] ?: "").lowercase()
        if (!ct.startsWith("application/json")) {
            respond(sock, 415, errJson("Content-Type must be application/json"))
            return
        }
        if (body.isEmpty()) {
            respond(sock, 400, errJson("bad json"))
            return
        }
        val root = try {
            parseJson(String(body, Charsets.UTF_8)).obj()
        } catch (e: Exception) {
            null
        }
        if (root == null) {
            respond(sock, 400, errJson("bad json"))
            return
        }
        val id = root["id"].str()
        if (id == null) {
            respond(sock, 400, errJson("missing id"))
            return
        }
        val args = root["args"]?.arr()?.mapNotNull { (it as? JVal.Str)?.value } ?: emptyList()
        val timeoutSec = ((root["timeout_sec"] as? JVal.Num)?.value ?: 180.0).toLong().coerceIn(1L, 600L)

        val tool = tools[id]
        if (tool == null) {
            respond(sock, 404, errJson("unknown tool id: $id"))
            return
        }
        if (tool.status != "ready" || tool.entry == null) {
            respond(sock, 400, errJson("tool not ready: $id (${tool.status})"))
            return
        }

        val scriptsRoot = scriptsDir.canonicalFile
        val script = File(scriptsDir, tool.entry).canonicalFile
        if (!script.path.startsWith(scriptsRoot.path + File.separator) || !script.isFile) {
            respond(sock, 403, errJson("path escape or missing script"))
            return
        }
        val probe = PythonProbe.detect(pythonPath)
        if (!probe.found) {
            respond(sock, 503, errJson(probe.hint))
            return
        }

        val runId = "run-" + System.currentTimeMillis() + "-" + (1000 + SecureRandom().nextInt(9000))
        val ephemeral = noPersist
        val runDir = if (ephemeral) {
            try {
                java.nio.file.Files.createTempDirectory("ctfkit-$runId").toFile()
            } catch (_: Exception) {
                File(runsDir, runId).apply { mkdirs() }
            }
        } else {
            File(runsDir, runId).apply { mkdirs() }
        }
        val startedAt = System.currentTimeMillis()
        val cmd = probe.command + script.absolutePath + args
        val t0 = System.nanoTime()
        val proc = ProcessBuilder(cmd).directory(runDir).redirectErrorStream(false).start()
        var outText = ""
        var errText = ""
        val tOut = Thread { outText = decodeBytes(proc.inputStream.readBytes()) }
        val tErr = Thread { errText = decodeBytes(proc.errorStream.readBytes()) }
        tOut.start()
        tErr.start()
        val finished = proc.waitFor(timeoutSec, TimeUnit.SECONDS)
        if (!finished) proc.destroyForcibly()
        tOut.join(2000)
        tErr.join(2000)
        val durMs = (System.nanoTime() - t0) / 1_000_000
        val code = if (finished) proc.exitValue() else -1

        // T08：非临时模式把本次运行落盘（meta.json + stdout.txt + stderr.txt）供「最近任务」列表读取；不落盘开关打开则跑完即删。
        if (!ephemeral) {
            try {
                File(runDir, "stdout.txt").writeText(outText, Charsets.UTF_8)
                File(runDir, "stderr.txt").writeText(errText, Charsets.UTF_8)
                val meta = buildString {
                    append("{\"run_id\":").append(jsonEscape(runId))
                    append(",\"tool_id\":").append(jsonEscape(id))
                    append(",\"args\":[").append(args.joinToString(",") { jsonEscape(it) }).append("]")
                    append(",\"exit_code\":").append(code)
                    append(",\"timed_out\":").append(!finished)
                    append(",\"duration_ms\":").append(durMs)
                    append(",\"started_at\":").append(startedAt)
                    append("}")
                }
                File(runDir, "meta.json").writeText(meta, Charsets.UTF_8)
            } catch (_: Exception) {
            }
        } else {
            try {
                runDir.deleteRecursively()
            } catch (_: Exception) {
            }
        }

        val json = buildString {
            append("{\"ok\":").append(if (finished) "true" else "false")
            append(",\"id\":").append(jsonEscape(id))
            append(",\"exit_code\":").append(code)
            append(",\"timed_out\":").append(!finished)
            append(",\"duration_ms\":").append(durMs)
            append(",\"ephemeral\":").append(ephemeral)
            append(",\"run_dir\":").append(jsonEscape(if (ephemeral) "" else runDir.absolutePath))
            append(",\"stdout\":").append(jsonEscape(outText))
            append(",\"stderr\":").append(jsonEscape(errText))
            append("}")
        }
        respond(sock, 200, json)
    }

    /** 先按 UTF-8 严格解码；失败则回退 GBK（Windows 中文环境常见），再不行就 ISO-8859-1。 */
    fun decodeBytes(b: ByteArray): String {
        return try {
            val dec = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            dec.decode(ByteBuffer.wrap(b)).toString()
        } catch (e: Exception) {
            try {
                String(b, Charset.forName("GBK"))
            } catch (_: Exception) {
                String(b, Charsets.ISO_8859_1)
            }
        }
    }

    companion object {
        const val MAX_BODY = 1_000_000L
    }
}