package ctfkit.runner

import java.io.ByteArrayOutputStream
import java.net.Socket

/** /api/run 的返回。`error != null` 表示请求本身失败（没跑起来 / HTTP 非 200）。 */
data class RunOutcome(
    val ok: Boolean,
    val exitCode: Int,
    val timedOut: Boolean,
    val durationMs: Long,
    val stdout: String,
    val stderr: String,
    val runDir: String,
    val error: String?,
)

data class HealthInfo(val ok: Boolean, val tools: Int, val error: String?)

/**
 * 调本地 runner 的极简 HTTP 客户端（T07）：请求「头+体」拼成一个数组一次 write；
 * 响应按 Content-Length 精确读 body（不依赖连接 EOF，原因见 RunnerServer 注释）。
 */
object RunnerClient {
    private class Resp(val status: Int, val body: String)

    private fun request(port: Int, token: String, method: String, path: String, jsonBody: String?): Resp {
        Socket("127.0.0.1", port).use { sock ->
            sock.soTimeout = 20000
            sock.tcpNoDelay = true
            val bodyBytes = (jsonBody ?: "").toByteArray(Charsets.UTF_8)
            val head = buildString {
                append("$method $path HTTP/1.1\r\n")
                append("Host: 127.0.0.1:$port\r\n")
                append("X-CTFkit-Token: $token\r\n")
                if (jsonBody != null) append("Content-Type: application/json; charset=utf-8\r\n")
                append("Content-Length: ${bodyBytes.size}\r\n")
                append("Connection: close\r\n\r\n")
            }
            val headBytes = head.toByteArray(Charsets.US_ASCII)
            val all = ByteArray(headBytes.size + bodyBytes.size)
            System.arraycopy(headBytes, 0, all, 0, headBytes.size)
            System.arraycopy(bodyBytes, 0, all, headBytes.size, bodyBytes.size)

            val out = sock.getOutputStream()
            out.write(all)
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
            val headText = headBuf.toString("UTF-8")
            val lines = headText.substringBefore("\r\n\r\n").split("\r\n")
            val status = lines.first().split(" ").getOrNull(1)?.toIntOrNull() ?: -1
            var cl = 0
            for (l in lines.drop(1)) {
                val i = l.indexOf(':')
                if (i > 0 && l.substring(0, i).trim().equals("content-length", ignoreCase = true)) {
                    cl = l.substring(i + 1).trim().toIntOrNull() ?: 0
                }
            }
            val buf = ByteArray(cl.coerceAtLeast(0))
            var off = 0
            while (off < buf.size) {
                val r = input.read(buf, off, buf.size - off)
                if (r < 0) break
                off += r
            }
            return Resp(status, String(buf, 0, off, Charsets.UTF_8))
        }
    }

    fun health(port: Int, token: String): HealthInfo {
        return try {
            val r = request(port, token, "GET", "/api/health", null)
            val o = if (r.status == 200) parseJson(r.body).obj() else null
            if (r.status != 200 || o == null) {
                HealthInfo(false, 0, "HTTP ${r.status}")
            } else {
                HealthInfo(
                    ok = (o["ok"] as? JVal.Bool)?.value ?: false,
                    tools = (o["tools"] as? JVal.Num)?.value?.toInt() ?: 0,
                    error = null,
                )
            }
        } catch (e: Exception) {
            HealthInfo(false, 0, e.message ?: e.javaClass.simpleName)
        }
    }

    fun run(port: Int, token: String, id: String, args: List<String>, timeoutSec: Int = 180): RunOutcome {
        return try {
            val body = buildString {
                append("{\"id\":").append(jsonEscape(id))
                append(",\"args\":[").append(args.joinToString(",") { jsonEscape(it) }).append("]")
                append(",\"timeout_sec\":").append(timeoutSec)
                append("}")
            }
            val r = request(port, token, "POST", "/api/run", body)
            val o = try {
                parseJson(r.body).obj()
            } catch (_: Exception) {
                null
            }
            if (r.status != 200 || o == null) {
                val err = o?.get("error").str() ?: "HTTP ${r.status}"
                return RunOutcome(false, -1, false, 0, "", "", "", err)
            }
            RunOutcome(
                ok = (o["ok"] as? JVal.Bool)?.value ?: false,
                exitCode = (o["exit_code"] as? JVal.Num)?.value?.toInt() ?: -1,
                timedOut = (o["timed_out"] as? JVal.Bool)?.value ?: false,
                durationMs = (o["duration_ms"] as? JVal.Num)?.value?.toLong() ?: 0,
                stdout = o["stdout"].str() ?: "",
                stderr = o["stderr"].str() ?: "",
                runDir = o["run_dir"].str() ?: "",
                error = null,
            )
        } catch (e: Exception) {
            RunOutcome(false, -1, false, 0, "", "", "", e.message ?: e.javaClass.simpleName)
        }
    }
}