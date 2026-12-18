package ctfkit.runner

/** 极简 JSON 值模型（只为 runner 的请求/响应和读 manifest 用，避免引入第三方序列化库）。 */
sealed class JVal {
    data class Obj(val map: Map<String, JVal>) : JVal()
    data class Arr(val items: List<JVal>) : JVal()
    data class Str(val value: String) : JVal()
    data class Num(val value: Double) : JVal()
    data class Bool(val value: Boolean) : JVal()
    object Null : JVal()
}

fun JVal?.str(): String? = (this as? JVal.Str)?.value
fun JVal?.obj(): Map<String, JVal>? = (this as? JVal.Obj)?.map
fun JVal?.arr(): List<JVal>? = (this as? JVal.Arr)?.items

class JsonParser(private val s: String) {
    private var i = 0

    fun parse(): JVal {
        skipWs()
        val v = value()
        skipWs()
        return v
    }

    private fun skipWs() {
        while (i < s.length && s[i].isWhitespace()) i++
    }

    private fun value(): JVal {
        skipWs()
        if (i >= s.length) error("unexpected end of json")
        val c = s[i]
        return when (c) {
            '{' -> obj()
            '[' -> arr()
            '"' -> JVal.Str(string())
            't' -> {
                expect("true"); JVal.Bool(true)
            }
            'f' -> {
                expect("false"); JVal.Bool(false)
            }
            'n' -> {
                expect("null"); JVal.Null
            }
            else -> if (c == '-' || c.isDigit()) num() else error("unexpected char '$c' at $i")
        }
    }

    private fun expect(word: String) {
        if (!s.startsWith(word, i)) error("expected $word at $i")
        i += word.length
    }

    private fun obj(): JVal {
        i++
        val m = LinkedHashMap<String, JVal>()
        skipWs()
        if (i < s.length && s[i] == '}') {
            i++; return JVal.Obj(m)
        }
        while (true) {
            skipWs()
            val k = string()
            skipWs()
            if (s[i] != ':') error("expected ':' at $i")
            i++
            m[k] = value()
            skipWs()
            if (i < s.length && s[i] == ',') {
                i++; continue
            }
            if (i < s.length && s[i] == '}') {
                i++; break
            }
            error("expected ',' or '}' at $i")
        }
        return JVal.Obj(m)
    }

    private fun arr(): JVal {
        i++
        val a = ArrayList<JVal>()
        skipWs()
        if (i < s.length && s[i] == ']') {
            i++; return JVal.Arr(a)
        }
        while (true) {
            a.add(value())
            skipWs()
            if (i < s.length && s[i] == ',') {
                i++; continue
            }
            if (i < s.length && s[i] == ']') {
                i++; break
            }
            error("expected ',' or ']' at $i")
        }
        return JVal.Arr(a)
    }

    private fun string(): String {
        if (i >= s.length || s[i] != '"') error("expected string at $i")
        i++
        val sb = StringBuilder()
        while (i < s.length) {
            val c = s[i++]
            when (c) {
                '"' -> return sb.toString()
                '\\' -> {
                    val e = s[i++]
                    when (e) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            val hex = s.substring(i, i + 4)
                            i += 4
                            sb.append(hex.toInt(16).toChar())
                        }
                        else -> error("bad escape \\$e")
                    }
                }
                else -> sb.append(c)
            }
        }
        error("unterminated string")
    }

    private fun num(): JVal {
        val start = i
        while (i < s.length && (s[i].isDigit() || s[i] in "+-.eE")) i++
        return JVal.Num(s.substring(start, i).toDouble())
    }
}

fun parseJson(text: String): JVal = JsonParser(text).parse()

fun jsonEscape(s: String): String {
    val sb = StringBuilder("\"")
    for (c in s) {
        when (c) {
            '"' -> sb.append("\\\"")
            '\\' -> sb.append("\\\\")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> if (c < ' ') sb.append(String.format("\\u%04x", c.code)) else sb.append(c)
        }
    }
    sb.append('"')
    return sb.toString()
}