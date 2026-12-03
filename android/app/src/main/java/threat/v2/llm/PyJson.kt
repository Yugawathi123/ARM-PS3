package threat.v2.llm

/**
 * A strict JSON reader that accepts and rejects the same texts as Python's json.loads (used by the validator, so the
 * phone rejects exactly what the Python validator rejects). org.json is NOT used here: it is lenient (single quotes,
 * unquoted keys, trailing text), and leniency would let malformed Llama output through on the phone only.
 *
 * Values: Map<String, Any?> (LinkedHashMap, duplicate keys: last value wins, first position kept, as in Python),
 * List<Any?>, String, Double/Long, Boolean, PyJson.NULL.
 */
object PyJson {
    object NULL

    class Error(msg: String) : Exception(msg)

    fun parse(s: String): Any {
        val p = P(s)
        p.ws()
        val v = p.value()
        p.ws()
        if (p.i != s.length) throw Error("Extra data at ${p.i}")
        return v
    }

    private class P(val s: String) {
        var i = 0

        fun ws() { while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++ }

        fun value(): Any {
            if (i >= s.length) throw Error("Expecting value at $i")
            return when (val c = s[i]) {
                '{' -> obj()
                '[' -> arr()
                '"' -> str()
                else -> when {
                    s.startsWith("true", i) -> { i += 4; true }
                    s.startsWith("false", i) -> { i += 5; false }
                    s.startsWith("null", i) -> { i += 4; NULL }
                    s.startsWith("NaN", i) -> { i += 3; Double.NaN }                  // Python accepts these
                    s.startsWith("Infinity", i) -> { i += 8; Double.POSITIVE_INFINITY }
                    s.startsWith("-Infinity", i) -> { i += 9; Double.NEGATIVE_INFINITY }
                    c == '-' || c in '0'..'9' -> num()
                    else -> throw Error("Expecting value at $i")
                }
            }
        }

        fun obj(): Map<String, Any?> {
            i++
            val m = LinkedHashMap<String, Any?>()
            ws()
            if (i < s.length && s[i] == '}') { i++; return m }
            while (true) {
                ws()
                if (i >= s.length || s[i] != '"') throw Error("Expecting property name at $i")
                val k = str()
                ws()
                if (i >= s.length || s[i] != ':') throw Error("Expecting ':' at $i")
                i++
                ws()
                m[k] = value()
                ws()
                if (i >= s.length) throw Error("Unterminated object")
                when (s[i]) {
                    ',' -> i++
                    '}' -> { i++; return m }
                    else -> throw Error("Expecting ',' at $i")
                }
            }
        }

        fun arr(): List<Any?> {
            i++
            val a = ArrayList<Any?>()
            ws()
            if (i < s.length && s[i] == ']') { i++; return a }
            while (true) {
                ws()
                a.add(value())
                ws()
                if (i >= s.length) throw Error("Unterminated array")
                when (s[i]) {
                    ',' -> i++
                    ']' -> { i++; return a }
                    else -> throw Error("Expecting ',' at $i")
                }
            }
        }

        fun str(): String {
            i++
            val b = StringBuilder()
            while (true) {
                if (i >= s.length) throw Error("Unterminated string")
                val c = s[i++]
                when {
                    c == '"' -> return b.toString()
                    c.code < 0x20 -> throw Error("Invalid control character at ${i - 1}")   // json.loads strict=True
                    c == '\\' -> {
                        if (i >= s.length) throw Error("Unterminated string")
                        when (val e = s[i++]) {
                            '"' -> b.append('"'); '\\' -> b.append('\\'); '/' -> b.append('/')
                            'b' -> b.append('\b'); 'f' -> b.append('\u000c'); 'n' -> b.append('\n')
                            'r' -> b.append('\r'); 't' -> b.append('\t')
                            'u' -> {
                                if (i + 4 > s.length) throw Error("Invalid \\u escape")
                                val h = s.substring(i, i + 4)
                                if (!h.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) throw Error("Invalid \\u escape")
                                b.append(h.toInt(16).toChar())
                                i += 4
                            }
                            else -> throw Error("Invalid \\escape: $e")
                        }
                    }
                    else -> b.append(c)
                }
            }
        }

        fun num(): Any {
            val m = NUM.matcher(s).region(i, s.length)
            if (!m.lookingAt()) throw Error("Expecting value at $i")
            val t = m.group()
            i = m.end()
            return if (t.contains('.') || t.contains('e') || t.contains('E')) t.toDouble()
            else t.toLongOrNull() ?: t.toDouble()
        }
    }

    private val NUM = java.util.regex.Pattern.compile("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][-+]?[0-9]+)?")
}
