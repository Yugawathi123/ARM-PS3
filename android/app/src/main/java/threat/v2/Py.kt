package threat.v2

/**
 * Small re-implementations of the Python behaviour the v2 engine depends on, so the phone makes the same decisions
 * as core/ (checked by the JVM parity tests against Python's own output):
 *  - PyRx      regexes with Python `re` meaning of \b \B \d \D \s \S \w \W \Z (Unicode-aware, case-insensitive)
 *  - PyText    str.isspace()
 *  - PyUni     str.isalpha() and unicodedata.name(c).split()[0], from Python's own tables (scripts_v2.tsv)
 *  - Punycode  Python's "punycode" codec (raw RFC 3492, no IDNA mapping, unlike java.net.IDN)
 *  - PyUrl     urllib.parse.urlsplit / hostname / port / parse_qsl / unquote, ipaddress.ip_address
 * All string positions in Python are code points; Kotlin strings are UTF-16, so code paths that index work on
 * code point arrays.
 */
object PyRx {
    private const val SPACE = "\\t\\n\\u000B\\f\\r\\u001C-\\u001F \\u0085\\u00A0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000"
    private const val WORD = "\\p{L}\\p{N}_"
    private const val BOUNDARY = "(?:(?<![$WORD])(?=[$WORD])|(?<=[$WORD])(?![$WORD]))"
    private const val NON_BOUNDARY = "(?:(?<=[$WORD])(?=[$WORD])|(?<![$WORD])(?![$WORD]))"

    fun translate(p: String): String {
        val sb = StringBuilder()
        var inClass = false
        var classStart = -1
        var i = 0
        while (i < p.length) {
            val c = p[i]
            if (c == '\\' && i + 1 < p.length) {
                val n = p[i + 1]
                when {
                    n == 'b' -> sb.append(if (inClass) "\\u0008" else BOUNDARY)
                    n == 'B' && !inClass -> sb.append(NON_BOUNDARY)
                    n == 's' -> sb.append(if (inClass) SPACE else "[$SPACE]")
                    n == 'S' && !inClass -> sb.append("[^$SPACE]")
                    n == 'd' -> sb.append("\\p{Nd}")
                    n == 'D' && !inClass -> sb.append("\\P{Nd}")
                    n == 'w' -> sb.append(if (inClass) WORD else "[$WORD]")
                    n == 'W' && !inClass -> sb.append("[^$WORD]")
                    n == 'Z' && !inClass -> sb.append("\\z")
                    n in "SDW" -> throw IllegalArgumentException("\\$n inside a character class is not supported: $p")
                    else -> sb.append(c).append(n)
                }
                i += 2
                continue
            }
            if (!inClass && c == '[') {
                inClass = true; classStart = i; sb.append(c); i++
                if (i < p.length && p[i] == '^') { sb.append('^'); i++ }
                if (i < p.length && p[i] == ']') { sb.append("\\]"); i++ }   // Python: ']' first in a class is literal
                continue
            }
            if (inClass && c == ']') inClass = false
            else if (inClass && (c == '[' || c == '&')) { sb.append('\\').append(c); i++; continue }  // literal in Python
            sb.append(c)
            i++
        }
        require(!inClass) { "unterminated class at $classStart: $p" }
        return sb.toString()
    }

    /** Case-insensitive (Python re.I on str), Python character classes. */
    fun compile(pattern: String, ignoreCase: Boolean = true): Regex =
        Regex((if (ignoreCase) "(?iu)" else "") + translate(pattern))
}

object PyText {
    fun isSpace(c: Int) =
        c in 9..13 || c in 28..32 || c == 0x85 || c == 0xA0 || c == 0x1680 ||
                c in 0x2000..0x200A || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000
}

/** Python's isalpha() / script-name table, loaded from scripts_v2.tsv ("start\tend\tSCRIPT", hex). */
class PyUni(tsv: String) {
    private val starts: IntArray
    private val ends: IntArray
    private val names: Array<String>

    init {
        val rows = tsv.lineSequence().filter { it.isNotBlank() }.map { it.split('\t') }.toList()
        starts = IntArray(rows.size) { rows[it][0].toInt(16) }
        ends = IntArray(rows.size) { rows[it][1].toInt(16) }
        names = Array(rows.size) { rows[it].getOrElse(2) { "" } }
    }

    private fun find(cp: Int): Int {
        var lo = 0
        var hi = starts.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            when {
                cp < starts[mid] -> hi = mid - 1
                cp > ends[mid] -> lo = mid + 1
                else -> return mid
            }
        }
        return -1
    }

    fun isAlpha(cp: Int) = find(cp) >= 0
    /** First word of unicodedata.name, or null if not a letter. */
    fun script(cp: Int): String? = find(cp).let { if (it >= 0) names[it] else null }
}

/** Python's "punycode" codec. decode() throws IllegalArgumentException where Python raises UnicodeError. */
object Punycode {
    private fun t(j: Int, bias: Int) = (36 * (j + 1) - bias).coerceIn(1, 26)

    private fun adapt(d0: Long, first: Boolean, numChars: Int): Int {
        var delta = if (first) d0 / 700 else d0 / 2
        delta += delta / numChars
        var div = 0
        while (delta > 455) { delta /= 35; div += 36 }
        return (div + (36 * delta / (delta + 38))).toInt()
    }

    fun encode(s: String): String {
        val cps = s.codePoints().toArray()
        val base = StringBuilder()
        for (c in cps) if (c < 128) base.append(c.toChar())
        val extended = cps.filter { it >= 128 }.distinct().sorted()
        // insertion unsort
        val deltas = ArrayList<Long>()
        var oldChar = 0x80
        var oldIndex = -1
        for (ch in extended) {
            var index = -1
            var pos = -1
            val curLen = cps.count { it < ch }
            var delta = (curLen + 1).toLong() * (ch - oldChar)
            while (true) {
                // selective_find
                var found = false
                while (true) {
                    pos++
                    if (pos == cps.size) break
                    val c = cps[pos]
                    if (c == ch) { index++; found = true; break } else if (c < ch) index++
                }
                if (!found) break
                delta += index - oldIndex
                deltas.add(delta - 1)
                oldIndex = index
                delta = 0
            }
            oldChar = ch
        }
        val digits = "abcdefghijklmnopqrstuvwxyz0123456789"
        val out = StringBuilder()
        var bias = 72
        for ((points, delta) in deltas.withIndex()) {
            var n = delta
            var j = 0
            while (true) {
                val tt = t(j, bias)
                if (n < tt) { out.append(digits[n.toInt()]); break }
                out.append(digits[(tt + ((n - tt) % (36 - tt))).toInt()])
                n = (n - tt) / (36 - tt)
                j++
            }
            bias = adapt(delta, points == 0, base.length + points + 1)
        }
        return if (base.isNotEmpty()) "$base-$out" else out.toString()
    }

    fun decode(text: String): String {
        require(text.all { it.code < 128 }) { "not ascii" }
        val pos0 = text.lastIndexOf('-')
        val base = ArrayList<Int>()
        val ext: String
        if (pos0 == -1) ext = text.uppercase() else {
            text.substring(0, pos0).forEach { base.add(it.code) }
            ext = text.substring(pos0 + 1).uppercase()
        }
        var ch = 0x80L
        var pos = -1L
        var bias = 72
        var extpos = 0
        while (extpos < ext.length) {
            // decode_generalized_number (strict)
            var result = 0L
            var w = 1L
            var j = 0
            var p = extpos
            while (true) {
                require(p < ext.length) { "incomplete punicode string" }
                val c = ext[p++].code
                val digit = when (c) {
                    in 0x41..0x5A -> c - 0x41
                    in 0x30..0x39 -> c - 22
                    else -> throw IllegalArgumentException("Invalid extended code point")
                }
                val tt = t(j, bias)
                result += digit * w
                require(result < (1L shl 40)) { "overflow" }       // Python would fail on char > 0x10FFFF
                if (digit < tt) break
                w *= (36 - tt)
                j++
            }
            pos += result + 1
            ch += pos / (base.size + 1)
            require(ch <= 0x10FFFF) { "Invalid character" }
            pos %= (base.size + 1)
            base.add(pos.toInt(), ch.toInt())
            bias = adapt(result, extpos == 0, base.size)
            extpos = p
        }
        val sb = StringBuilder()
        base.forEach { sb.appendCodePoint(it) }
        return sb.toString()
    }
}

object PyUrl {
    class Split(val scheme: String, val netloc: String, val path: String, val query: String) {
        private val hostinfo: Pair<String, String?> by lazy {
            val hi = netloc.substringAfterLast('@')
            val (h, p) = if ('[' in hi) {
                val br = hi.substringAfter('[')
                br.substringBefore(']') to (if (']' in br) br.substringAfter(']').substringAfter(':', "") else "")
            } else hi.substringBefore(':') to hi.substringAfter(':', "")
            h to p.ifEmpty { null }
        }

        /** urlsplit(...).hostname (lower-cased except an IPv6 zone), or null. */
        val hostname: String?
            get() {
                val h = hostinfo.first
                if (h.isEmpty()) return null
                val i = h.indexOf('%')
                return if (i < 0) h.lowercase() else h.substring(0, i).lowercase() + h.substring(i)
            }

        /** urlsplit(...).port; throws IllegalArgumentException where Python raises ValueError. */
        val port: Int?
            get() {
                val p = hostinfo.second ?: return null
                require(p.isNotEmpty() && p.all { it in '0'..'9' }) { "Port could not be cast to integer value" }
                val v = p.trimStart('0').ifEmpty { "0" }
                require(v.length <= 5 && v.toInt() <= 65535) { "Port out of range 0-65535" }
                return v.toInt()
            }
    }

    private const val SCHEME_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-."

    fun urlsplit(input: String): Split {
        var url = input.trimStart { it.code <= 0x20 }.replace("\t", "").replace("\r", "").replace("\n", "")
        var scheme = ""
        var netloc = ""
        var query = ""
        val i = url.indexOf(':')
        if (i > 0 && url.substring(0, i).all { it in SCHEME_CHARS }) {
            scheme = url.substring(0, i).lowercase()
            url = url.substring(i + 1)
        }
        if (url.startsWith("//")) {
            var delim = url.length
            for (c in "/?#") { val w = url.indexOf(c, 2); if (w >= 0) delim = minOf(delim, w) }
            netloc = url.substring(2, delim)
            url = url.substring(delim)
            require(!(('[' in netloc && ']' !in netloc) || (']' in netloc && '[' !in netloc))) { "Invalid IPv6 URL" }
            if ('[' in netloc && ']' in netloc) checkBracketedNetloc(netloc)
        }
        val h = url.indexOf('#'); if (h >= 0) url = url.substring(0, h)
        val q = url.indexOf('?'); if (q >= 0) { query = url.substring(q + 1); url = url.substring(0, q) }
        checkNetloc(netloc)
        return Split(scheme, netloc, url, query)
    }

    private fun checkBracketedNetloc(netloc: String) {
        val hp = netloc.substringAfterLast('@')
        val k = hp.indexOf('[')
        val host: String
        if (k >= 0) {
            require(k == 0) { "Invalid IPv6 URL" }
            val br = hp.substring(1)
            host = br.substringBefore(']')
            val port = if (']' in br) br.substringAfter(']') else ""
            require(port.isEmpty() || port.startsWith(":")) { "Invalid IPv6 URL" }
        } else host = hp.substringBefore(':')
        if (host.startsWith("v")) {
            require(Regex("v[a-fA-F0-9]+\\..+", RegexOption.DOT_MATCHES_ALL).matches(host)) { "IPvFuture address is invalid" }
        } else {
            require(Ip.isIPv6(host)) { "not an IPv6 address" }        // Python: ip_address() fails, or IPv4 in brackets
        }
    }

    private fun checkNetloc(netloc: String) {
        if (netloc.isEmpty() || netloc.all { it.code < 128 }) return
        val n = netloc.replace("@", "").replace(":", "").replace("#", "").replace("?", "")
        val n2 = java.text.Normalizer.normalize(n, java.text.Normalizer.Form.NFKC)
        if (n == n2) return
        for (c in "/?#@:") require(c !in n2) { "netloc contains invalid characters under NFKC normalization" }
    }

    /** parse_qsl(qs, keep_blank_values=False) */
    fun parseQsl(qs: String): List<Pair<String, String>> {
        val r = ArrayList<Pair<String, String>>()
        for (nv in qs.split('&')) {
            if (nv.isEmpty()) continue
            val eq = nv.indexOf('=')
            if (eq < 0) continue
            val v = nv.substring(eq + 1)
            if (v.isEmpty()) continue
            r.add(unquote(nv.substring(0, eq).replace('+', ' ')) to unquote(v.replace('+', ' ')))
        }
        return r
    }

    /** unquote(s): %XX in ASCII runs decoded as UTF-8 (invalid bytes -> U+FFFD), other text untouched. */
    fun unquote(s: String): String {
        if ('%' !in s) return s
        val out = StringBuilder()
        var i = 0
        while (i < s.length) {
            if (s[i].code > 0x7F) { out.append(s[i]); i++; continue }
            var j = i
            while (j < s.length && s[j].code <= 0x7F) j++
            out.append(decodeAscii(s.substring(i, j)))
            i = j
        }
        return out.toString()
    }

    private fun hex(c: Char) = c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'

    private fun decodeAscii(s: String): String {
        if ('%' !in s) return s
        val bytes = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '%' && i + 2 < s.length && hex(s[i + 1]) && hex(s[i + 2])) {
                bytes.write(s.substring(i + 1, i + 3).toInt(16)); i += 3
            } else { bytes.write(c.code); i++ }
        }
        return utf8Replace(bytes.toByteArray())
    }

    /** bytes.decode("utf-8", "replace") - CPython replaces each maximal invalid subpart with one U+FFFD. */
    fun utf8Replace(b: ByteArray): String {
        val sb = StringBuilder()
        var i = 0
        val n = b.size
        fun cont(k: Int) = k < n && (b[k].toInt() and 0xC0) == 0x80
        while (i < n) {
            val x = b[i].toInt() and 0xFF
            when {
                x < 0x80 -> { sb.append(x.toChar()); i++ }
                x in 0xC2..0xDF -> if (cont(i + 1)) {
                    sb.appendCodePoint(((x and 0x1F) shl 6) or (b[i + 1].toInt() and 0x3F)); i += 2
                } else { sb.append('�'); i++ }
                x in 0xE0..0xEF -> {
                    val y = if (i + 1 < n) b[i + 1].toInt() and 0xFF else -1
                    val okY = when (x) { 0xE0 -> y in 0xA0..0xBF; 0xED -> y in 0x80..0x9F; else -> y in 0x80..0xBF }
                    if (!okY) { sb.append('�'); i++ }
                    else if (!cont(i + 2)) { sb.append('�'); i += 2 }
                    else { sb.appendCodePoint(((x and 0x0F) shl 12) or ((y and 0x3F) shl 6) or (b[i + 2].toInt() and 0x3F)); i += 3 }
                }
                x in 0xF0..0xF4 -> {
                    val y = if (i + 1 < n) b[i + 1].toInt() and 0xFF else -1
                    val okY = when (x) { 0xF0 -> y in 0x90..0xBF; 0xF4 -> y in 0x80..0x8F; else -> y in 0x80..0xBF }
                    if (!okY) { sb.append('�'); i++ }
                    else if (!cont(i + 2)) { sb.append('�'); i += 2 }
                    else if (!cont(i + 3)) { sb.append('�'); i += 3 }
                    else {
                        sb.appendCodePoint(((x and 0x07) shl 18) or ((y and 0x3F) shl 12) or
                                ((b[i + 2].toInt() and 0x3F) shl 6) or (b[i + 3].toInt() and 0x3F)); i += 4
                    }
                }
                else -> { sb.append('�'); i++ }
            }
        }
        return sb.toString()
    }
}

/** ipaddress.ip_address(s) acceptance (strings). */
object Ip {
    private val v4 = Regex("(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])")

    fun isIPv4(s: String) = v4.matches(s)

    private fun hextet(h: String) =
        h.isNotEmpty() && h.length <= 4 && h.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    fun isIPv6(s0: String): Boolean {
        var s = s0
        val pct = s.indexOf('%')
        if (pct >= 0) {
            val zone = s.substring(pct + 1)
            if (zone.isEmpty() || '%' in zone || '/' in zone) return false
            s = s.substring(0, pct)
        }
        val parts = s.split(":").toMutableList()
        if (parts.size < 3) return false
        if ('.' in parts.last()) {
            val v4s = parts.removeAt(parts.size - 1)
            if (!isIPv4(v4s)) return false
            val o = v4s.split(".").map { it.toInt() }
            parts.add(Integer.toHexString((o[0] shl 8) or o[1]))
            parts.add(Integer.toHexString((o[2] shl 8) or o[3]))
        }
        if (parts.size > 9) return false
        var skip = -1
        for (i in 1 until parts.size - 1) if (parts[i].isEmpty()) { if (skip >= 0) return false; skip = i }
        val hi: Int
        val lo: Int
        if (skip >= 0) {
            var h = skip
            var l = parts.size - skip - 1
            if (parts[0].isEmpty()) { h--; if (h != 0) return false }
            if (parts.last().isEmpty()) { l--; if (l != 0) return false }
            if (8 - (h + l) < 1) return false
            hi = h; lo = l
        } else {
            if (parts.size != 8) return false
            if (parts[0].isEmpty() || parts.last().isEmpty()) return false
            hi = parts.size; lo = 0
        }
        for (i in 0 until hi) if (!hextet(parts[i])) return false
        for (i in parts.size - lo until parts.size) if (!hextet(parts[i])) return false
        return true
    }

    fun isIp(host: String) = isIPv4(host) || isIPv6(host)
}
