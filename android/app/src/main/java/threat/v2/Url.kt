package threat.v2

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/** Port of core/url/normalize.py UrlInfo. Same field meanings; strings are what Python holds. */
data class UrlInfo(
    val raw: String,
    var url: String,
    var scheme: String = "",
    var host: String = "",
    var hostAscii: String = "",
    var port: Int? = null,
    var badPort: Boolean = false,
    var userinfo: String = "",
    var path: String = "",
    var query: String = "",
    var etld1: String = "",
    var suffix: String = "",
    var label: String = "",
    var subdomain: String = "",
    var isIp: Boolean = false,
    var punycode: Boolean = false,
    var mixedScript: Boolean = false,
    var defanged: Boolean = false,
    val unwrappedFrom: MutableList<String> = ArrayList(),
    var canon: String = "",
    var valid: Boolean = true,
)

/** Public Suffix List lookup, a port of tldextract 5.4 (private suffixes included, as core/url/normalize.py uses). */
class Psl(lines: List<String>) {
    private class Node { val m = HashMap<String, Node>(); var end = false }
    private val root = Node()

    init {
        for (l in lines) {
            val s = l.trim()
            if (s.isEmpty() || s.startsWith("//")) continue
            var n = root
            for (lab in s.split('.').reversed()) n = n.m.getOrPut(lab) { Node() }
            n.end = true
        }
    }

    class Parts(val subdomain: String, val domain: String, val suffix: String) {
        val topDomain get() = if (suffix.isNotEmpty() && domain.isNotEmpty()) "$domain.$suffix" else ""
    }

    private fun decodeLabel(label: String): String {
        val low = label.lowercase()
        if (low.startsWith("xn--")) {
            try { val d = Punycode.decode(low.substring(4)); if (d.isNotEmpty()) return d.lowercase() } catch (_: Exception) {}
        }
        return low
    }

    /** tldextract's suffix_index: index of the first suffix label, or -1 if none. */
    private fun suffixIndex(spl: List<String>): Int {
        var node = root
        var suffixIdx = spl.size
        var labelIdx = spl.size
        for (label in spl.reversed()) {
            val d = decodeLabel(label)
            val next = node.m[d]
            if (next != null) {
                labelIdx--
                node = next
                if (node.end) suffixIdx = labelIdx
                continue
            }
            if ("*" in node.m) return if (("!$d") in node.m) labelIdx else labelIdx - 1
            break
        }
        return if (suffixIdx == spl.size) -1 else suffixIdx
    }

    private val ipRe = Regex("(?:(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\\.){3}(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])")

    /** tldextract(url) for a bare host (what core/url/normalize.py passes: host_ascii). */
    fun extract(url: String): Parts {
        // lenient_netloc: _schemeless_url, then the authority, then the host
        var s = url
        val ds = s.indexOf("//")
        if (ds == 0) s = s.substring(2)
        else if (ds >= 2 && s[ds - 1] == ':' && s.substring(0, ds - 1).all { it in SCHEME }) s = s.substring(ds + 2)
        val authority = s.substringBefore('/').substringBefore('?').substringBefore('#')
        val after = authority.substringAfterLast('@')
        val host: String = if (after.startsWith("[") && ']' in after) after.substringBefore(']') + "]" else {
            val h = after.substringBefore(':')
            pyStrip(h).trimEnd('.', '。', '．', '｡')
        }
        val n = host.replace('。', '.').replace('．', '.').replace('｡', '.')
        if (n.length >= 4 && n.startsWith("[") && n.endsWith("]") && Ip.isIPv6(n.substring(1, n.length - 1)))
            return Parts("", n, "")
        val labels = n.split('.')
        val idx = suffixIndex(labels)
        if (idx < 0) {
            if (labels.size == 4 && n.isNotEmpty() && Character.isDigit(n.codePointAt(0)) && ipRe.matches(n))
                return Parts("", n, "")
            return Parts(labels.dropLast(1).joinToString("."), labels.last(), "")
        }
        return Parts(if (idx >= 2) labels.subList(0, idx - 1).joinToString(".") else "",
            if (idx > 0) labels[idx - 1] else "", labels.subList(idx, labels.size).joinToString("."))
    }

    companion object {
        private const val SCHEME = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-."
        fun pyStrip(s: String): String {
            var a = 0
            var b = s.length
            while (a < b && PyText.isSpace(s[a].code)) a++
            while (b > a && PyText.isSpace(s[b - 1].code)) b--
            return s.substring(a, b)
        }
    }
}

/** Offline phishing feed (core/url/bloom.py, file format YBF1). */
class Bloom(data: ByteArray) {
    private val k: Int
    private val m: ULong
    private val bits: ByteArray

    init {
        require(String(data, 0, 4, Charsets.US_ASCII) == "YBF1") { "not a YUGA bloom file" }
        val bb = java.nio.ByteBuffer.wrap(data, 4, 20)
        k = bb.int
        m = bb.long.toULong()
        bb.long                       // n keys (not needed for lookup)
        bits = data.copyOfRange(24, data.size)
    }

    fun contains(key: String): Boolean {
        val d = MessageDigest.getInstance("SHA-256").digest(key.toByteArray(Charsets.UTF_8))
        val bb = java.nio.ByteBuffer.wrap(d)
        val h1 = bb.getLong(0).toULong()
        val h2 = bb.getLong(8).toULong() or 1uL
        for (i in 0 until k) {
            val j = ((h1 + i.toULong() * h2) % m).toLong()
            if ((bits[(j ushr 3).toInt()].toInt() shr (j and 7).toInt()) and 1 == 0) return false
        }
        return true
    }

    /** bloom.lookup: "url", "host" or null. */
    fun lookup(info: UrlInfo): String? {
        if (!info.valid) return null
        val keys = ArrayList<String>()
        keys.add("u:" + info.canon)
        if (info.query.isNotEmpty()) keys.add("u:" + info.hostAscii + info.path)
        keys.add("h:" + info.hostAscii)
        for (key in keys) if (contains(key)) return if (key.startsWith("h:")) "host" else "url"
        return null
    }
}

/** Everything the v2 engine loads from assets (see ml/eval/export_engine_v2_assets.py). */
class EngineAssets(
    configJson: String,
    pslText: String,
    allowlistText: String,
    confusablesTsv: String,
    scriptsTsv: String,
    val feed: Bloom?,
) {
    val cfg = JSONObject(configJson)
    val psl = Psl(pslText.lines())
    val uni = PyUni(scriptsTsv)
    val allowlist: Set<String> = readList(allowlistText)
    val shorteners: Set<String> = cfg.getJSONArray("shorteners").strs().toHashSet()
    val userContent: Set<String> = cfg.getJSONArray("user_content_hosts").strs().toHashSet()
    val confusables: Map<Int, String> = HashMap<Int, String>().apply {
        for (line in confusablesTsv.lineSequence()) {
            if (line.startsWith("#") || line.isBlank()) continue
            val (src, tgt) = line.split('\t')
            val sb = StringBuilder()
            tgt.trim().split(' ').forEach { sb.appendCodePoint(it.toInt(16)) }
            put(src.toInt(16), sb.toString())
        }
    }

    companion object {
        fun readList(t: String) = t.lineSequence().map { it.trim().lowercase() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }.toHashSet()
        fun JSONArray.strs() = (0 until length()).map { getString(it) }
    }
}

/** core/url/normalize.py + lists.py */
class UrlNorm(private val a: EngineAssets) {
    private val defangRules: List<Pair<Regex, String>> = a.cfg.getJSONObject("regex").getJSONArray("defang").let { arr ->
        (0 until arr.length()).map { i ->
            val r = arr.getJSONArray(i)
            PyRx.compile(r.getString(0), r.getBoolean(2)) to r.getString(1).replace(Regex("\\\\(\\d)"), "\\$$1")
        }
    }
    private val redirectKeys = a.cfg.getJSONArray("redirect_keys").let { r -> (0 until r.length()).map { r.getString(it) }.toSet() }
    private val maxUnwrap = a.cfg.getInt("max_unwrap")
    private val hasScheme = PyRx.compile("^[a-z][a-z0-9+.-]*://")
    private val wrapped = PyRx.compile("^(?:https?://|www\\.)\\S+")
    private val intIp = PyRx.compile("(?:0x[0-9a-f]+|\\d{8,10})", ignoreCase = false)

    fun defang(s: String): String {
        var out = s
        for ((rx, rep) in defangRules) out = rx.replace(out, rep)
        return out
    }

    /** UTS #39 skeleton, lower-cased (normalize.skeleton). */
    fun skeleton(s: String): String {
        val nfd = java.text.Normalizer.normalize(s, java.text.Normalizer.Form.NFD)
        val sb = StringBuilder()
        nfd.codePoints().forEach { cp -> a.confusables[cp]?.let { sb.append(it) } ?: sb.appendCodePoint(cp) }
        return java.text.Normalizer.normalize(sb.toString(), java.text.Normalizer.Form.NFD).lowercase()
    }

    fun labelToUnicode(label: String): String =
        if (label.startsWith("xn--")) try { Punycode.decode(label.substring(4)) } catch (_: Exception) { label } else label

    private fun labelToAscii(label: String) = if (label.all { it.code < 128 }) label else "xn--" + Punycode.encode(label)

    private fun mixed(label: String): Boolean {
        val scripts = HashSet<String>()
        label.codePoints().forEach { cp -> a.uni.script(cp)?.let { scripts.add(it) } }
        return scripts.size > 1
    }

    private fun split(u0: String): Pair<PyUrl.Split?, Boolean> {
        val u = Psl.pyStrip(u0)
        val full = if (hasScheme.containsMatchIn(u)) u else "http://$u"
        return try {
            val p = PyUrl.urlsplit(full); p.port; p to false
        } catch (_: IllegalArgumentException) {
            try { PyUrl.urlsplit(full) to true } catch (_: IllegalArgumentException) { null to true }
        }
    }

    private fun unwrapTarget(query: String): String? {
        for ((k, v0) in PyUrl.parseQsl(query)) {
            if (k.lowercase() in redirectKeys) {
                val v = Psl.pyStrip(PyUrl.unquote(v0))
                if (wrapped.containsMatchIn(v)) return v
            }
        }
        return null
    }

    fun parse(raw: String): UrlInfo {
        val stripped = Psl.pyStrip(raw)
        var url = defang(stripped)
        val info = UrlInfo(raw = raw, url = url, defanged = url != stripped)
        var p: PyUrl.Split? = null
        var badPort = false
        for (n in 0..maxUnwrap) {
            val (sp, bp) = split(url)
            if (sp == null) { info.valid = false; return info }
            p = sp; badPort = bp
            val target = if (info.unwrappedFrom.size < maxUnwrap) unwrapTarget(sp.query) else null
            if (target == null) break
            info.unwrappedFrom.add(url)
            url = target
        }
        p!!
        info.url = url
        info.scheme = p.scheme.lowercase()
        info.badPort = badPort
        info.port = if (badPort) null else p.port
        info.userinfo = if ('@' in p.netloc) p.netloc.substringBeforeLast('@') else ""
        var host = (p.hostname ?: "").lowercase().trimEnd('.')
        if (host.isEmpty()) { info.valid = false; return info }
        if (host.startsWith("www.")) host = host.substring(4)
        val labels = host.split('.')
        val uniL = labels.map { labelToUnicode(it) }
        val ascL = labels.map { labelToAscii(it) }
        info.host = uniL.joinToString(".")
        info.hostAscii = ascL.joinToString(".")
        info.punycode = ascL.any { it.startsWith("xn--") }
        info.mixedScript = uniL.any { mixed(it) }
        info.isIp = Ip.isIp(host.trim('[', ']')) || intIp.matches(host)
        if (!info.isIp) {
            val e = a.psl.extract(info.hostAscii)
            info.suffix = e.suffix
            info.etld1 = e.topDomain.ifEmpty { info.hostAscii }
            info.label = if (e.suffix.isNotEmpty()) e.domain else info.hostAscii
            info.subdomain = e.subdomain
        } else info.etld1 = info.hostAscii
        info.path = p.path.trimEnd('/')
        info.query = p.query
        info.canon = info.hostAscii + info.path + (if (info.query.isNotEmpty()) "?" + info.query else "")
        return info
    }

    // ---- lists.py
    fun isShortener(i: UrlInfo) = i.etld1 in a.shorteners || i.hostAscii in a.shorteners
    fun isUserContent(i: UrlInfo) = a.userContent.any { i.hostAscii == it || i.hostAscii.endsWith(".$it") }
    fun isAllowlisted(i: UrlInfo) = i.valid && !i.isIp && !isShortener(i) && !isUserContent(i) && i.etld1 in a.allowlist

    companion object {
        /** Optimal-string-alignment distance with early stop above cap (normalize.osa_distance), on code points. */
        fun osa(a0: String, b0: String, cap: Int = 3): Int {
            val a = a0.codePoints().toArray()
            val b = b0.codePoints().toArray()
            if (Math.abs(a.size - b.size) > cap) return cap + 1
            var prev2: IntArray? = null
            var prev = IntArray(b.size + 1) { it }
            for (i in 1..a.size) {
                val cur = IntArray(b.size + 1); cur[0] = i
                for (j in 1..b.size) {
                    val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                    cur[j] = minOf(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
                    if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) cur[j] = minOf(cur[j], prev2!![j - 2] + 1)
                }
                if (cur.min() > cap) return cap + 1
                prev2 = prev; prev = cur
            }
            return prev[b.size]
        }
    }
}

/** core/url/brands.py */
class Brands(private val a: EngineAssets, private val n: UrlNorm) {
    class Token(val skel: String, val len: Int, val exact: Boolean, val raw: String)
    class Brand(val id: String, val name: String, val official: List<String>, val tokens: List<Token>)
    class Finding(val check: String, val brandId: String, val brand: String, val how: String, val part: String)

    val brands: List<Brand> = a.cfg.getJSONArray("brands").let { arr ->
        (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val off = o.getJSONArray("official")
            val tk = o.getJSONArray("tokens")
            Brand(o.getString("brand_id"), o.getString("name"), (0 until off.length()).map { off.getString(it) },
                (0 until tk.length()).map { j -> tk.getJSONArray(j).let { Token(it.getString(0), it.getInt(1), it.getBoolean(2), it.getString(3)) } })
        }
    }
    private val lim = a.cfg.getJSONObject("brand_limits")
    private val substringMin = lim.getInt("substring_min")
    private val typo1Min = lim.getInt("typo1_min")
    private val partSplit = Regex("[-_.]+")
    private val pathSplit = Regex("[^a-z0-9]+")

    fun isOfficial(b: Brand, etld1: String) = b.official.any { d -> etld1 == d || (d.startsWith(".") && etld1.endsWith(d)) }

    private fun parts(s: String) = s.split(partSplit).filter { it.isNotEmpty() }

    private fun labelHit(skel: String, t: Token): String? {
        if (skel == t.skel) return "same_name"
        val ps = parts(skel)
        if (t.skel in ps) return "brand_plus_words"
        if (t.exact) return null
        if (t.len >= substringMin && skel.contains(t.skel)) return "brand_plus_words"
        if (t.len >= typo1Min) {
            for (p in ps + (if (ps.size > 1) listOf(skel) else emptyList())) {
                if (Math.abs(p.codePointCount(0, p.length) - t.skel.codePointCount(0, t.skel.length)) <= 1 &&
                    UrlNorm.osa(p, t.skel, 1) == 1) return "typo"
            }
        }
        return null
    }

    private fun subHit(s: String, t: Token) =
        s == t.skel || t.skel in parts(s) || (!t.exact && t.len >= substringMin && s.contains(t.skel))

    fun match(info: UrlInfo): List<Finding> {
        if (!info.valid || info.isIp || n.isAllowlisted(info)) return emptyList()
        val found = ArrayList<Finding>()
        val labelSkel = if (info.label.isNotEmpty()) n.skeleton(n.labelToUnicode(info.label)) else ""
        val subs = info.subdomain.split('.').filter { it.isNotEmpty() }.map { n.skeleton(n.labelToUnicode(it)) }
        val pathWords = (info.path + " " + info.query).lowercase().split(pathSplit).filter { it.isNotEmpty() }
            .map { n.skeleton(it) }.toSet()
        for (b in brands) {
            if (isOfficial(b, info.etld1)) continue
            for (t in b.tokens) {
                val how = if (labelSkel.isNotEmpty()) labelHit(labelSkel, t) else null
                if (how == "same_name" && info.label == t.raw && !info.punycode) {
                    found.add(Finding("brand_other_tld", b.id, b.name, how, info.etld1)); break
                }
                if (how != null) { found.add(Finding("brand_lookalike_domain", b.id, b.name, how, info.etld1)); break }
                if (subs.any { subHit(it, t) }) { found.add(Finding("brand_in_subdomain", b.id, b.name, "subdomain", info.subdomain)); break }
                if (t.len >= 4 && t.skel in pathWords) { found.add(Finding("brand_in_path", b.id, b.name, "path", t.skel)); break }
            }
        }
        val order = mapOf("brand_lookalike_domain" to 0, "brand_in_subdomain" to 1, "brand_other_tld" to 2, "brand_in_path" to 3)
        return found.sortedBy { order[it.check] }       // stable, like Python's sorted
    }
}
