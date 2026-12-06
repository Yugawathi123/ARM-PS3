package threat.v2

import org.json.JSONArray
import org.json.JSONObject

/** One piece of evidence (schema v2 `signals[]`). Spans are code point offsets [start, end), as in Python. */
data class SignalV2(
    val id: String,
    val detector: String,
    val fact: String,
    val severity: String? = null,             // rules
    val span: List<Int>? = null,
    val url: String? = null,
    val brandId: String? = null,
    val modelVersion: String? = null,         // ML
    val calibratedScore: Double? = null,
    val calibrationEce: Double? = null,
    val band: String? = null,
    val highlights: List<Highlight>? = null,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id); put("detector", detector)
        if (modelVersion != null) {
            put("model_version", modelVersion); put("calibrated_score", calibratedScore)
            put("calibration_ece", calibrationEce ?: JSONObject.NULL); put("band", band)
        } else put("severity", severity)
        put("fact", fact)
        if (highlights != null) put("highlights", JSONArray().apply { highlights.forEach { put(it.toJson()) } })
        put("span", span?.let { JSONArray(it) } ?: JSONObject.NULL)
        put("url", url ?: JSONObject.NULL)
        if (brandId != null) put("brand_id", brandId)
    }
}

data class Highlight(val text: String, val span: List<Int>, val weight: Double) {
    fun toJson() = JSONObject().put("text", text).put("span", JSONArray(span)).put("weight", weight)
}

/** A link found in a message (rule_engine.Link). */
class Link(val raw: String, val info: UrlInfo, val official: Boolean)

/** core/normalizer.py (text part) */
/**
 * core/deobfuscate.py: look-alike letters (Cyrillic/Greek inside Latin words) and leetspeak (y0ur, P1N) mapped back
 * to Latin letters, one code point for one, so spans stay valid. Same word ranges and conditions as Python.
 */
class Deob(confusables: Map<Int, String>) {
    class Result(val clean: String, val homoglyphWords: Int, val leetWords: Int, val span: List<Int>?)

    private val hg: Map<Int, Int> = confusables.entries
        .filter { (cp, t) -> cp in LO..HI && t.codePointCount(0, t.length) == 1 && t[0].code < 128 && isAsciiLetter(t[0].code) }
        .associate { (cp, t) -> cp to t[0].code }

    companion object {
        const val LO = 0x370
        const val HI = 0x4FF
        private val LEET = mapOf('0'.code to 'o'.code, '1'.code to 'i'.code, '3'.code to 'e'.code,
            '4'.code to 'a'.code, '5'.code to 's'.code, '7'.code to 't'.code)
        fun isAsciiLetter(c: Int) = c in 'a'.code..'z'.code || c in 'A'.code..'Z'.code
        private fun isDigit(c: Int) = c in '0'.code..'9'.code
        private fun wordChar(c: Int) = isAsciiLetter(c) || isDigit(c) || c in LO..HI
        private fun okLeet(c: Int) = isAsciiLetter(c) || c in LEET
    }

    private fun leetCandidate(w: IntArray, s: Int, e: Int): Boolean {
        if ((s until e).count { isAsciiLetter(w[it]) } < 2) return false
        var run = 0
        for (k in s until e) { run = if (isDigit(w[k])) run + 1 else 0; if (run >= 3) return false }
        return (s + 1 until e - 1).any { i ->
            w[i] in LEET && okLeet(w[i - 1]) && okLeet(w[i + 1]) && (isAsciiLetter(w[i - 1]) || isAsciiLetter(w[i + 1]))
        }
    }

    fun run(text: String): Result {
        val c = text.codePoints().toArray()
        var nHg = 0
        var first: List<Int>? = null
        val leet = ArrayList<IntArray>()
        var i = 0
        while (i < c.size) {
            if (!wordChar(c[i])) { i++; continue }
            var j = i
            while (j < c.size && wordChar(c[j])) j++
            if ((i until j).count { isAsciiLetter(c[it]) } >= 2 && (i until j).any { c[it] in hg }) {
                for (k in i until j) c[k] = hg[c[k]] ?: c[k]
                nHg++
                if (first == null) first = listOf(i, j)
            }
            if (leetCandidate(c, i, j)) leet.add(intArrayOf(i, j))
            i = j
        }
        if (leet.size < 2) leet.clear()
        for ((s, e) in leet.map { it[0] to it[1] }) {
            val upper = (s until e).filter { isAsciiLetter(c[it]) }.all { c[it] in 'A'.code..'Z'.code }
            for (k in s until e) LEET[c[k]]?.let { c[k] = if (upper) it - 32 else it }
        }
        if (first == null && leet.isNotEmpty()) first = listOf(leet[0][0], leet[0][1])
        return Result(String(c, 0, c.size), nHg, leet.size, first)
    }
}

object TextNorm {
    private val zeroWidth = setOf(0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x00ad)

    fun normalize(raw: String): String {
        val nfkc = java.text.Normalizer.normalize(raw, java.text.Normalizer.Form.NFKC)
        val sb = StringBuilder()
        var inSpace = false
        nfkc.codePoints().forEach { cp ->
            if (cp in zeroWidth) return@forEach
            if (PyText.isSpace(cp)) { if (!inSpace) sb.append(' '); inSpace = true } else { sb.appendCodePoint(cp); inSpace = false }
        }
        return Psl.pyStrip(sb.toString())
    }

    /** engine._repair_c1: U+0080-U+009F read as Windows-1252 punctuation; undefined codes dropped. */
    fun repairC1(text: String): String {
        if (text.none { it in '\u0080'..'\u009f' }) return text
        val cp1252 = java.nio.charset.Charset.forName("windows-1252")
        val undefined = setOf(0x81, 0x8D, 0x8F, 0x90, 0x9D)
        val sb = StringBuilder()
        for (c in text) {
            if (c in '\u0080'..'\u009f') {
                if (c.code !in undefined) sb.append(String(byteArrayOf(c.code.toByte()), cp1252))
            } else sb.append(c)
        }
        return sb.toString()
    }

    /** engine._bad_chars: Cc (except tab/LF/CR), Cs, Co */
    fun badChars(text: String): Boolean {
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            val t = Character.getType(cp)
            if (t == Character.SURROGATE.toInt() && Character.charCount(cp) == 1) return true   // lone surrogate
            if ((t == Character.CONTROL.toInt() && cp != 9 && cp != 10 && cp != 13) || t == Character.PRIVATE_USE.toInt()) return true
            i += Character.charCount(cp)
        }
        return false
    }
}

/** core/rule_engine.py (+ normalizer.extract_urls, entities.py) */
class RulesV2(private val a: EngineAssets, private val n: UrlNorm, private val brands: Brands) {
    private class MsgRule(val id: String, val severity: String, val fact: String, val link: String?,
                          val all: List<Regex>, val any: List<Regex>, val none: List<Regex>, val computed: String?)
    val deob = Deob(a.confusables)

    private val mr = a.cfg.getJSONObject("message_rules")
    private val ur = a.cfg.getJSONObject("url_rules")
    private fun JSONArray.rx() = (0 until length()).map { PyRx.compile(getString(it)) }
    private val negations = mr.getJSONArray("negations").rx()
    private val rules = mr.getJSONArray("rules").let { arr ->
        (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            MsgRule(o.getString("id"), o.getString("severity"), o.getString("fact"),
                if (o.isNull("link")) null else o.getString("link"),
                o.getJSONArray("all").rx(), o.getJSONArray("any").rx(), o.getJSONArray("none").rx(),
                if (o.isNull("computed")) null else o.getString("computed"))
        }
    }
    private val checks = ur.getJSONObject("checks")
    private val suspiciousTlds = ur.getJSONArray("suspicious_tlds").let { r -> (0 until r.length()).map { r.getString(it) }.toSet() }
    private val urlKeywords = ur.getJSONArray("url_keywords").let { r -> (0 until r.length()).map { r.getString(it) } }
    private val standardPorts = ur.getJSONArray("standard_ports").let { r -> (0 until r.length()).map { r.getInt(it) }.toSet() }
    private val rx = a.cfg.getJSONObject("regex")
    private val urlRe = PyRx.compile(rx.getString("url"))
    private val bareRe = PyRx.compile(rx.getString("bare"))
    private val trail = rx.getString("trail")
    val maxLinks = a.cfg.getInt("max_links")

    // ---------------- links ----------------
    fun extractUrls(text: String): List<String> {
        val found = ArrayList<String>()
        urlRe.findAll(text).forEach { found.add(it.value.trimEnd { c -> c in trail }) }
        val rest = urlRe.replace(text, " ")
        bareRe.findAll(rest).forEach { found.add(it.value.trimEnd { c -> c in trail }) }
        return found.distinct()
    }

    fun isOfficial(i: UrlInfo) = i.valid && !i.isIp && (n.isAllowlisted(i) || brands.brands.any { brands.isOfficial(it, i.etld1) })

    fun extractLinks(text: String): List<Link> =
        extractUrls(n.defang(text)).take(10).map { raw -> n.parse(raw).let { Link(raw, it, isOfficial(it)) } }

    // ---------------- messages ----------------
    fun blankNegations(text: String): String {
        // Python blanks code points (one space per code point, so an emoji becomes ONE space): work on code points
        val cps = text.codePoints().toArray()
        for (r in negations) r.findAll(text).forEach { m ->
            for (i in cp(text, m.range.first) until cp(text, m.range.last + 1)) cps[i] = ' '.code
        }
        return String(cps, 0, cps.size)
    }

    fun messageSignals(text0: String, links0: List<Link>?): List<SignalV2> {
        val text = TextNorm.normalize(text0)
        val links = links0 ?: extractLinks(text)
        val d = deob.run(text)                 // same length in code points: spans in d.clean are spans in text
        val t = blankNegations(d.clean)
        val hasLink = links.isNotEmpty()
        val hasUnofficial = links.any { !it.official }
        val out = ArrayList<SignalV2>()
        for (r in rules) {
            if (r.link == "any" && !hasLink) continue
            if (r.link == "unofficial" && !hasUnofficial) continue
            if (r.computed == "disguised_text") {
                if (d.homoglyphWords >= 1 || d.leetWords >= 3)
                    out.add(SignalV2(r.id, "rules", r.fact, severity = r.severity, span = d.span))
                continue
            }
            val spans = ArrayList<IntRange>()
            var ok = true
            for (p in r.all) { val m = p.find(t); if (m == null) { ok = false; break }; spans.add(m.range) }
            if (!ok) continue
            if (r.any.isNotEmpty()) {
                val hit = r.any.firstNotNullOfOrNull { it.find(t) } ?: continue
                spans.add(hit.range)
            }
            if (r.none.any { it.containsMatchIn(t) }) continue
            val span = if (spans.isEmpty()) null else
                listOf(cp(t, spans.minOf { it.first }), cp(t, spans.maxOf { it.last + 1 }))
            out.add(SignalV2(r.id, "rules", r.fact, severity = r.severity, span = span))
        }
        return out
    }

    // ---------------- URLs ----------------
    private fun urlSignal(cid: String, info: UrlInfo, brand: String = "", brandId: String? = null): SignalV2 {
        val c = checks.getJSONObject(cid)
        val fact = c.getString("fact").replace("{etld1}", info.etld1).replace("{host}", info.host).replace("{brand}", brand)
        return SignalV2(cid, "rules", fact, severity = c.getString("severity"), url = info.raw, brandId = brandId)
    }

    private fun tld(i: UrlInfo) = if ('.' in i.hostAscii) i.hostAscii.substringAfterLast('.') else ""

    private fun lookalikeCorroborated(info: UrlInfo, f: Brands.Finding): Boolean {
        if (tld(info) in suspiciousTlds || info.punycode || info.mixedScript) return true
        val raws = brands.brands.filter { it.id == f.brandId }.flatMap { b -> b.tokens.map { it.raw } }
        if (f.how == "brand_plus_words" && raws.none { it.isNotEmpty() && info.label.contains(it) }) return true
        var rest = info.label
        for (r in raws) if (r.isNotEmpty()) rest = rest.replace(r, "-")
        rest += "." + info.subdomain
        return urlKeywords.any { rest.contains(it) }
    }

    fun urlSignals(info: UrlInfo, feed: Bloom?): List<SignalV2> {
        if (!info.valid) return emptyList()
        val out = ArrayList<SignalV2>()
        if (feed != null && feed.lookup(info) != null) out.add(urlSignal("url.feed_hit", info))
        brands.match(info).firstOrNull()?.let { f ->
            var cid = "url." + f.check
            if (cid == "url.brand_lookalike_domain" && !lookalikeCorroborated(info, f)) cid = "url.brand_name_in_domain"
            out.add(urlSignal(cid, info, f.brand, f.brandId))
        }
        if (info.mixedScript) out.add(urlSignal("url.mixed_script_host", info))
        if (info.isIp) out.add(urlSignal("url.ip_host", info))
        if (info.userinfo.isNotEmpty()) out.add(urlSignal("url.userinfo", info))
        if (tld(info) in suspiciousTlds && !isOfficial(info)) {
            val low = (info.host + info.path + "?" + info.query).lowercase()
            out.add(urlSignal(if (urlKeywords.any { low.contains(it) }) "url.suspicious_tld_keyword" else "url.suspicious_tld", info))
        }
        if (n.isShortener(info)) out.add(urlSignal("url.shortener", info))
        if (n.isUserContent(info)) out.add(urlSignal("url.user_content_host", info))
        if (info.punycode && !info.mixedScript && out.none { it.id == "url.brand_lookalike_domain" }) out.add(urlSignal("url.punycode_host", info))
        if (info.unwrappedFrom.isNotEmpty()) out.add(urlSignal("url.redirect_wrapper", info))
        if (info.badPort || (info.port != null && info.port !in standardPorts)) out.add(urlSignal("url.nonstandard_port", info))
        return out
    }

    companion object {
        /** UTF-16 offset -> code point offset */
        fun cp(s: String, utf16: Int) = s.codePointCount(0, utf16)
    }
}

/** core/entities.py */
class EntitiesV2(a: EngineAssets) {
    private val rx = a.cfg.getJSONObject("regex")
    private fun r(k: String) = rx.getJSONArray(k).let { PyRx.compile(it.getString(0), it.getBoolean(1)) }
    private val phone = r("phone")
    private val email = r("email")
    private val upi = r("upi")
    private val amount = r("amount")
    private val sepRe = Regex("[\\s-]".let { PyRx.translate(it) })

    class Entities(val phones: List<String>, val upiIds: List<String>, val emails: List<String>, val amounts: List<String>)

    fun extract(text: String): Entities {
        val emails = email.findAll(text).map { it.value }.distinct().toList()
        return Entities(
            phone.findAll(text).map { it.value.replace(sepRe, "") }.distinct().toList(),
            upi.findAll(text).map { it.value }.filter { it !in emails }.distinct().toList(),
            emails,
            amount.findAll(text).map { Psl.pyStrip(it.value) }.distinct().toList())
    }
}

/** core/policy_v2.py */
class PolicyV2(a: EngineAssets) {
    private val p = a.cfg.getJSONObject("policy")
    val version: String = p.getString("version")
    private val groupOf: Map<String, String> = p.getJSONObject("group_of").let { o -> o.keys().asSequence().associateWith { o.getString(it) } }

    data class Decision(val verdict: String, val row: Int, val ruleId: String, val reason: String,
                        val counted: List<String>? = null, val mlBands: Map<String, String>? = null) {
        fun toJson(version: String) = JSONObject().apply {
            put("verdict", verdict); put("rule_row", row); put("rule_id", ruleId); put("reason", reason)
            if (counted != null) put("counted", JSONArray(counted))
            if (mlBands != null) put("ml_bands", JSONObject(mlBands as Map<*, *>))
            put("policy_version", version)
        }
    }

    class LinkRef(val url: String, val allowlisted: Boolean)

    private fun drop(b: String) = when (b) { "high" -> "flag"; else -> "none" }

    fun decide(inputOk: Boolean, signals: List<SignalV2> = emptyList(), failed: List<String> = emptyList(),
               links: List<LinkRef> = emptyList()): Decision {
        if (!inputOk) return Decision("UNSUPPORTED_INPUT", 1, "unsupported_input", "Empty, too long or unreadable input.")
        if (signals.any { it.id == "url.feed_hit" })
            return Decision("HIGH_RISK", 2, "feed_hit", "A link is on the offline list of reported phishing sites.")
        val crit = signals.filter { it.severity == "critical" }.map { it.id }
        if (crit.isNotEmpty())
            return Decision("HIGH_RISK", 3, "critical_rule", "Critical warning sign: " + crit.toSortedSet().joinToString(", "))
        val allowed = links.filter { it.allowlisted }.map { it.url }.toSet()
        val allAllowed = links.isNotEmpty() && links.all { it.allowlisted }
        val bands = LinkedHashMap<String, String>()
        for (s in signals) {
            if (s.id != "ml.message" && s.id != "ml.url") continue
            var b = if (s.band in setOf("none", "flag", "high")) s.band!! else "none"
            if (s.id == "ml.url" && s.url in allowed) b = drop(b)
            if (s.id == "ml.message" && allAllowed) b = drop(b)
            bands[s.id + (if (!s.url.isNullOrEmpty()) "|" + s.url else "")] = b
        }
        val units = HashSet<String>()
        for (s in signals) if (s.severity == "medium") units.add(groupOf[s.id] ?: s.id)
        if (bands.values.any { it == "high" }) units.add("ml")
        val flagOnly = bands.values.any { it == "flag" }
        val counted = units.sorted()
        if (units.size >= 2) return Decision("HIGH_RISK", 5, "combined_signals", "Two or more independent warning signs.", counted, bands)
        if (units.size == 1 || flagOnly) return Decision("SUSPICIOUS", 5, "combined_signals",
            if (units.isNotEmpty()) "One warning sign." else "The wording or link resembles known scams (ML only).", counted, bands)
        if (failed.isNotEmpty()) return Decision("INCONCLUSIVE", 6, "detector_failure",
            "A check could not finish (" + failed.toSortedSet().joinToString(", ") + "), so YUGA cannot say nothing was found.", mlBands = bands)
        return Decision("SAFE_UNVERIFIED", 7, "nothing_found", "No threats found (not verified safe).", mlBands = bands)
    }
}
