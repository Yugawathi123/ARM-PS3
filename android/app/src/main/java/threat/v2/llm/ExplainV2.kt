package threat.v2.llm

import org.json.JSONArray
import org.json.JSONObject
import threat.v2.PyRx
import threat.v2.PyText
import java.util.Locale
import java.util.regex.Pattern

/** One signal card input (from Evidence v2): id, one-line fact, and severity (rules) or band (ML). */
data class Signal(val id: String?, val fact: String?, val severity: String? = null, val band: String? = null)

data class LlmEvidence(val verdict: String, val signals: List<Signal>)

data class Reason(val signalId: String, val text: String)

data class Explanation(val headline: String, val reasons: List<Reason>, val actionIds: List<String>)

data class Action(val id: String, val prompt: String, val text: String, val link: String?, val verdicts: List<String>)

/** status: validated | timeout | rejected_json | rejected_length | rejected_ids | rejected_entities |
 *  rejected_ungrounded | rejected_wording */
data class Validation(val status: String, val text: Explanation, val error: String?)

/**
 * Kotlin port of core/explain_v2.py: signal cards, the Llama prompt, the template explanation and the validator.
 * All constants, texts, the action catalog and the validator's regexes come from llm_config.json (exported by
 * ml/llm/export_llm_assets.py), so there is one copy of each. LlmFixtureParityTest checks the same prompts and the
 * same validator decisions as Python on every fixture.
 */
class ExplainV2(json: String) {
    private val c = JSONObject(json)
    val promptVersion: String = c.getString("prompt_version")
    val deadlineMs: Long = c.getLong("deadline_ms")
    val llmReasons: Boolean = c.getBoolean("llm_reasons")
    val assistantPrefix: String = c.getString("assistant_prefix")

    private val systemPrompt = c.getString("system_prompt")
    private val examples = c.getJSONArray("examples").objs().map { it.getString("user") to it.getString("assistant") }
    private val verdictLine = c.getJSONObject("verdict_line").strMap()
    private val templateHeadline = c.getJSONObject("template_headline").strMap()
    private val unsupportedHeadline = c.getString("unsupported_headline")
    private val headlineStarts = c.getJSONObject("headline_start").strMap()
    private val severityOrder = c.getJSONObject("severity_order").let { o -> o.keys().asSequence().associateWith { o.getInt(it) } }
    private val maxCards = c.getInt("max_cards")
    private val limits = c.getJSONObject("limits").let { o -> o.keys().asSequence().associateWith { o.getInt(it) } }
    private val llmVerdicts = c.getJSONArray("llm_verdicts").strs().toSet()
    private val cat = c.getJSONObject("catalog")
    val catalogVersion: String = cat.getString("version")
    val actions: Map<String, Action> = cat.getJSONArray("actions").objs().associate { a ->
        a.getString("id") to Action(a.getString("id"), a.getString("prompt"), a.getString("text"),
            if (a.isNull("link")) null else a.optString("link"), a.getJSONArray("verdicts").strs())
    }
    private val offer = cat.getJSONObject("offer").listMap()
    private val defaults = cat.getJSONObject("defaults").listMap()

    // Python str regexes are Unicode-aware (\b, \d, re.I). PyRx.translate spells those classes out explicitly,
    // because Android's regex engine (ICU) rejects Pattern.UNICODE_CHARACTER_CLASS, which desktop Java accepts.
    private val rx = c.getJSONObject("regex")
    private val ci = Pattern.CASE_INSENSITIVE or Pattern.UNICODE_CASE
    private fun py(key: String, flags: Int) = Pattern.compile(PyRx.translate(rx.getString(key)), flags)
    private val reNum = py("number", 0)
    private val reDomain = py("domain", 0)
    private val reSafe = py("claims_safe", ci)
    private val reScam = py("claims_scam", ci)
    private val reCertainSafe = py("claims_certain_safe", ci)
    private val reTopic = py("topic", ci)
    private val brands: List<Pair<String, Pattern>> = c.getJSONArray("brand_words").strs().map { b ->
        b to Pattern.compile("(?<![a-z0-9])" + Pattern.quote(b) + "(?![a-z0-9])")
    }

    // ------------------------------------------------------------------------------------------------ prompt
    fun allowedActions(verdict: String): List<Action> =
        (offer[verdict] ?: emptyList()).mapNotNull { actions[it] }.filter { verdict in it.verdicts }

    /** Signal cards (id, fact), strongest first, one per id; only for HIGH_RISK and SUSPICIOUS (see Python). */
    fun cards(ev: LlmEvidence): List<Pair<String, String>> {
        if (ev.verdict != "HIGH_RISK" && ev.verdict != "SUSPICIOUS") return emptyList()
        val sigs = ev.signals.filter { !it.id.isNullOrEmpty() && !it.fact.isNullOrEmpty() }
            .sortedBy { severityOrder[(it.severity?.ifEmpty { null } ?: it.band)] ?: 9 }      // stable, like Python
        val seen = HashSet<String>()
        val out = ArrayList<Pair<String, String>>()
        for (s in sigs) if (seen.add(s.id!!)) out.add(s.id to oneLine(s.fact!!))
        return out.take(maxCards)
    }

    fun userPrompt(ev: LlmEvidence): String {
        val lines = mutableListOf("VERDICT: ${verdictLine.getValue(ev.verdict)}", "SIGNALS:")
        val cs = cards(ev)
        if (cs.isEmpty()) lines.add("(none)") else cs.forEach { (i, f) -> lines.add("- $i: $f") }
        lines.add("ACTIONS:")
        allowedActions(ev.verdict).forEach { lines.add("- ${it.id}: ${it.prompt}") }
        return lines.joinToString("\n")
    }

    private fun turn(role: String, text: String) = "<|start_header_id|>$role<|end_header_id|>\n\n$text<|eot_id|>"

    val staticPrefix: String by lazy {
        val b = StringBuilder("<|begin_of_text|>").append(turn("system", systemPrompt))
        for ((u, a) in examples) b.append(turn("user", u)).append(turn("assistant", a))
        b.toString()
    }

    /** The runner writes the start of the headline from the verdict; the model only finishes the sentence. */
    fun headlineStart(ev: LlmEvidence): String = headlineStarts[ev.verdict] ?: ""

    fun chatPrompt(ev: LlmEvidence): String =
        staticPrefix + turn("user", userPrompt(ev)) + "<|start_header_id|>assistant<|end_header_id|>\n\n" +
            assistantPrefix + headlineStart(ev)

    fun reasonIds(ev: LlmEvidence, on: Boolean = llmReasons): List<String> =
        if (on) cards(ev).map { it.first }.take(limits.getValue("reasons")) else emptyList()

    fun llmApplicable(ev: LlmEvidence) = ev.verdict in llmVerdicts

    fun template(ev: LlmEvidence): Explanation {
        val h = templateHeadline[ev.verdict] ?: return Explanation(unsupportedHeadline, emptyList(), emptyList())
        return Explanation(h, cards(ev).take(limits.getValue("reasons")).map { Reason(it.first, it.second) },
            defaults[ev.verdict] ?: emptyList())
    }

    // --------------------------------------------------------------------------------------------- validator
    fun validate(completion: String, ev: LlmEvidence, elapsedMs: Long = 0, on: Boolean = llmReasons): Validation {
        val tmpl = template(ev)
        fun reject(status: String, err: String) = Validation(status, tmpl, err)

        if (elapsedMs > deadlineMs) return reject("timeout", "$elapsedMs ms > $deadlineMs ms")
        val obj = try { PyJson.parse(pyStrip(completion)) } catch (e: PyJson.Error) {
            return reject("rejected_json", "not valid JSON (${e.message})")
        }
        repairReasons(obj)
        if (obj !is Map<*, *> || obj.keys != setOf("headline", "reasons", "action_ids"))
            return reject("rejected_json", "wrong keys")
        val h = obj["headline"]
        val rsRaw = obj["reasons"]
        val actsRaw = obj["action_ids"]
        if (h !is String || rsRaw !is List<*> || actsRaw !is List<*> ||
            !rsRaw.all { it is Map<*, *> && it.keys == setOf("signal_id", "text") && it["signal_id"] is String && it["text"] is String } ||
            !actsRaw.all { it is String })
            return reject("rejected_json", "wrong value types")
        val rs = rsRaw.map { r -> (r as Map<*, *>).let { Reason(it["signal_id"] as String, it["text"] as String) } }
        val acts = actsRaw.map { it as String }

        // length (Python len() counts code points)
        val texts = listOf(h) + rs.map { it.text }
        if (pyStrip(h).isEmpty() || cpLen(h) > limits.getValue("headline") || rs.size > limits.getValue("reasons") ||
            acts.size !in 1..limits.getValue("actions") ||
            rs.any { pyStrip(it.text).isEmpty() || cpLen(it.text) > limits.getValue("reason") } ||
            texts.sumOf { cpLen(it) } > limits.getValue("total"))
            return reject("rejected_length", "length or count out of limits")

        // ids
        val cardIds = cards(ev).map { it.first }
        val sids = rs.map { it.signalId }
        if (sids.any { it !in cardIds } || sids.toSet().size != sids.size)
            return reject("rejected_ids", "signal ids $sids not all in $cardIds (or repeated)")
        if (on && cardIds.isNotEmpty() && rs.isEmpty()) return reject("rejected_ids", "no reason given although signals exist")
        if (!on && rs.isNotEmpty()) return reject("rejected_ids", "reasons must be empty when Llama does not write them")
        val allowed = allowedActions(ev.verdict).map { it.id }.toSet()
        if (acts.any { it !in allowed } || acts.toSet().size != acts.size)
            return reject("rejected_ids", "action ids $acts not all allowed for ${ev.verdict} (or repeated)")

        // entities: everything concrete must come from what the model was shown
        val corpus = userPrompt(ev)
        for (t in texts) entityError(t, corpus)?.let { return reject("rejected_entities", it) }
        // grounding: topic words (OTP, KYC, loan...) must be in the signal facts
        val facts = cards(ev).joinToString("\n") { it.second }
        val have = HashSet<String>().also { h -> reTopic.matcher(facts).let { m -> while (m.find()) h.add(m.group(1).lowercase(Locale.ROOT)) } }
        for (t in texts) reTopic.matcher(t).let { m ->
            while (m.find()) if (m.group(1).lowercase(Locale.ROOT) !in have)
                return reject("rejected_ungrounded", "topic '${m.group()}' is not in the signal facts")
        }
        // wording
        for (t in texts) wordingError(ev.verdict, t)?.let { return reject("rejected_wording", it) }
        return Validation("validated", Explanation(pyStrip(h), if (on) rs else tmpl.reasons, acts), null)
    }

    /** The one lossless repair (see Python parse_completion): {"<signal_id>": "<text>"} -> {signal_id, text}. */
    @Suppress("UNCHECKED_CAST")
    private fun repairReasons(obj: Any) {
        if (obj !is MutableMap<*, *>) return
        val rs = obj["reasons"] as? MutableList<Any?> ?: return
        for (k in rs.indices) {
            val r = rs[k] as? Map<*, *> ?: continue
            if (r.size == 1 && "signal_id" !in r && "text" !in r) {
                val (key, v) = r.entries.first()
                if (v is String) rs[k] = linkedMapOf("signal_id" to key, "text" to v)
            }
        }
    }

    private fun normNum(s: String) = s.replace(",", "").trimEnd('.')

    private fun entityError(text: String, corpus: String): String? {
        val low = text.lowercase(Locale.ROOT)
        val cl = corpus.lowercase(Locale.ROOT)
        val cnum = normNum(cl)
        reNum.matcher(low).let { m -> while (m.find()) if (normNum(m.group()) !in cnum) return "number '${m.group()}' is not in the input" }
        reDomain.matcher(low).let { m -> while (m.find()) if (m.group() !in cl) return "domain '${m.group()}' is not in the input" }
        for ((b, p) in brands) if (p.matcher(low).find() && b !in cl) return "brand '$b' is not in the input"
        return null
    }

    private fun wordingError(verdict: String, text: String): String? {
        val ps = when (verdict) {
            "HIGH_RISK", "SUSPICIOUS" -> listOf(reSafe)
            "SAFE_UNVERIFIED" -> listOf(reScam, reCertainSafe)
            else -> listOf(reSafe, reScam, reCertainSafe)
        }
        for (p in ps) p.matcher(text).let { if (it.find()) return "contradicts $verdict: '${it.group()}'" }
        return null
    }

    companion object {
        /** Python " ".join(s.split()) plus the chat-marker guard of explain_v2._one_line. */
        fun oneLine(s: String): String {
            val words = ArrayList<String>()
            val b = StringBuilder()
            var i = 0
            while (i < s.length) {
                val cp = s.codePointAt(i)
                if (PyText.isSpace(cp)) { if (b.isNotEmpty()) { words.add(b.toString()); b.setLength(0) } }
                else b.appendCodePoint(cp)
                i += Character.charCount(cp)
            }
            if (b.isNotEmpty()) words.add(b.toString())
            return safeForPrompt(words.joinToString(" "))
        }

        fun safeForPrompt(s: String) = s.replace("<|", "< |").replace("|>", "| >")

        /** Python str.strip() (Unicode whitespace). */
        fun pyStrip(s: String): String {
            var a = 0
            var z = s.length
            while (a < z && PyText.isSpace(s.codePointAt(a))) a += Character.charCount(s.codePointAt(a))
            while (z > a && PyText.isSpace(s.codePointBefore(z))) z -= Character.charCount(s.codePointBefore(z))
            return s.substring(a, z)
        }

        fun cpLen(s: String) = s.codePointCount(0, s.length)

        fun evidenceFromJson(o: JSONObject): LlmEvidence {
            val sigs = o.optJSONArray("signals")?.let { a ->
                (0 until a.length()).mapNotNull { a.optJSONObject(it) }.map { s ->
                    fun g(k: String) = if (s.has(k) && !s.isNull(k)) s.get(k).toString() else null
                    Signal(g("id"), g("fact"), g("severity"), g("band"))
                }
            } ?: emptyList()
            return LlmEvidence(o.getJSONObject("policy").getString("verdict"), sigs)
        }

        private fun JSONArray.objs() = (0 until length()).map { getJSONObject(it) }
        private fun JSONArray.strs() = (0 until length()).map { getString(it) }
        private fun JSONObject.strMap() = keys().asSequence().associateWith { getString(it) }
        private fun JSONObject.listMap() = keys().asSequence().associateWith { getJSONArray(it).strs() }
    }
}
