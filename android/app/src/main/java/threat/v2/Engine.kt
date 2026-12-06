package threat.v2

import org.json.JSONArray
import org.json.JSONObject
import threat.v2.llm.ExplainV2
import threat.v2.llm.Explanation
import threat.v2.llm.LlmEvidence
import threat.v2.llm.Signal
import java.math.BigDecimal
import java.math.RoundingMode
import java.util.UUID
import javax.crypto.Mac

/** Raw output of a char-CNN: logit and per-position attribution (only the non-padding positions). */
class RawScore(val logit: Float, val attr: FloatArray)

/** Runs a char-CNN on encoded ids. On the phone: ExecuTorch (.pte); in JVM tests: replayed Python outputs. */
fun interface CharScorer {
    fun run(ids: LongArray, input: String): RawScore
}

/** core/ml_detectors.CharModel: encoding, temperature, bands. */
class CharModelV2(specJson: String, private val scorer: CharScorer, val ece: Double?) {
    val spec = JSONObject(specJson)
    val encoder = CharEncoder.fromSpecJson(specJson)
    val name: String = spec.getString("name")
    val version: String = spec.getString("version")
    private val t = spec.getDouble("temperature").toFloat()
    private val thrFlag = spec.getJSONObject("thresholds").getDouble("flag")
    private val thrHigh = spec.getJSONObject("thresholds").getDouble("high")
    val digitRunCap = spec.optInt("digit_run_cap", 0)

    class Result(val score: Double, val band: String, val attribution: FloatArray)

    fun score(text: String): Result {
        val ids = encoder.encode(text)
        val raw = scorer.run(ids, text)
        val x = raw.logit / t                                   // float32, as torch does
        val p = (1.0f / (1.0f + Math.exp(-x.toDouble()).toFloat())).toDouble()
        val band = if (p >= thrHigh) "high" else if (p >= thrFlag) "flag" else "none"
        val n = ids.count { it != 0L }
        return Result(p, band, if (raw.attr.size > n) raw.attr.copyOf(n) else raw.attr)
    }
}

/** Schema v2 evidence (the fields the app and the parity test use). */
class EvidenceV2(
    val eventId: String,
    val createdAtMs: Long,
    val source: String,
    val inputHmac: String,
    val text: String,                       // normalised input (never stored: History keeps a masked copy)
    val inputType: String,
    val links: List<LinkInfo>,
    val entities: EntitiesV2.Entities?,
    val signals: List<SignalV2>,
    val detectors: List<Detector>,
    val policy: PolicyV2.Decision,
    val policyVersion: String,
    val template: Explanation,
    val latencyMs: Double,
    val bundleVersions: JSONObject,
) {
    class LinkInfo(val url: String, val canonical: String, val etld1: String, val allowlisted: Boolean, val official: Boolean)
    class Detector(val id: String, val status: String, val error: String?, val latencyMs: Double)

    val verdict get() = policy.verdict
    fun llmEvidence() = LlmEvidence(verdict, signals.map { Signal(it.id, it.fact, it.severity, it.band) })

    fun toJson(): JSONObject = JSONObject().apply {
        put("schema_version", "2.0.0"); put("event_id", eventId); put("created_at_ms", createdAtMs)
        put("source", JSONObject().put("type", source)); put("input_hmac_sha256", inputHmac)
        put("bundle_versions", bundleVersions); put("input_type", inputType)
        put("entities", entitiesJson())
        put("signals", JSONArray().apply { signals.forEach { put(it.toJson()) } })
        put("detectors", JSONArray().apply {
            detectors.forEach { d -> put(JSONObject().put("id", d.id).put("status", d.status).put("latency_ms", d.latencyMs)
                .apply { if (d.error != null) put("error", d.error) }) }
        })
        put("policy", policy.toJson(policyVersion))
        put("explanation", JSONObject().put("status", "template").put("text", explanationJson(template)))
        put("latency_ms", JSONObject().put("total", latencyMs))
    }

    fun entitiesJson(): JSONObject {
        if (entities == null) return JSONObject()
        return JSONObject().apply {
            put("urls", JSONArray().apply {
                links.forEach { l -> put(JSONObject().put("url", l.url).put("canonical", l.canonical).put("etld1", l.etld1)
                    .put("allowlisted", l.allowlisted).put("official", l.official)) }
            })
            put("phones", JSONArray(entities.phones)); put("upi_ids", JSONArray(entities.upiIds))
            put("emails", JSONArray(entities.emails)); put("amounts", JSONArray(entities.amounts))
        }
    }

    companion object {
        fun explanationJson(e: Explanation) = JSONObject().put("headline", e.headline)
            .put("reasons", JSONArray().apply { e.reasons.forEach { put(JSONObject().put("signal_id", it.signalId).put("text", it.text)) } })
            .put("action_ids", JSONArray(e.actionIds))
    }
}

/**
 * core/engine.py Engine v2: input -> detectors -> policy -> evidence. Every detector runs in a guard: an exception
 * (or a model that failed to load) records the detector as "error", its signals are absent, and the policy can at
 * most say INCONCLUSIVE because of it - a broken detector never makes a message look safe or risky.
 */
class EngineV2(
    private val a: EngineAssets,
    private val messageModel: () -> CharModelV2,
    private val urlModel: () -> CharModelV2,
    private val explain: ExplainV2,
    private val hmac: () -> Mac,
) {
    private val norm = UrlNorm(a)
    private val brands = Brands(a, norm)
    val rules = RulesV2(a, norm, brands)
    private val entities = EntitiesV2(a)
    private val policy = PolicyV2(a)
    private val maxBytes = a.cfg.getInt("max_utf8_bytes")
    private val mlCfg = a.cfg.getJSONObject("ml")
    val bundleVersions: JSONObject = a.cfg.getJSONObject("bundle_versions")

    private inline fun <T> guard(name: String, fail: Set<String>, dets: MutableList<EvidenceV2.Detector>, fn: () -> T): T? {
        val t0 = System.nanoTime()
        return try {
            if (name in fail) throw RuntimeException("injected failure (test)")
            val out = fn()
            dets.add(EvidenceV2.Detector(name, "ok", null, ms(t0)))
            out
        } catch (e: Throwable) {
            dets.add(EvidenceV2.Detector(name, "error", "${e.javaClass.simpleName}: ${e.message}".take(200), ms(t0)))
            null
        }
    }

    private fun ms(t0: Long) = Math.round((System.nanoTime() - t0) / 1e4) / 100.0

    fun analyze(raw0: String?, source: String = "paste", fail: Set<String> = emptySet()): EvidenceV2 {
        val t0 = System.nanoTime()
        val text = TextNorm.normalize(TextNorm.repairC1(raw0 ?: ""))
        val mac = hmac().doFinal(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
        val ok = text.isNotEmpty() && text.toByteArray(Charsets.UTF_8).size <= maxBytes && !TextNorm.badChars(text)
        fun ev(inputType: String, links: List<EvidenceV2.LinkInfo>, ents: EntitiesV2.Entities?, sigs: List<SignalV2>,
               dets: List<EvidenceV2.Detector>, pol: PolicyV2.Decision) =
            EvidenceV2(UUID.randomUUID().toString(), System.currentTimeMillis(), source, mac, text, inputType, links, ents,
                sigs, dets, pol, policy.version, explain.template(LlmEvidence(pol.verdict, sigs.map { Signal(it.id, it.fact, it.severity, it.band) })),
                ms(t0), bundleVersions)
        if (!ok) return ev("unsupported", emptyList(), null, emptyList(), emptyList(), policy.decide(false))

        val dets = ArrayList<EvidenceV2.Detector>()
        val sigs = ArrayList<SignalV2>()
        val failed = ArrayList<String>()
        val links = guard("link_extraction", fail, dets) { rules.extractLinks(text).take(rules.maxLinks) }
            ?: emptyList<Link>().also { failed.add("link_extraction") }
        val inputType = if (' ' !in text && links.size == 1) "url" else "message"
        val linkInfo = links.map { EvidenceV2.LinkInfo(it.raw, it.info.canon, it.info.etld1, norm.isAllowlisted(it.info), it.official) }

        if (inputType == "message") {
            val s = guard("rules", fail, dets) { rules.messageSignals(text, links) }
            if (s == null) failed.add("rules") else sigs.addAll(s)
            val m = guard("message_model", fail, dets) { messageMl(text) }
            if (m == null) failed.add("message_model") else m.signal?.let { sigs.add(it) }
        }
        for (l in links) {
            val s = guard("url_checks", fail, dets) { rules.urlSignals(l.info, a.feed) }
            if (s == null) failed.add("url_checks") else sigs.addAll(s)
            val u = guard("url_model", fail, dets) { urlMl(l) }
            if (u == null) failed.add("url_model") else u.signal?.let { sigs.add(it) }
        }
        val pol = policy.decide(true, sigs, failed, linkInfo.map { PolicyV2.LinkRef(it.url, it.allowlisted) })
        return ev(inputType, linkInfo, entities.extract(text), sigs, dets, pol)
    }

    private class Opt(val signal: SignalV2?)

    private fun messageMl(text: String): Opt {
        val m = messageModel()
        val r = m.score(rules.deob.run(text).clean)    // the model reads the de-disguised text; highlights the original
        if (r.band == "none") return Opt(null)
        return Opt(SignalV2("ml.message", m.name, mlCfg.getJSONObject("message").getString("fact"),
            modelVersion = m.version, calibratedScore = round4(r.score), calibrationEce = m.ece, band = r.band,
            highlights = wordHighlights(text, r.attribution, m.encoder.maxLen, m.digitRunCap)))
    }

    private fun urlMl(l: Link): Opt {
        val m = urlModel()
        val r = m.score(if (l.info.valid) l.info.canon else l.raw)
        if (r.band == "none") return Opt(null)
        val target = l.info.etld1.ifEmpty { l.raw }
        return Opt(SignalV2("ml.url", m.name, mlCfg.getJSONObject("url").getString("fact").replace("{target}", target),
            modelVersion = m.version, calibratedScore = round4(r.score), calibrationEce = m.ece, band = r.band, url = l.raw))
    }

    companion object {
        /** Python round(x, 4) on a double (exact binary value, half-even). */
        fun round4(x: Double) = BigDecimal(x).setScale(4, RoundingMode.HALF_EVEN).toDouble()

        /** engine.word_highlights: words with the largest positive attribution (code point spans). */
        fun wordHighlights(text: String, attribution: FloatArray, maxLen: Int, cap: Int, top: Int = 3): List<Highlight> {
            val cps = text.codePoints().toArray()
            val offs = ArrayList<Int>()
            var run = 0
            for (i in cps.indices) {
                if (cps[i] in 0x30..0x39) { run++; if (cap > 0 && run > cap) continue } else run = 0
                offs.add(i)
                if (offs.size == maxLen) break
            }
            val perChar = DoubleArray(cps.size)
            for (pos in 0 until minOf(attribution.size, offs.size)) perChar[offs[pos]] += attribution[pos].toDouble()
            class W(val s: Int, val e: Int, val w: Double)
            val words = ArrayList<W>()
            var start = -1
            for (i in 0..cps.size) {
                val sp = i == cps.size || PyText.isSpace(cps[i])
                if (!sp && start < 0) start = i
                else if (sp && start >= 0) {
                    var sum = 0.0
                    for (k in start until i) sum += perChar[k]
                    words.add(W(start, i, sum)); start = -1
                }
            }
            return words.filter { it.w > 0 }.sortedBy { -it.w }.take(top)
                .map { Highlight(String(cps, it.s, it.e - it.s), listOf(it.s, it.e), round4(it.w)) }
        }
    }
}
