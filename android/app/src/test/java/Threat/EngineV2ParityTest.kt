package threat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import threat.v2.Bloom
import threat.v2.CharModelV2
import threat.v2.CharScorer
import threat.v2.EngineAssets
import threat.v2.EngineV2
import threat.v2.EvidenceV2
import threat.v2.RawScore
import threat.v2.UrlInfo
import threat.v2.UrlNorm
import threat.v2.llm.ExplainV2
import java.io.File
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Phase 6 parity: the Kotlin v2 engine (threat/v2) against core/engine.py, on the fixtures written by
 * ml/eval/export_engine_v2_assets.py:
 *  - every UrlInfo field for ~5000 URLs, skeleton and OSA distance
 *  - the full evidence (input type, entities, every signal with its fact and span, word highlights, policy row,
 *    template explanation, detector statuses, input HMAC) for every golden case, the message test split and
 *    3000 test URLs, plus injected detector failures.
 * The char-CNNs are replayed from Python's outputs (ExecuTorch has no desktop JVM build); the .pte numbers are
 * compared on the phone by the instrumentation test PteParityTest.
 */
class EngineV2ParityTest {
    private val dir = File("../android-assets")
    private fun txt(n: String) = File(dir, n).readText(Charsets.UTF_8)
    private val assets = EngineAssets(txt("engine_v2.json"), txt("psl_v2.txt"), txt("allowlist_v2.txt"),
        txt("confusables_v2.tsv"), txt("scripts_v2.tsv"), Bloom(File(dir, "feed.bloom").readBytes()))

    @Test fun urlParseMatchesPython() {
        val g = JSONObject(txt("url_parse_goldens.json"))
        val n = UrlNorm(assets)
        val urls = g.getJSONArray("urls")
        val bad = ArrayList<String>()
        for (i in 0 until urls.length()) {
            val want = urls.getJSONObject(i)
            val got = n.parse(want.getString("raw"))
            val diff = urlDiff(want, got)
            if (diff != null) bad.add("${want.getString("raw")}: $diff")
        }
        val sk = g.getJSONArray("skeleton")
        for (i in 0 until sk.length()) sk.getJSONObject(i).let { assertEquals(it.getString("s"), it.getString("skeleton"), n.skeleton(it.getString("s"))) }
        val osa = g.getJSONArray("osa")
        for (i in 0 until osa.length()) osa.getJSONObject(i).let {
            assertEquals(it.toString(), it.getInt("d"), UrlNorm.osa(it.getString("a"), it.getString("b"), it.getInt("cap")))
        }
        if (bad.isNotEmpty()) fail("${bad.size}/${urls.length()} URLs differ:\n" + bad.take(25).joinToString("\n"))
        assert(urls.length() > 5000)
    }

    private fun urlDiff(w: JSONObject, g: UrlInfo): String? {
        val got = mapOf<String, Any?>("url" to g.url, "scheme" to g.scheme, "host" to g.host, "host_ascii" to g.hostAscii,
            "port" to g.port, "bad_port" to g.badPort, "userinfo" to g.userinfo, "path" to g.path, "query" to g.query,
            "etld1" to g.etld1, "suffix" to g.suffix, "label" to g.label, "subdomain" to g.subdomain, "is_ip" to g.isIp,
            "punycode" to g.punycode, "mixed_script" to g.mixedScript, "defanged" to g.defanged,
            "unwrapped_from" to g.unwrappedFrom.toList(), "canon" to g.canon, "valid" to g.valid)
        for ((k, v) in got) {
            val wv: Any? = when (val x = w.opt(k)) {
                JSONObject.NULL, null -> null
                is JSONArray -> (0 until x.length()).map { x.getString(it) }
                else -> x
            }
            if (wv != v) return "$k: python=$wv kotlin=$v"
        }
        return null
    }

    private fun replayModel(spec: String, table: JSONObject, ece: Double?) = CharModelV2(txt(spec), CharScorer { _, input ->
        val r = table.optJSONObject(input) ?: throw IllegalStateException("no Python replay for model input: $input")
        val a = r.getJSONArray("attr")
        RawScore(r.getDouble("logit").toFloat(), FloatArray(a.length()) { a.getDouble(it).toFloat() })
    }, ece)

    @Test fun engineMatchesPython() {
        val g = JSONObject(txt("engine_v2_goldens.json"))
        val replay = g.getJSONObject("replay")
        val ml = assets.cfg.getJSONObject("ml")
        fun ece(k: String) = ml.getJSONObject(k).let { if (it.isNull("ece")) null else it.getDouble("ece") }
        val mm = replayModel("message_v2.json", replay.getJSONObject("message"), ece("message"))
        val um = replayModel("url_v2.json", replay.getJSONObject("url"), ece("url"))
        val key = SecretKeySpec(g.getString("hmac_key_utf8").toByteArray(), "HmacSHA256")
        val engine = EngineV2(assets, { mm }, { um }, ExplainV2(txt("llm_config.json")),
            { Mac.getInstance("HmacSHA256").apply { init(key) } })
        val cases = g.getJSONArray("cases")
        val bad = ArrayList<String>()
        val verdicts = HashMap<String, Int>()
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val fails = c.getJSONArray("fail").let { f -> (0 until f.length()).map { f.getString(it) }.toSet() }
            val ev = engine.analyze(c.getString("input"), "test", fails)
            val want = c.getJSONObject("expect")
            val got = ev.toJson()
            val gotDet = JSONArray().apply { ev.detectors.forEach { put(JSONObject().put("id", it.id).put("status", it.status)) } }
            val gotPol = got.getJSONObject("policy")
            val d = diff("input_type", want.get("input_type"), got.get("input_type"))
                ?: diff("input_hmac", want.get("input_hmac_sha256"), got.get("input_hmac_sha256"))
                ?: diff("policy", want.getJSONObject("policy"), gotPol)
                ?: diff("signals", want.getJSONArray("signals"), got.getJSONArray("signals"))
                ?: diff("entities", want.getJSONObject("entities"), got.getJSONObject("entities"))
                ?: diff("detectors", want.getJSONArray("detectors"), gotDet)
                ?: diff("explanation", want.getJSONObject("explanation"), got.getJSONObject("explanation"))
            if (d != null) bad.add("${c.getString("id")}: $d\n    input: ${c.getString("input").take(160)}")
            verdicts.merge(ev.verdict, 1, Int::plus)
        }
        println("engine parity: ${cases.length() - bad.size}/${cases.length()} identical; verdicts $verdicts")
        if (bad.isNotEmpty()) fail("${bad.size}/${cases.length()} cases differ:\n" + bad.take(20).joinToString("\n"))
    }

    /** Deep JSON comparison. Scores and highlight weights (rounded to 4 decimals) may differ by one unit in the
     *  last place: the sigmoid runs in float32 on both sides but not with the same library. */
    private fun diff(path: String, w: Any?, g: Any?): String? {
        val wn = if (w == JSONObject.NULL) null else w
        val gn = if (g == JSONObject.NULL) null else g
        if (wn is JSONObject && gn is JSONObject) {
            val keys = wn.keys().asSequence().toSet() + gn.keys().asSequence().toSet()
            for (k in keys.sorted()) diff("$path.$k", wn.opt(k), gn.opt(k))?.let { return it }
            return null
        }
        if (wn is JSONArray && gn is JSONArray) {
            if (wn.length() != gn.length()) return "$path: length python=${wn.length()} kotlin=${gn.length()}  python=$wn  kotlin=$gn"
            for (i in 0 until wn.length()) diff("$path[$i]", wn.get(i), gn.get(i))?.let { return it }
            return null
        }
        if (wn is Number && gn is Number) {
            val tol = if (path.endsWith("calibrated_score") || path.endsWith("weight")) 1.5e-4 else 1e-9
            return if (Math.abs(wn.toDouble() - gn.toDouble()) <= tol) null else "$path: python=$wn kotlin=$gn"
        }
        return if (wn == gn) null else "$path: python=$wn kotlin=$gn"
    }

    @Test fun messageRuleExamples() {
        val n = UrlNorm(assets)
        val rules = threat.v2.RulesV2(assets, n, threat.v2.Brands(assets, n))
        val tests = assets.cfg.getJSONObject("message_rules").getJSONObject("tests")
        val bad = ArrayList<String>()
        var count = 0
        for (id in tests.keys()) {
            val t = tests.getJSONObject(id)
            for ((kind, want) in listOf("positive" to true, "negative" to false)) {
                val arr = t.optJSONArray(kind) ?: continue
                for (i in 0 until arr.length()) {
                    val msg = arr.getString(i)
                    val fired = rules.messageSignals(msg, null).any { it.id == id }
                    count++
                    if (fired != want) bad.add("$id $kind: $msg")
                }
            }
        }
        if (bad.isNotEmpty()) fail(bad.joinToString("\n"))
        assert(count > 80) { "only $count rule examples" }
    }

    @Test fun evidenceRoundTrip() {
        // explanationJson is what History stores; check it survives a round trip
        val e = EvidenceV2.explanationJson(threat.v2.llm.Explanation("h", emptyList(), listOf("a")))
        val back = JSONObject(e.toString())
        assertEquals("h", back.getString("headline"))
        assertEquals("a", back.getJSONArray("action_ids").getString(0))
    }
}
