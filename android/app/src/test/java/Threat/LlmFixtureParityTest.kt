package threat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test
import threat.v2.llm.ExplainV2
import threat.v2.llm.Explanation
import threat.v2.llm.LlmEngineV2
import threat.v2.llm.Reason
import java.io.File

/** Phase 5 parity: the Kotlin explanation layer builds the same Llama prompts and makes the same validator decisions
 *  as core/explain_v2.py, on every fixture from ml/llm/export_llm_assets.py (golden bundles, hand-written validator
 *  cases, and every real Llama answer from the Phase 5 evaluation). */
class LlmFixtureParityTest {
    private val dir = File("../android-assets")
    private val x = ExplainV2(File(dir, "llm_config.json").readText(Charsets.UTF_8))
    private val fx = JSONObject(File(dir, "llm_fixtures.json").readText(Charsets.UTF_8))

    private fun JSONArray.strs() = (0 until length()).map { getString(it) }
    private fun expl(o: JSONObject) = Explanation(o.getString("headline"),
        o.getJSONArray("reasons").let { a -> (0 until a.length()).map { a.getJSONObject(it) }
            .map { Reason(it.getString("signal_id"), it.getString("text")) } },
        o.getJSONArray("action_ids").strs())

    @Test fun promptsMatchPython() {
        assertEquals(fx.getString("static_prefix"), x.staticPrefix)
        val cases = fx.getJSONArray("prompt_cases")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            val ev = ExplainV2.evidenceFromJson(c.getJSONObject("ev"))
            assertEquals(id, c.getString("user_prompt"), x.userPrompt(ev))
            assertEquals(id, c.getString("chat_prompt"), x.chatPrompt(ev))
            assertEquals(id, c.getJSONArray("reason_ids").strs(), x.reasonIds(ev))
            assertEquals(id, c.getJSONArray("reason_ids_llm").strs(), x.reasonIds(ev, on = true))
            assertEquals(id, c.getBoolean("llm_applicable"), x.llmApplicable(ev))
            assertEquals(id, expl(c.getJSONObject("template")), x.template(ev))
            assertEquals(id, c.getString("headline_start"), x.headlineStart(ev))
        }
        assert(cases.length() > 200) { "too few prompt cases: ${cases.length()}" }
    }

    @Test fun validatorMatchesPython() {
        val cases = fx.getJSONArray("validator_cases")
        val statuses = HashMap<String, Int>()
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val name = "${c.getString("name")} (llm_reasons=${c.getBoolean("llm_reasons")})"
            val ev = ExplainV2.evidenceFromJson(c.getJSONObject("ev"))
            val v = x.validate(c.getString("completion"), ev, on = c.getBoolean("llm_reasons"))
            assertEquals(name, c.getString("status"), v.status)
            assertEquals(name, expl(c.getJSONObject("text")), v.text)
            statuses.merge(v.status, 1, Int::plus)
        }
        // every rejection reason is exercised
        for (s in listOf("validated", "rejected_json", "rejected_length", "rejected_ids", "rejected_entities", "rejected_ungrounded", "rejected_wording"))
            assert((statuses[s] ?: 0) > 0) { "no fixture for $s: $statuses" }
    }

    @Test fun guidedAssemblyIsValidJsonShape() {
        val s = LlmEngineV2.assemble("This is very likely a scam.", "dont_click\", \"call_1930\"")
        assertEquals("{\"headline\": \"This is very likely a scam.\", \"reasons\": [], \"action_ids\": [\"dont_click\", \"call_1930\"]}", s)
    }
}
