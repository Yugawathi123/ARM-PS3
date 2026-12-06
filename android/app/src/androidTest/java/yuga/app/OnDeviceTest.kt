package yuga.app

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import threat.v2.llm.ExplainV2

/**
 * Phone-only checks (run: gradlew :app:connectedDebugAndroidTest, with the phone on USB debugging).
 * The JVM tests already prove Kotlin = Python for everything except the ExecuTorch runtime itself; these close the gap.
 * Results go to logcat with tag YUGA_TEST (and the Gradle report). Nothing here is a benchmark: Phase 7 measures.
 */
@RunWith(AndroidJUnit4::class)
class OnDeviceTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext
    private val testCtx = InstrumentationRegistry.getInstrumentation().context
    private val app get() = ctx.applicationContext as YugaApp
    private fun testAsset(n: String) = testCtx.assets.open(n).use { String(it.readBytes(), Charsets.UTF_8) }

    /** The .pte on the phone (XNNPACK, arm64) gives the same logits/attributions as PyTorch on the PC. */
    @Test fun pteMatchesPython() {
        for (model in listOf("message_v2", "url_v2")) {
            val g = JSONObject(testAsset("${model}_goldens.json"))
            val dir = java.io.File(ctx.filesDir, "models")
            val pte = dir.listFiles()?.firstOrNull { it.name.startsWith("$model-") }
                ?: run { app.container.engine.analyze("warm up https://example.com"); dir.listFiles()!!.first { it.name.startsWith("$model-") } }
            val scorer = PteScorer(pte.absolutePath)
            val cases = g.getJSONArray("cases")
            var maxLogit = 0.0
            var maxAttr = 0.0
            for (i in 0 until cases.length()) {
                val c = cases.getJSONObject(i)
                val ids = c.getJSONArray("ids").let { a -> LongArray(a.length()) { a.getLong(it) } }
                val r = scorer.run(ids, "")
                maxLogit = maxOf(maxLogit, Math.abs(r.logit - c.getDouble("logit")))
                val a = c.getJSONArray("attr")
                for (k in 0 until a.length()) maxAttr = maxOf(maxAttr, Math.abs(r.attr[k] - a.getDouble(k)))
            }
            Log.i("YUGA_TEST", "$model: ${cases.length()} cases, max |logit diff| $maxLogit, max |attr diff| $maxAttr")
            assertTrue("$model logit diff $maxLogit", maxLogit < 1e-3)
            assertTrue("$model attribution diff $maxAttr", maxAttr < 1e-3)
        }
    }

    /** The whole engine on the phone (real .pte models) gives the Python verdict on every golden case. */
    @Test fun engineVerdictsMatchPython() {
        val g = JSONObject(testAsset("engine_v2_goldens.json")).getJSONArray("cases")
        val e = app.container.engine
        var same = 0
        val diffs = ArrayList<String>()
        for (i in 0 until g.length()) {
            val c = g.getJSONObject(i)
            val fails = c.getJSONArray("fail").let { f -> (0 until f.length()).map { f.getString(it) }.toSet() }
            val want = c.getJSONObject("expect").getJSONObject("policy").getString("verdict")
            val got = e.analyze(c.getString("input"), "test", fails).verdict
            if (got == want) same++ else diffs.add("${c.getString("id")}: python $want, phone $got")
        }
        Log.i("YUGA_TEST", "engine on phone: $same/${g.length()} verdicts identical; ${diffs.take(20)}")
        assertEquals(diffs.joinToString("\n"), g.length(), same)
    }

    /** Regression (Phase 7 crash): a check after Llama has loaded must still work (Llama's load resets ExecuTorch's
     *  shared thread pool; the char-CNNs are reloaded after it). Skipped when Llama is not installed. */
    @Test fun checksStillWorkAfterLlamaLoads() = runBlocking<Unit> {
        val c = app.container
        val before = c.engine.analyze("Your SBI KYC is pending, update now at http://sbi-kyc-update.top/login").verdict
        val llm = c.llm()
        assumeTrue("Llama not installed", llm != null)
        llm!!.explain(ExplainV2.evidenceFromJson(JSONObject(testAsset("llm_fixtures.json")).getJSONArray("prompt_cases")
            .let { a -> (0 until a.length()).map { a.getJSONObject(it) }.first { it.getBoolean("llm_applicable") } }.getJSONObject("ev")))
        val after = c.engine.analyze("Your SBI KYC is pending, update now at http://sbi-kyc-update.top/login").verdict
        Log.i("YUGA_TEST", "check after Llama load: $before -> $after")
        assertEquals(before, after)
    }

    /** History is encrypted at rest and stores only masked text. */
    @Test fun historyIsEncryptedAndMasked() {
        val c = app.container
        val ev = c.engine.analyze("Your OTP is 482910. Share it with our agent to stop the block. A/c 123456781234")
        val id = c.history.save(ev, ev.template, "template")
        val item = c.history.list().first { it.id == id }
        assertFalse(item.maskedText.contains("482910"))
        assertFalse(item.maskedText.contains("12345678"))
        val raw = ctx.getDatabasePath("history.db").readBytes()
        assertFalse("database file has a plain SQLite header", String(raw, 0, 16, Charsets.ISO_8859_1).startsWith("SQLite format 3"))
        c.history.delete(id)
    }

    /** Llama on the phone: loads, explains warnings within the deadline, and the validator decides. Skipped (not
     *  failed) when the model has not been pushed. Logs load time and per-explanation time for the report. */
    @Test fun llamaExplainsOnDevice() = runBlocking {
        val c = app.container
        val llm = c.llm()
        assumeTrue("Llama not installed in ${c.llamaDir}", llm != null)
        val fx = JSONObject(testAsset("llm_fixtures.json")).getJSONArray("prompt_cases")
        val evs = (0 until fx.length()).map { fx.getJSONObject(it) }.filter { it.getBoolean("llm_applicable") }.take(5)
        val statuses = HashMap<String, Int>()
        for (o in evs) {
            val r = llm!!.explain(ExplainV2.evidenceFromJson(o.getJSONObject("ev")))
            statuses.merge(r.status, 1, Int::plus)
            Log.i("YUGA_TEST", "llama ${o.getString("id")}: ${r.status} in ${r.elapsedMs} ms (load ${llm.lastLoadMs} ms): ${r.completion}")
        }
        Log.i("YUGA_TEST", "llama statuses $statuses")
        assertTrue("Llama never produced an answer: $statuses", statuses.keys.any { it != "error" })
    }
}
