package yuga.app

import android.os.Build
import android.os.Debug
import android.os.PowerManager
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Test
import org.junit.runner.RunWith
import org.pytorch.executorch.extension.llm.LlmCallback
import org.pytorch.executorch.extension.llm.LlmGenerationConfig
import org.pytorch.executorch.extension.llm.LlmModule
import threat.v2.llm.ExplainV2
import threat.v2.llm.LlmEngineV2
import java.io.File

/**
 * Phase 7 phone benchmark. Measures, never estimates. Run with scripts/phone_benchmark.sh, which keeps the screen on
 * (ColorOS freezes apps when the screen goes off), runs this class and pulls the JSON to
 * ml/eval/results/phone_benchmark.json. ml/eval/run_eval.py turns it into the benchmark table of docs/EVALUATION.md.
 *
 * Instrumentation args: llamaCases (default 5), llamaDeadlineMs (default 240000: long on purpose, to measure the
 * full time a phone needs; the app itself uses the 8 s budget of llm_config.json), skipLlama=true.
 */
@RunWith(AndroidJUnit4::class)
class BenchmarkTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val ctx = inst.targetContext
    private val args = InstrumentationRegistry.getArguments()
    private fun testAsset(n: String) = inst.context.assets.open(n).use { String(it.readBytes(), Charsets.UTF_8) }

    private fun procStatus(): JSONObject {
        val o = JSONObject()
        File("/proc/self/status").readLines().forEach { l ->
            val k = l.substringBefore(':')
            if (k in setOf("VmHWM", "VmRSS", "VmSwap")) o.put(k + "_mb", l.substringAfter(':').trim().removeSuffix(" kB").trim().toLong() / 1024.0)
        }
        val mi = Debug.MemoryInfo().also { Debug.getMemoryInfo(it) }
        o.put("pss_mb", mi.totalPss / 1024.0)
        return o
    }

    private fun stats(xs: List<Double>): JSONObject {
        val s = xs.sorted()
        fun q(p: Double) = if (s.isEmpty()) JSONObject.NULL else s[minOf(s.size - 1, Math.round(p * (s.size - 1)).toInt())]
        return JSONObject().put("n", s.size).put("median", q(0.5)).put("p95", q(0.95)).put("max", if (s.isEmpty()) JSONObject.NULL else s.last())
    }

    private fun device(): JSONObject {
        val mem = File("/proc/meminfo").readLines().associate { it.substringBefore(':') to it.substringAfter(':').trim() }
        val pm = ctx.getSystemService(PowerManager::class.java)
        return JSONObject().put("manufacturer", Build.MANUFACTURER).put("model", Build.MODEL)
            .put("soc", if (Build.VERSION.SDK_INT >= 31) Build.SOC_MODEL else JSONObject.NULL)
            .put("android", Build.VERSION.RELEASE).put("sdk", Build.VERSION.SDK_INT)
            .put("cpus", Runtime.getRuntime().availableProcessors())
            .put("mem_total", mem["MemTotal"]).put("mem_available_at_start", mem["MemAvailable"])
            .put("thermal_status_at_start", if (Build.VERSION.SDK_INT >= 29) pm.currentThermalStatus else JSONObject.NULL)
    }

    @Test fun benchmark() = runBlocking<Unit> {
        val out = JSONObject().put("schema", 1).put("measured_at_ms", System.currentTimeMillis()).put("device", device())
            .put("app", JSONObject().put("version", ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName)
                .put("debuggable", (ctx.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0))
        out.put("memory_at_start", procStatus())

        // ---- 1. verdict latency: cold (fresh container: assets + both .pte models load) then warm, on the golden inputs
        val t0 = System.nanoTime()
        val c = AppContainer(ctx)
        out.getJSONObject("app").put("assets_commit", c.manifest.optString("git_commit", "?"))
        val first = c.engine.analyze("Your KYC is pending, update now at http://sbi-kyc-update.in or your account is blocked")
        val coldMs = (System.nanoTime() - t0) / 1e6
        val g = JSONObject(testAsset("engine_v2_goldens.json")).getJSONArray("cases")
        val byType = HashMap<String, ArrayList<Double>>()
        for (i in 0 until g.length()) {
            val case = g.getJSONObject(i)
            val fails = case.getJSONArray("fail").let { f -> (0 until f.length()).map { f.getString(it) }.toSet() }
            if (fails.isNotEmpty()) continue                       // failure-injection cases are not real latency
            val s = System.nanoTime()
            val ev = c.engine.analyze(case.getString("input"), "test")
            byType.getOrPut(ev.inputType) { ArrayList() }.add((System.nanoTime() - s) / 1e6)
        }
        out.put("verdict", JSONObject().put("cold_first_ms", coldMs).put("cold_first_verdict", first.verdict)
            .put("warm_ms_by_input_type", JSONObject().apply { byType.forEach { (k, v) -> put(k, stats(v)) } })
            .put("warm_ms_all", stats(byType.values.flatten())))
        out.put("memory_after_verdicts", procStatus())
        Log.i("YUGA_BENCH", "verdict: ${out.getJSONObject("verdict")}")

        // ---- 2. Llama: load, then full explanations with a long deadline (first token, total, validator outcome)
        val llamaFile = c.llamaModel
        val tok = c.llamaTokenizer
        if (args.getString("skipLlama") == "true" || llamaFile == null || tok == null) {
            out.put("llama", JSONObject().put("skipped", if (llamaFile == null) "model not on phone" else "skipLlama"))
        } else {
            val n = args.getString("llamaCases")?.toInt() ?: 5
            val deadline = args.getString("llamaDeadlineMs")?.toLong() ?: 240_000L
            val fx = JSONObject(testAsset("llm_fixtures.json")).getJSONArray("prompt_cases")
            val cases = (0 until fx.length()).map { fx.getJSONObject(it) }.filter { it.getBoolean("llm_applicable") }.take(n)
            val llm = c.llm()!!                              // the app's own engine: same load lock + char-CNN reload
            val runs = JSONArray()
            for (o in cases) {
                val r = llm.explain(ExplainV2.evidenceFromJson(o.getJSONObject("ev")), deadline)
                runs.put(JSONObject().put("id", o.getString("id")).put("status", r.status)
                    .put("status_ignoring_time", r.statusIgnoringTime ?: JSONObject.NULL).put("error", r.error ?: JSONObject.NULL)
                    .put("total_ms", r.elapsedMs).put("first_token_ms", r.firstTokenMs ?: JSONObject.NULL)
                    .put("completion", r.completion ?: JSONObject.NULL).put("stats", JSONArray(r.stats)))
                Log.i("YUGA_BENCH", "llama ${o.getString("id")}: ${r.status} total ${r.elapsedMs} ms first token ${r.firstTokenMs} ms")
            }
            out.put("llama", JSONObject().put("pte", llamaFile.name).put("pte_bytes", llamaFile.length())
                .put("deadline_ms_used", deadline).put("app_deadline_ms", c.explain.deadlineMs)
                .put("load_ms_cold", llm.lastLoadMs).put("runs", runs))
            out.put("memory_after_llama", procStatus())

            // ---- 3. prompt-reading speed vs prompt length (same model; the explanation engine is closed first)
            llm.release()
            val m = LlmModule(llamaFile.absolutePath, tok.absolutePath, 0f).also { it.load() }
            val filler = " the bank asked for your account number and one time password"
            val scaling = JSONArray()
            for (words in listOf(4, 16, 48, 96)) {
                val prompt = "<|begin_of_text|>" + filler.repeat(words / 4 + 1)
                val st = ArrayList<String>()
                m.resetContext()
                // ExecuTorch 1.4.0 ignored maxNewTokens(8) here (it generated up to seqLen: ~1000 tokens in the
                // 2026-12-05 run), so seqLen is set just above the longest prompt (276 tokens) to cap the decode.
                val cfg = LlmGenerationConfig.create().echo(false).temperature(0f).seqLen(320).maxNewTokens(8)
                    .numBos(0).numEos(0).build()
                val s = System.currentTimeMillis()
                m.generate(prompt, cfg, object : LlmCallback {
                    override fun onResult(result: String) {}
                    override fun onStats(stats: String) { st.add(stats) }
                })
                scaling.put(JSONObject().put("wall_ms", System.currentTimeMillis() - s).put("stats", JSONArray(st)))
            }
            m.close()
            out.getJSONObject("llama").put("prefill_scaling", scaling)
        }
        out.put("memory_at_end", procStatus())
        if (Build.VERSION.SDK_INT >= 29) out.getJSONObject("device")
            .put("thermal_status_at_end", ctx.getSystemService(PowerManager::class.java).currentThermalStatus)

        val f = File(ctx.getExternalFilesDir(null), "benchmark/phone_benchmark.json").apply { parentFile?.mkdirs() }
        f.writeText(out.toString(1))
        Log.i("YUGA_BENCH", "wrote ${f.absolutePath}")
    }
}
