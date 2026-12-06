package threat.v2.llm

import android.content.ComponentCallbacks2
import android.content.res.Configuration
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.pytorch.executorch.extension.llm.LlmCallback
import org.pytorch.executorch.extension.llm.LlmGenerationConfig
import org.pytorch.executorch.extension.llm.LlmModule
import java.util.Timer
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.schedule

/** What the UI shows: Llama's explanation if it passed the validator, else the template (status says which). */
data class LlmExplanation(val status: String, val text: Explanation, val error: String?, val elapsedMs: Long,
                          val completion: String?, val firstTokenMs: Long? = null,
                          val stats: List<String> = emptyList(),   // ExecuTorch onStats JSON, one per generate()
                          val statusIgnoringTime: String? = null)  // benchmark only: the validator without the time limit

/**
 * Llama 3.2 1B explanation on the phone (arch 4.4): jobs A (headline) + B (action picks) for HIGH_RISK / SUSPICIOUS.
 *
 * - Lazy: the 0.8 GB model is loaded on the first explain(), never at app start.
 * - Released on onTrimMemory(RUNNING_LOW and above, incl. UI_HIDDEN) and onLowMemory; loaded again when next needed.
 *   Register with context.registerComponentCallbacks(engine).
 * - Runs after the verdict, with the budget from llm_config.json (120 s: Phase 7 measured 54-77 s on a mid-range
 *   phone); past it the template stays. cancel() stops a running explanation (new check, back to Check screen).
 * - Guided JSON: the app writes the JSON structure, the model only writes the headline and the action ids.
 *   ExecuTorch 1.4.0's LlmModule offers generate / stop / resetContext, so this is two calls, each on the full
 *   prompt (same as ml/llm/llama_pte.py generate_two_call, which ml/llm/eval_llama.py --android-flow measures):
 *     1. chat prompt (ends with  {"headline": "This is very likely a scam  - the start is forced by verdict)
 *                                                               -> model finishes the headline until '"'
 *     2. chat prompt + headline + '", "reasons": [], "action_ids": ["'  -> model writes until ']'
 *   Reusing the KV cache between the calls (one prefill instead of two) is a Phase 6 on-device optimisation: the
 *   position handling after stop() has to be verified on a phone first.
 * - The model never sees the raw message: only the prompt built by ExplainV2 from verdict + signal cards.
 */
class LlmEngineV2(
    private val modelPath: String,
    private val tokenizerPath: String,
    private val x: ExplainV2,
    /** Wraps the model load. Loading Llama resets ExecuTorch's shared thread pool, which leaves other loaded .pte
     *  programs (the char-CNNs) pointing at freed threads: the app passes a lock + "reload the char-CNNs" here. */
    private val aroundLoad: (() -> Unit) -> Unit = { it() },
) : ComponentCallbacks2 {
    companion object {
        private const val SEQ_LEN = 1024                 // the .pte was exported with max_seq_len 1024
        private const val HEADLINE_STOP = "\"\n"
        private const val ACTIONS_STOP = "]\n"
        const val NO_REASONS = "\", \"reasons\": [], \"action_ids\": [\""

        /** Same text assembly as llama_pte.assemble (headline-only mode). */
        fun assemble(headline: String, actsInner: String) =
            "{\"headline\": \"" + headline + "\", \"reasons\": [], \"action_ids\": [\"" + actsInner + "]}"
    }

    private val lock = Mutex()
    @Volatile private var module: LlmModule? = null
    private val busy = AtomicBoolean(false)
    private val cancelRequested = AtomicBoolean(false)
    private val releasePending = AtomicBoolean(false)
    @Volatile var lastLoadMs = 0L
        private set
    @Volatile var loadError: String? = null
        private set
    @Volatile private var firstTokenAt = 0L               // wall clock of the first generated piece (benchmark)
    private val stats = java.util.Collections.synchronizedList(ArrayList<String>())

    val isLoaded get() = module != null

    private fun ensureLoaded(): LlmModule {
        module?.let { return it }
        val t0 = System.currentTimeMillis()
        val m = LlmModule(modelPath, tokenizerPath, 0f)
        aroundLoad { m.load() }                              // throws on failure in 1.4.0
        lastLoadMs = System.currentTimeMillis() - t0
        module = m
        return m
    }

    /** Stops the explanation that is running now, if any (the template stays). The model stays loaded. */
    fun cancel() {
        if (busy.get()) { cancelRequested.set(true); module?.stop() }
    }

    /** Frees the model's memory. Safe to call at any time: during a generation it stops it and frees afterwards. */
    fun release() {
        if (busy.get()) {
            releasePending.set(true)
            module?.stop()
            return
        }
        module?.let { m -> module = null; runCatching { m.close() } }
    }

    override fun onTrimMemory(level: Int) {
        @Suppress("DEPRECATION")
        if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_LOW) release()
    }

    @Deprecated("Deprecated in Java")
    override fun onLowMemory() = release()
    override fun onConfigurationChanged(newConfig: Configuration) {}

    /** Explanation for this evidence. Never throws: on any failure the template is returned with the reason. */
    /** [deadlineMs] is the app's budget from llm_config.json; only the phone benchmark passes a longer one. */
    suspend fun explain(ev: LlmEvidence, deadlineMs: Long = x.deadlineMs): LlmExplanation = withContext(Dispatchers.Default) {
        if (!x.llmApplicable(ev)) return@withContext LlmExplanation("template", x.template(ev), null, 0, null)
        lock.withLock {
            val t0 = System.currentTimeMillis()
            val deadlineAt = t0 + deadlineMs
            firstTokenAt = 0L
            stats.clear()
            cancelRequested.set(false)
            busy.set(true)
            try {
                val m = ensureLoaded()
                val prompt = x.chatPrompt(ev)
                val (tail, s1) = run(m, prompt, HEADLINE_STOP, deadlineAt)
                val headline = x.headlineStart(ev) + tail          // the prompt already ends with the forced start
                if (s1 == "cancelled" || cancelRequested.get())
                    return@withLock LlmExplanation("cancelled", x.template(ev), null, System.currentTimeMillis() - t0, null)
                val completion = if (s1 != "deadline") {        // same as generate_two_call: continue even after eos
                    val (acts, _) = run(m, prompt + ExplainV2.safeForPrompt(tail) + NO_REASONS, ACTIONS_STOP, deadlineAt)
                    assemble(headline, acts)
                } else assemble(headline, "")                  // deadline: invalid JSON -> validator -> template
                val elapsed = System.currentTimeMillis() - t0
                val v = x.validate(completion, ev, elapsed)
                LlmExplanation(v.status, v.text, v.error, elapsed, completion,
                    firstTokenAt.takeIf { it > 0 }?.minus(t0), stats.toList(),
                    if (deadlineMs != x.deadlineMs) x.validate(completion, ev, 0).status else null)
            } catch (t: Throwable) {
                loadError = if (module == null) t.toString() else loadError
                LlmExplanation("error", x.template(ev), t.toString(), System.currentTimeMillis() - t0, null,
                    firstTokenAt.takeIf { it > 0 }?.minus(t0), stats.toList())
            } finally {
                busy.set(false)
                if (releasePending.getAndSet(false)) release()
            }
        }
    }

    /** One generate() call: greedy, stops at the first char of `stopChars` or at the deadline.
     *  Returns (text before the stop char, why: stop_char | eos | deadline). */
    private fun run(m: LlmModule, prompt: String, stopChars: String, deadlineAt: Long): Pair<String, String> {
        val left = deadlineAt - System.currentTimeMillis()
        if (left <= 0) return "" to "deadline"
        if (cancelRequested.get()) return "" to "cancelled"
        val sb = StringBuilder()
        var cut = -1
        val cb = object : LlmCallback {
            override fun onResult(result: String) {
                if (firstTokenAt == 0L) firstTokenAt = System.currentTimeMillis()
                if (cut >= 0) return
                val from = sb.length
                sb.append(result)
                for (i in from until sb.length) if (sb[i] in stopChars) { cut = i; m.stop(); return }  // stop() is lock-free
            }
            override fun onStats(stats: String) { this@LlmEngineV2.stats.add(stats) }
        }
        val timedOut = AtomicBoolean(false)
        val timer = Timer(true).apply { schedule(left) { timedOut.set(true); m.stop() } }
        try {
            m.resetContext()                                    // full prompt every call: no state from earlier requests
            val cfg = LlmGenerationConfig.create().echo(false).temperature(0f).seqLen(SEQ_LEN)
                .numBos(0).numEos(0).build()                    // the prompt already starts with <|begin_of_text|>
            m.generate(prompt, cfg, cb)                         // blocks until EOS, seqLen or stop()
        } finally {
            timer.cancel()
        }
        return when {
            cancelRequested.get() -> sb.toString() to "cancelled"
            cut >= 0 -> sb.substring(0, cut) to "stop_char"
            timedOut.get() -> sb.toString() to "deadline"
            else -> sb.toString() to "eos"
        }
    }
}
