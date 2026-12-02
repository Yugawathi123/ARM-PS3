package threat

object ExplainerLlm {
    /** Set this from your measured speed on the phone. The screen shows the template text meanwhile. */
    const val DEADLINE_MS = 12_000L

    /** status: "llama", "template_only", "timeout", "rejected: <why>" or "error: <msg>" */
    data class Explanation(val text: String, val status: String, val millis: Long)

    suspend fun explain(ev: Evidence, llm: LlmEngine?): Explanation {
        val template = Explainer.templateExplanation(ev)
        if (ev.verdict == "unsupported_input" || llm == null || !llm.ready)
            return Explanation(template, "template_only", 0)
        val t0 = System.nanoTime()
        val r = llm.generate(Explainer.chatWrap(Explainer.buildPrompt(ev)), DEADLINE_MS)
        val ms = (System.nanoTime() - t0) / 1_000_000
        return when (r) {
            is GenResult.Ok -> {
                val (ok, why) = Explainer.validate(r.text, ev)
                if (ok) Explanation(r.text, "llama", ms) else Explanation(template, "rejected: $why", ms)
            }
            is GenResult.Timeout -> Explanation(template, "timeout", ms)
            is GenResult.Error -> Explanation(template, "error: ${r.msg}", ms)
        }
    }
}