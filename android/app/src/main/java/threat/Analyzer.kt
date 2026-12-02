package threat

/** Port of engine/analyze.py: text in, verdict and evidence out. Everything runs on the device. */
class Analyzer(
    private val urlModel: UrlModel,
    private val smsModel: SmsModel,
    private val whitelist: Whitelist,
    private val rules: Rules
) {
    companion object { const val MAX_LEN = 2000 }

    data class Analysis(
        val verdict: String, val score: Double, val reason: String, val inputType: String,
        val urls: List<String>, val signals: List<String>
    ) {
        fun evidence() = Evidence(verdict, inputType, signals, urls)
    }

    private fun hasBadChars(text: String) = text.codePoints().anyMatch {
        val t = Character.getType(it).toByte()
        t == Character.CONTROL || t == Character.SURROGATE || t == Character.PRIVATE_USE
    }

    fun analyze(raw: String): Analysis {
        val text = Normalizer.normalize(raw)
        if (text.isEmpty() || text.codePointCount(0, text.length) > MAX_LEN || hasBadChars(text))
            return Analysis("unsupported_input", 0.0, "Empty, too long or unreadable input.", "unsupported",
                emptyList(), emptyList())

        val urls = Normalizer.extractUrls(text).take(5)
        val inputType = Normalizer.classifyInput(text, urls)
        val wlUrls = urls.filter { whitelist.matches(it) }
        val openUrls = urls.filter { it !in wlUrls }

        val ruleSignals = ArrayList<String>()
        if (inputType == "sms") ruleSignals += rules.textRules(text, openUrls.isNotEmpty())
        for (u in openUrls) ruleSignals += rules.urlRules(u)
        val signals = ruleSignals.distinct()

        val smsProb = if (inputType == "sms") smsModel.probability(text) else null
        val urlProbs = LinkedHashMap<String, Double>()
        for (u in openUrls) {
            try { urlProbs[u] = urlModel.probability(u) } catch (e: IllegalArgumentException) { /* malformed link */ }
        }

        val d = Policy.decide(smsProb, urlProbs, signals, wlUrls, smsModel.threshold, urlModel.threshold)

        // same order as the Python detector_results: rules, sms, urls, whitelist
        val all = ArrayList<String>(signals)
        if (smsProb != null && smsProb >= smsModel.threshold) all.add("sms_model_flagged")
        for ((_, p) in urlProbs) if (p >= urlModel.threshold) all.add("url_model_flagged")
        for (u in wlUrls) all.add("whitelisted_domain")
        return Analysis(d.verdict, d.score, d.reason, inputType, urls, all)
    }
}