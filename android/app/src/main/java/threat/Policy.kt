package threat

/** Port of engine/policy.py: the only place a verdict is decided. */
object Policy {
    private const val HIGH_SCORE = 0.80

    data class Decision(val verdict: String, val score: Double, val reason: String)

    fun decide(
        smsProb: Double?, urlProbs: Map<String, Double>, ruleSignals: List<String>,
        whitelistedUrls: List<String>, smsThreshold: Double, urlThreshold: Double
    ): Decision {
        val hard = ruleSignals.filter { it in Rules.HARD_RULES }
        val soft = ruleSignals.filter { it !in Rules.HARD_RULES }

        val flagged = ArrayList<String>()
        if (smsProb != null && smsProb >= smsThreshold) flagged.add("sms_model_flagged")
        if (urlProbs.values.any { it >= urlThreshold }) flagged.add("url_model_flagged")
        val top = (listOf(smsProb ?: 0.0) + urlProbs.values).max()

        // 1. a hard rule always wins, whatever the models say
        if (hard.isNotEmpty()) return Decision("high_risk", maxOf(0.95, top), "Hard rule matched: ${hard.joinToString(", ")}.")

        // 2. known-good link but the text itself looks flagged -> conflicting evidence
        if (whitelistedUrls.isNotEmpty() && flagged == listOf("sms_model_flagged") && soft.isEmpty())
            return Decision("inconclusive", top, "The link is a known site, but the message text looks suspicious.")

        // 3. model evidence, strengthened by soft rules
        if (flagged.isNotEmpty()) {
            return if (top >= HIGH_SCORE || soft.isNotEmpty())
                Decision("high_risk", top, "Detectors flagged it (${(flagged + soft).joinToString(", ")}).")
            else Decision("suspicious", top, "Detectors flagged it (${flagged.joinToString(", ")}).")
        }

        // 4. rules only
        if (soft.isNotEmpty())
            return Decision("suspicious", maxOf(top, 0.40), "Warning signs found: ${soft.joinToString(", ")}.")

        // 5. nothing found: never say "safe"
        return Decision("safe_unverified", top, "No known threat signals found. This is not a guarantee of safety.")
    }
}