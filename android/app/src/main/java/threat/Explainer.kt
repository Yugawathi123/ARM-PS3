package threat

data class Evidence(
    val verdict: String,          // "high_risk", "suspicious", ...
    val inputType: String,        // "sms" or "url"
    val signals: List<String>,
    val urls: List<String>
)

/** Template explanation, Llama prompt and output validator. No ExecuTorch dependency, so it runs anywhere. */
object Explainer {
    private val PHRASES = mapOf(
        "rule_urgent_suspension_match" to "pressures you to act urgently by threatening to suspend or block an account",
        "rule_urgent_suspension_with_link" to "pressures you to act urgently by threatening to suspend or block an account and points you to a link",
        "rule_credential_request_match" to "asks for sensitive details such as an OTP, password or KYC information",
        "rule_credential_request_with_link" to "asks for sensitive details such as an OTP, password or KYC information through a link",
        "rule_authority_impersonation_arrest" to "claims to come from the police or a government agency and threatens arrest",
        "rule_advance_fee_prize" to "promises a prize but asks you to pay a fee first",
        "rule_brand_impersonation" to "uses a web address that imitates a well-known brand",
        "rule_mixed_script_host" to "uses a web address that mixes different alphabets to imitate another site",
        "rule_punycode_host" to "uses a web address with disguised characters",
        "rule_ip_host" to "links to a raw IP address instead of a normal website name",
        "rule_suspicious_tld_with_keyword" to "uses an unusual web address ending together with login or verification words",
        "rule_url_shortener" to "uses a shortened link that hides the real destination",
        "sms_model_flagged" to "has wording that matches known scam messages",
        "url_model_flagged" to "has a web address that looks like known phishing links",
        "whitelisted_domain" to "links to a well-known website",
    )

    private val ACTIONS = mapOf(
        "high_risk" to "Do not click any link or reply. Do not share OTPs, passwords or card details. If it mentions your bank, contact them through their official app or number.",
        "suspicious" to "Be careful. Do not click the link or share personal details until you have verified the sender through an official channel.",
        "inconclusive" to "The signals conflict, so check the sender through an official app or website before taking any action.",
        "safe_unverified" to "Nothing suspicious was found, but this is not a guarantee. Stay careful with links and requests for personal details.",
        "unsupported_input" to "This input could not be analyzed. Paste the message text or a link.",
    )

    val LABELS = mapOf(
        "high_risk" to "High risk", "suspicious" to "Suspicious", "inconclusive" to "Inconclusive",
        "safe_unverified" to "Safe-looking but unverified", "unsupported_input" to "Unsupported input",
    )

    private val BRANDS = Rules.BRANDS.keys

    fun reasons(ev: Evidence) = ev.signals.distinct().mapNotNull { PHRASES[it] }.distinct()

    fun templateExplanation(ev: Evidence): String {
        val rs = reasons(ev).filter { it != PHRASES["whitelisted_domain"] }
        if ((ev.verdict == "high_risk" || ev.verdict == "suspicious") && rs.isNotEmpty()) {
            val shown = rs.take(3)
            val joined = if (shown.size == 1) shown[0]
            else shown.dropLast(1).joinToString(", ") + " and " + shown.last()
            val lead = if (ev.verdict == "high_risk") "Flagged as high risk" else "Flagged as suspicious"
            return "$lead because it $joined. ${ACTIONS[ev.verdict]}"
        }
        return ACTIONS.getValue(ev.verdict)
    }

    fun buildPrompt(ev: Evidence): String {
        val lines = reasons(ev).joinToString("\n") { "- $it" }.ifEmpty { "- (no specific signals)" }
        return "You are a security assistant explaining a message analysis result to a non-expert.\n" +
                "The authoritative verdict is: ${LABELS.getValue(ev.verdict).uppercase()}.\n" +
                "Detected evidence:\n$lines\n\n" +
                "Write exactly 2 short sentences in plain language. Do NOT change the verdict. " +
                "Do NOT mention anything that is not listed above."
    }

    /** Llama 3 instruct format. The runner adds the BOS token itself, so it is not included here. */
    /** Llama 3 instruct format. Starts with <|begin_of_text|> in the text, like the official LlamaDemo. */
    fun chatWrap(prompt: String) =
        "<|begin_of_text|><|start_header_id|>user<|end_header_id|>\n\n$prompt<|eot_id|>" +
                "<|start_header_id|>assistant<|end_header_id|>\n\n"

    private val BAD_FOR_RISKY = Regex(
        "\\b(safe|legitimate|genuine|trustworthy|harmless)\\b|nothing to worry|no risk",
        RegexOption.IGNORE_CASE
    )
    private val BAD_FOR_SAFE = Regex(
        "guarantee|100 ?%|completely safe|definitely safe|\\bscam\\b|\\bphishing\\b|high risk|dangerous",
        RegexOption.IGNORE_CASE
    )
    private val URL_IN_TEXT = Regex(
        "(?:https?://)?(?:[a-z0-9-]+\\.)+[a-z]{2,}",
        RegexOption.IGNORE_CASE
    )
    fun validate(text: String, ev: Evidence): Pair<Boolean, String> {
        if (text.isEmpty() || text.codePointCount(0, text.length) > 500 || text.count { it == '.' } > 5) return false to "bad_length"
        if ((ev.verdict == "high_risk" || ev.verdict == "suspicious") && BAD_FOR_RISKY.containsMatchIn(text))
            return false to "verdict_contradiction"
        if (ev.verdict == "safe_unverified" && BAD_FOR_SAFE.containsMatchIn(text))
            return false to "overclaim_for_safe_verdict"
        val urls = ev.urls.joinToString(" ").lowercase()
        for (m in URL_IN_TEXT.findAll(text)) {
            if (m.value.lowercase().trimEnd('.') !in urls) return false to "unknown_url_in_output"
        }
        val hay = urls.map { Rules.CONFUSABLES[it] ?: it }.joinToString("")
        val lower = text.lowercase()
        for (b in BRANDS) if (b in lower && b !in hay) return false to "unknown_brand_in_output"
        return true to "ok"
    }
}