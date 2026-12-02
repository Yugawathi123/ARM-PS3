package threat

/** Port of engine/rules.py: deterministic scam and link rules. */
class Rules(private val psl: PublicSuffix) {

    companion object {
        val BRANDS: Map<String, Set<String>> = linkedMapOf(
            "paypal" to setOf("paypal.com"), "amazon" to setOf("amazon.com", "amazon.in", "amazon.co.uk"),
            "google" to setOf("google.com", "google.co.in"),
            "microsoft" to setOf("microsoft.com", "live.com", "office.com"),
            "apple" to setOf("apple.com", "icloud.com"), "netflix" to setOf("netflix.com"),
            "facebook" to setOf("facebook.com", "fb.com"), "instagram" to setOf("instagram.com"),
            "whatsapp" to setOf("whatsapp.com", "whatsapp.net"),
            "sbi" to setOf("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com"),
            "hdfcbank" to setOf("hdfcbank.com"), "icicibank" to setOf("icicibank.com"),
            "axisbank" to setOf("axisbank.com"), "paytm" to setOf("paytm.com"),
            "phonepe" to setOf("phonepe.com"), "flipkart" to setOf("flipkart.com"),
            "irctc" to setOf("irctc.co.in"), "chase" to setOf("chase.com"),
            "dhl" to setOf("dhl.com"), "fedex" to setOf("fedex.com"),
        )
        val SHORTENERS = setOf("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
            "shorturl.at", "tiny.cc", "ow.ly", "t.ly")
        private val SUSPICIOUS_TLDS = listOf(".xyz", ".top", ".club", ".work", ".click", ".gq", ".tk", ".ml", ".cf", ".ga")
        private val URL_KEYWORDS = listOf("login", "verify", "update", "secure", "account", "bank", "signin",
            "confirm", "password", "wallet", "payment", "suspend", "recover", "validate")
        val HARD_RULES = setOf(
            "rule_urgent_suspension_with_link", "rule_credential_request_with_link",
            "rule_authority_impersonation_arrest", "rule_advance_fee_prize",
            "rule_brand_impersonation", "rule_mixed_script_host")
        val CONFUSABLES = mapOf('0' to 'o', '1' to 'l', '3' to 'e', '4' to 'a', '5' to 's', '@' to 'a', '$' to 's')

        private fun rx(p: String) = PyRegex.compile(p)
        private val NEGATED = rx("\\b(do not|don't|dont|never|not)\\s+(share|disclose|give|reveal|tell)\\b[^.]*")
        private val URGENT = rx("urgent|immediately|immediate action|within \\d+ ?(hours?|hrs?|minutes?)|" +
                "today only|last warning|final notice|act now|\\btoday\\b")
        private val SUSPEND = rx("suspend|blocked|deactivat|disabled|closed|terminat|expire|freez|frozen|disconnect")
        private val CRED_REQUEST = rx("\\b(enter|share|send|provide|submit|reply with|confirm)\\b[^.]{0,40}" +
                "\\b(otp|password|passcode|cvv|pin|aadhaar|aadhar|card number)\\b")
        private val KYC_REQUEST = rx("\\b(update|complete|verify|renew)\\b[^.]{0,25}" +
                "\\b(kyc|pan|aadhaar|aadhar|bank account|account details)\\b")
        private val AUTH = rx("\\b(cbi|police|customs|narcotics|income tax|trai|enforcement directorate|cyber ?crime|ncb)\\b")
        private val AUTH_THREAT = rx("\\b(arrest|warrant|digital arrest|legal action|money laundering)\\b|" +
                "case (has been |is )?(registered|filed)")
        private val PRIZE = rx("\\b(won|winner|lottery|lucky draw|prize|jackpot|congratulations)\\b")
        private val FEE = rx("\\b(processing|registration|claim|clearance|delivery|customs) (fee|charge)s?\\b|" +
                "\\bpay (a |the )?(small )?(fee|charge|tax)\\b")
        private val TOKEN_SPLIT = Regex("[.\\-_]")
    }

    fun textRules(text: String, hasUnverifiedLink: Boolean): List<String> {
        val t = NEGATED.replace(text, " ")
        val s = ArrayList<String>()
        if (URGENT.containsMatchIn(t) && SUSPEND.containsMatchIn(t)) {
            s.add("rule_urgent_suspension_match")
            if (hasUnverifiedLink) s.add("rule_urgent_suspension_with_link")
        }
        if (CRED_REQUEST.containsMatchIn(t) || KYC_REQUEST.containsMatchIn(t)) {
            s.add("rule_credential_request_match")
            if (hasUnverifiedLink) s.add("rule_credential_request_with_link")
        }
        if (AUTH.containsMatchIn(t) && AUTH_THREAT.containsMatchIn(t)) s.add("rule_authority_impersonation_arrest")
        if (PRIZE.containsMatchIn(t) && FEE.containsMatchIn(t)) s.add("rule_advance_fee_prize")
        return s
    }

    /** (host without www., registered domain) or ("", "") for an unparseable URL. */
    fun hostAndRegistered(url: String): Pair<String, String> {
        var host = try {
            UrlSplit.parse(if ("://" in url) url else "http://$url").host
        } catch (e: IllegalArgumentException) {
            return "" to ""
        }
        if (host.startsWith("www.")) host = host.substring(4)
        val p = psl.extract(host)
        val reg = if (p.domain.isNotEmpty() && p.suffix.isNotEmpty()) p.domain + "." + p.suffix else ""
        return host to reg
    }

    private fun brandHit(host: String, reg: String): Boolean {
        val translated = host.map { CONFUSABLES[it] ?: it }.joinToString("")
        val tokens = translated.split(TOKEN_SPLIT).filter { it.isNotEmpty() }
        for ((brand, official) in BRANDS) {
            val hit = brand in tokens || (brand.length >= 6 && tokens.any { brand in it })
            if (hit && reg !in official) return true
        }
        return false
    }

    fun urlRules(url: String): List<String> {
        val (host, reg) = hostAndRegistered(url)
        val s = ArrayList<String>()
        if (host.isEmpty()) return s
        if (IpUtil.isIp(host)) s.add("rule_ip_host")
        val letters = host.codePoints().toArray().filter { PyText.isAlpha(it) }
        if (letters.any { it > 127 } && letters.any { it < 128 }) s.add("rule_mixed_script_host")
        if ("xn--" in host) s.add("rule_punycode_host")
        if (brandHit(host, reg)) s.add("rule_brand_impersonation")
        val lower = url.lowercase()
        if (SUSPICIOUS_TLDS.any { host.endsWith(it) } && URL_KEYWORDS.any { it in lower }) s.add("rule_suspicious_tld_with_keyword")
        if (reg in SHORTENERS) s.add("rule_url_shortener")
        return s
    }
}