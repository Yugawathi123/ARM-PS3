package yuga.app.ui

import yuga.app.AppContainer
import yuga.app.HistoryItem
import yuga.app.ResultState

/**
 * What the screens draw. Screens take these plain values (not the engine), so every screen has a @Preview that
 * runs on sample data in Android Studio. All mapping is display-only: verdicts, signals and explanations come
 * unchanged from the engine, the policy and the explanation validator.
 */
enum class Verdict(val code: String, val label: String, val sub: String) {
    Safe("SAFE_UNVERIFIED", "Safe-looking", "No warning signs found. That is not a guarantee"),
    Suspicious("SUSPICIOUS", "Suspicious", "Warning signs found"),
    High("HIGH_RISK", "High risk", "Very likely a scam"),
    Inconclusive("INCONCLUSIVE", "Inconclusive", "A check could not finish"),
    Unsupported("UNSUPPORTED", "Can't check this", "Paste one message or one link (up to 4 KB of text)");

    /** Position on the gauge (0 safe, 1 suspicious, 2 high), null when there is no risk level to show. */
    val band: Int? get() = when (this) { Safe -> 0; Suspicious -> 1; High -> 2; else -> null }
    val isThreat get() = this == High || this == Suspicious

    companion object { fun of(code: String) = entries.firstOrNull { it.code == code } ?: Unsupported }
}

/** A highlighted range of the message (UTF-16 indexes into [UiResult.message]). */
data class Mark(val start: Int, val end: Int, val label: String, val fromRule: Boolean)

/** A link split for display. [swapped] are indexes in [domain] of letters that differ from the brand's real name. */
data class UrlParts(
    val scheme: String, val sub: String, val domain: String, val tld: String, val rest: String,
    val swapped: Set<Int> = emptySet(), val looksLike: String? = null, val tag: String,
) { val full get() = scheme + sub + domain + tld + rest }

enum class ActionKind { Info, Dial, Web, BlockedNumbers }
data class UiAction(val id: String, val title: String, val text: String, val kind: ActionKind, val target: String? = null)

enum class ExplainPhase { Template, Running, Validated, Fallback }

data class UiResult(
    val eventId: String,
    val verdict: Verdict,
    val headline: String,
    val reasons: List<String>,
    val message: String?,                 // null for a link check
    val marks: List<Mark>,
    val links: List<UrlParts>,
    val actions: List<UiAction>,
    val phase: ExplainPhase,
    val provenance: String,
    val details: List<String>,
)

data class HistoryEntry(val id: Long, val atMs: Long, val verdict: Verdict, val headline: String, val text: String,
                        val facts: List<String>)

fun HistoryItem.toEntry() = HistoryEntry(id, createdAtMs, Verdict.of(verdict), headline, maskedText, signals.map { it.second })

// ------------------------------------------------------------------------------------------------ mapping

private val ACTION_TITLES = mapOf(
    "dont_click" to "Don't click", "never_share_otp" to "Never share OTP", "delete_message" to "Delete it",
    "block_sender" to "Block sender", "open_official_app" to "Use the official app", "call_1930" to "Call 1930",
    "report_cybercrime" to "Report online", "report_chakshu" to "Report on Chakshu",
    "check_with_sender" to "Check with sender", "try_again" to "Try again later",
)

fun ResultState.toUi(c: AppContainer): UiResult {
    val v = Verdict.of(ev.verdict)
    val t = ev.text
    val n = t.codePointCount(0, t.length)
    fun u(cp: Int) = t.offsetByCodePoints(0, cp.coerceIn(0, n))

    val marks = ArrayList<Mark>()
    if (ev.inputType == "message") {
        ev.signals.forEach { s -> s.span?.let { marks += Mark(u(it[0]), u(it[1]), s.fact, true) } }
        ev.signals.flatMap { it.highlights ?: emptyList() }.forEach {
            marks += Mark(u(it.span[0]), u(it.span[1]), "The scam-wording model reacted most to these words", false)
        }
    }

    val links = runCatching { c.engine.rules.extractLinks(t) }.getOrDefault(emptyList()).map { l ->
        val i = l.info
        val tag = when { l.official -> "Official or well-known site"; else -> "Not a known site" }
        val lookalike = ev.signals.firstOrNull { it.url == l.raw && it.id == "url.brand_lookalike_domain" }
        val mixed = ev.signals.any { it.url == l.raw && it.id == "url.mixed_script_host" }
        splitUrl(i.scheme, i.host, i.etld1, i.suffix, i.path + (if (i.query.isNotEmpty()) "?" + i.query else ""),
            tag, lookalike?.brandId?.let { brandDomain(c, it) }, mixed)
    }

    val catalog = c.explain.actions
    val ids = LinkedHashSet(shown.actionIds)
    catalog.values.filter { ev.verdict in it.verdicts }.forEach { ids += it.id }      // the rest of the vetted catalog
    val brand = ev.signals.firstNotNullOfOrNull { it.brandId }?.let { brandDomain(c, it) }
    val actions = ids.mapNotNull { catalog[it] }.map { a ->
        val title = ACTION_TITLES[a.id] ?: a.prompt
        when {
            a.link?.startsWith("tel:") == true -> UiAction(a.id, title, a.text, ActionKind.Dial, a.link)
            a.link != null -> UiAction(a.id, title, a.text, ActionKind.Web, a.link)
            a.id == "block_sender" -> UiAction(a.id, title, a.text, ActionKind.BlockedNumbers)
            a.id == "open_official_app" && brand != null ->
                UiAction(a.id, "Open $brand", a.text + " The official site is $brand.", ActionKind.Web, "https://$brand")
            else -> UiAction(a.id, title, a.text, ActionKind.Info)
        }
    }

    val phase = when {
        llmRunning -> ExplainPhase.Running
        status == "validated" -> ExplainPhase.Validated
        status == "template" -> ExplainPhase.Template
        else -> ExplainPhase.Fallback
    }
    val provenance = when (phase) {
        ExplainPhase.Running -> "The warning is final. The on-device AI is writing a plainer headline; on slower " +
                "phones this takes about a minute."
        ExplainPhase.Validated -> "Written on this phone by Llama 3.2 and checked against the evidence" +
                (llmMs?.let { " · %.1f s".format(it / 1000.0) } ?: "")
        ExplainPhase.Template -> "Expose's fixed wording"
        ExplainPhase.Fallback -> if (status == "timeout") "Expose's fixed wording (the on-device AI took longer than 2 minutes)"
            else "Expose's fixed wording (the on-device AI's text did not pass the checks: $status)"
    }

    val details = ArrayList<String>()
    details += "Verdict ${ev.verdict}: policy row ${ev.policy.row} (${ev.policy.ruleId}), policy ${ev.policyVersion}"
    details += ev.policy.reason
    ev.signals.forEach { s ->
        details += "• ${s.id}: " + (s.severity ?: "ML ${s.band}, score ${s.calibratedScore}") + (s.url?.let { " [$it]" } ?: "")
    }
    ev.detectors.forEach { d -> details += "detector ${d.id}: ${d.status}" + (d.error?.let { " ($it)" } ?: "") + ", ${d.latencyMs} ms" }
    details += "Total check time ${ev.latencyMs} ms" + (llmMs?.let { "; explanation $it ms" } ?: "")
    details += "Explanation status: $status"
    runCatching { ev.bundleVersions.keys().forEach { k -> details += "$k: ${ev.bundleVersions.get(k)}" } }

    return UiResult(ev.eventId, v, shown.headline, shown.reasons.map { it.text }.ifEmpty { ev.signals.map { it.fact } },
        if (ev.inputType == "message") t else null, marks, links, actions, phase, provenance, details)
}

/** The brand's first official domain, from the shipped brand list (e.g. "paypal.com"). */
private fun brandDomain(c: AppContainer, brandId: String): String? = runCatching {
    val arr = c.assets.cfg.getJSONArray("brands")
    (0 until arr.length()).map { arr.getJSONObject(it) }.firstOrNull { it.getString("brand_id") == brandId }
        ?.getJSONArray("official")?.getString(0)
}.getOrNull()

/**
 * Splits a parsed link into subdomain | registered name | suffix | path. Letters are circled when the name has the
 * same length as the brand's real name and differs in a few places ("paypa1" vs "paypal"), or when a letter is
 * outside ASCII in a mixed-script name.
 */
fun splitUrl(scheme: String, host: String, etld1: String, suffix: String, rest: String, tag: String,
             brand: String?, mixedScript: Boolean = false): UrlParts {
    val sch = if (scheme.isNotEmpty()) "$scheme://" else ""
    if (etld1.isEmpty() || !host.endsWith(etld1) || suffix.isEmpty() || !etld1.endsWith(".$suffix"))
        return UrlParts(sch, "", host, "", rest, tag = tag)
    val sub = host.removeSuffix(etld1)
    val name = etld1.removeSuffix(".$suffix")
    val swapped = HashSet<Int>()
    val brandName = brand?.substringBefore('.')
    if (brandName != null && brandName.length == name.length) {
        name.indices.filter { name[it].lowercaseChar() != brandName[it] }.takeIf { it.size in 1..3 }?.let { swapped += it }
    }
    if (mixedScript) name.indices.filter { name[it].code > 127 }.forEach { swapped += it }
    return UrlParts(sch, sub, name, ".$suffix", rest, swapped, brand, tag)
}

// ------------------------------------------------------------------------------------------------ preview samples

object Samples {
    private const val MSG = "Dear customer, your SBI KYC has expired and your account will be blocked today. " +
            "Update now: http://sbi-kyc-update.top/verify"
    val high = UiResult(
        "preview-1", Verdict.High, "This looks like a fake bank KYC message asking you to open a link.",
        listOf("It says your account will be blocked unless you act now.", "The link is not SBI's website.",
            "The link uses a web address ending often used in scams (.top)."),
        MSG,
        listOf(Mark(MSG.indexOf("your account will be blocked"), MSG.indexOf("your account will be blocked") + 28,
            "Threat that your account will be blocked", true),
            Mark(MSG.indexOf("KYC has expired"), MSG.indexOf("KYC has expired") + 15,
                "The scam-wording model reacted most to these words", false)),
        listOf(UrlParts("http://", "", "sbi-kyc-update", ".top", "/verify", tag = "Not a known site")),
        listOf(UiAction("dont_click", "Don't click", "Don't open the link or reply to the message.", ActionKind.Info),
            UiAction("block_sender", "Block sender", "Block the sender in your messages app.", ActionKind.BlockedNumbers),
            UiAction("open_official_app", "Open sbi.co.in", "Check your account only in the official app.", ActionKind.Web, "https://sbi.co.in"),
            UiAction("call_1930", "Call 1930", "If you have lost money, call the cyber fraud helpline 1930 at once.", ActionKind.Dial, "tel:1930"),
            UiAction("report_cybercrime", "Report online", "Report it on cybercrime.gov.in.", ActionKind.Web, "https://cybercrime.gov.in")),
        ExplainPhase.Validated, "Written on this phone by Llama 3.2 and checked against the evidence · 71.3 s",
        listOf("Verdict HIGH_RISK: policy row 2 (two_units)", "• msg.account_threat: medium", "Total check time 15.8 ms"),
    )
    val lookalike = high.copy(
        eventId = "preview-2", verdict = Verdict.Suspicious, headline = "This link imitates PayPal's address.",
        message = null, marks = emptyList(), phase = ExplainPhase.Template, provenance = "Expose's fixed wording",
        links = listOf(splitUrl("https", "login.paypa1.com", "paypa1.com", "com", "/signin", "Not a known site", "paypal.com")),
    )
    val safe = high.copy(
        eventId = "preview-3", verdict = Verdict.Safe, headline = "No warning signs found in this message.",
        reasons = emptyList(), message = "Your OTP for login is 384920. Do not share it with anyone. -HDFC Bank",
        marks = emptyList(), links = emptyList(), phase = ExplainPhase.Template, provenance = "Expose's fixed wording",
        actions = listOf(UiAction("check_with_sender", "Check with sender", "If you are unsure, contact them directly.", ActionKind.Info)),
    )
    private val now = 1_765_100_000_000L
    val history = listOf(
        HistoryEntry(1, now, Verdict.High, "Fake KYC message with a link", "Dear customer, your SBI KYC has expired… http://sbi-kyc-update.top", listOf("Account threat")),
        HistoryEntry(2, now - 3_600_000, Verdict.Safe, "No warning signs found", "Your OTP for login is ••••. Do not share it.", emptyList()),
        HistoryEntry(3, now - 90_000_000, Verdict.Suspicious, "Asks you to pay a parcel fee", "Your parcel is on hold, pay Rs •• fee at…", listOf("Parcel fee")),
        HistoryEntry(4, now - 200_000_000, Verdict.Inconclusive, "A check could not finish", "https://bit.ly/3xYz", emptyList()),
    )
}
