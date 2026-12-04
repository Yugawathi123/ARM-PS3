package yuga.app

/**
 * Masks one-time codes and account / card numbers before a message is written to History (brief Phase 6).
 *
 * A "number" is a run of digits that may contain single spaces or hyphens ("4521 8890 1234 5678", "12-34-56").
 *  - phone numbers YUGA extracted as entities and amounts (Rs 2,499.00) are kept: they are the evidence a person
 *    needs to recognise the message again, and they are not secrets
 *  - 4-8 digits (OTPs, PINs, short codes)       -> every digit becomes '•'
 *  - 9+ digits (account, card, Aadhaar numbers) -> all but the last 4 digits become '•' (as banks show them)
 *  - 1-3 digits are kept (dates, times, small amounts)
 * Separators are kept, so the shape of the message stays readable.
 */
object Masker {
    private val number = Regex("\\p{Nd}(?:[ -]?\\p{Nd})*")
    const val DOT = '•'

    fun mask(text: String, phones: List<String> = emptyList(), amounts: List<String> = emptyList()): String {
        val keepPhones = phones.map { digits(it) }.filter { it.isNotEmpty() }.toSet()
        val keepAmounts = amounts.map { digits(it) }.filter { it.isNotEmpty() }.toSet()
        return number.replace(text) { m ->
            val d = digits(m.value)
            // "+91 98765 43210" is extracted as 919876543210; the text may show it with or without the country code
            val isPhone = keepPhones.any { p -> p == d || (d.length >= 10 && (p.endsWith(d) || d.endsWith(p))) }
            when {
                d.length < 4 -> m.value
                isPhone || d in keepAmounts -> m.value
                d.length <= 8 -> m.value.map { if (Character.isDigit(it)) DOT else it }.joinToString("")
                else -> {
                    var left = d.length - 4
                    m.value.map { c -> if (Character.isDigit(c) && left > 0) { left--; DOT } else c }.joinToString("")
                }
            }
        }
    }

    private fun digits(s: String) = s.filter { Character.isDigit(it) }
}
