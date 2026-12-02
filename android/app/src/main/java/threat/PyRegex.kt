package threat

/**
 * Builds regexes that behave like Python's `re` (Unicode-aware \b \s \d \w, case-insensitive) on both
 * desktop Java and Android. Android's regex engine (ICU) does not accept the (?U) flag that desktop Java
 * uses for this, so the Python classes are spelled out explicitly instead.
 */
object PyRegex {
    private const val SPACE = "\\t\\n\\u000B\\f\\r\\u001C-\\u001F \\u0085\\u00A0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000"
    private const val WORD = "\\p{L}\\p{N}_"
    private const val BOUNDARY = "(?:(?<![$WORD])(?=[$WORD])|(?<=[$WORD])(?![$WORD]))"

    private fun translate(p: String): String {
        val sb = StringBuilder()
        var inClass = false
        var i = 0
        while (i < p.length) {
            val c = p[i]
            if (c == '\\' && i + 1 < p.length) {
                when (val n = p[i + 1]) {
                    'b' -> sb.append(if (inClass) "\\u0008" else BOUNDARY)
                    's' -> sb.append(if (inClass) SPACE else "[$SPACE]")
                    'd' -> sb.append("\\p{Nd}")
                    'w' -> sb.append(if (inClass) WORD else "[$WORD]")
                    else -> sb.append(c).append(n)
                }
                i += 2
                continue
            }
            if (c == '[' && !inClass) inClass = true
            else if (c == ']' && inClass) inClass = false
            sb.append(c)
            i++
        }
        return sb.toString()
    }

    /** Case-insensitive, with Python's \b \s \d \w meaning. */
    fun compile(pattern: String): Regex = Regex("(?iu)" + translate(pattern))
}