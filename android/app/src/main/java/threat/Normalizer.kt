package threat

/** Port of engine/normalizer.py (without phone extraction, which does not affect the verdict). */
object Normalizer {
    private val zeroWidth = setOf('\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad')
    private val urlRe = PyRegex.compile("\\b(?:https?://|www\\.)[^\\s<>\"']+")
    private val bareRe = PyRegex.compile(
        "\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\." +
                "(?:com|net|org|in|co|io|top|xyz|club|click|info|biz|online|site|live|app|me|tk|ml|gq|ly|gl|is|cc)" +
                "(?:/[^\\s<>\"']*)?(?![a-z0-9-])")
    private const val TRAIL = ".,;:!?)\"'"

    fun normalize(raw: String): String {
        val nfkc = java.text.Normalizer.normalize(raw, java.text.Normalizer.Form.NFKC)
        val cps = nfkc.filter { it !in zeroWidth }.codePoints().toArray()
        val sb = StringBuilder()
        var i = 0
        while (i < cps.size) {
            if (PyText.isSpace(cps[i])) {
                while (i < cps.size && PyText.isSpace(cps[i])) i++
                sb.append(' ')
            } else { sb.appendCodePoint(cps[i]); i++ }
        }
        return sb.toString().trim(' ')
    }

    fun extractUrls(text: String): List<String> {
        val found = ArrayList<String>()
        urlRe.findAll(text).forEach { found.add(it.value.trimEnd { c -> c in TRAIL }) }
        val rest = urlRe.replace(text, " ")
        bareRe.findAll(rest).forEach { found.add(it.value.trimEnd { c -> c in TRAIL }) }
        return found.distinct()
    }

    fun classifyInput(text: String, urls: List<String>) =
        if (' ' !in text && urls.size == 1) "url" else "sms"
}