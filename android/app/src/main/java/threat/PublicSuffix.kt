package threat

import java.net.IDN

/** Public Suffix List matching, equivalent to tldextract (public suffixes only, no private domains). */
class PublicSuffix(lines: List<String>) {
    private val rules: Set<String> = lines.map { it.trim() }.filter { it.isNotEmpty() }.toHashSet()

    data class Parts(val subdomain: List<String>, val domain: String, val suffix: String)

    private fun decode(label: String): String =
        if (label.startsWith("xn--")) try { IDN.toUnicode(label) } catch (e: Exception) { label } else label

    private val ipv4 = Regex(
        "^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$"
    )

    fun extract(hostIn: String): Parts {
        var host = hostIn.let { if (it.startsWith("[")) it else it.substringBefore(':') }
            .lowercase()
            .replace('\u3002', '.').replace('\uff0e', '.').replace('\uff61', '.')
        if (ipv4.matches(host)) return Parts(emptyList(), host, "")
        host = host.trimEnd('.')
        val labels = host.split(".")
        val n = labels.size
        val dec = labels.map { decode(it) }
        var suffixLen = 0
        for (k in n downTo 1) {
            val suf = dec.subList(n - k, n).joinToString(".")
            if (("!" + suf) in rules) { suffixLen = k - 1; break }
            if (suf in rules) { suffixLen = k; break }
            if (k >= 2 && ("*." + dec.subList(n - k + 1, n).joinToString(".")) in rules) { suffixLen = k; break }
        }
        return when {
            suffixLen == 0 -> Parts(labels.subList(0, n - 1), labels[n - 1], "")
            suffixLen >= n -> Parts(emptyList(), "", labels.joinToString("."))
            else -> Parts(
                labels.subList(0, n - suffixLen - 1),
                labels[n - suffixLen - 1],
                labels.subList(n - suffixLen, n).joinToString(".")
            )
        }
    }
}