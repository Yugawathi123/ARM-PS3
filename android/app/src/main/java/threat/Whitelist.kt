package threat

/** Port of engine/whitelist.py. Load android-assets/whitelist_domains.txt (exported from the Python engine). */
class Whitelist(lines: List<String>, private val rules: Rules) {
    private val domains: Set<String> = lines.map { it.trim() }.filter { it.isNotEmpty() }.toHashSet()
    private val safeSuffixes = listOf(".gov.in", ".nic.in", ".ac.in", ".edu.in")

    /** Exact host match, so evil.github.io or paypa1.com are never whitelisted by a related domain. */
    fun matches(url: String): Boolean {
        val (host, _) = rules.hostAndRegistered(url)
        return host.isNotEmpty() && (host in domains || safeSuffixes.any { host.endsWith(it) })
    }
}