package threat

import kotlin.math.ln

/** Port of extract_features() from training/url/train_model.py. Same keys, same values. */
class UrlFeatures(private val psl: PublicSuffix) {

    private val keywords = listOf("login", "verify", "update", "secure", "account", "bank", "signin",
        "confirm", "password", "wallet", "payment", "suspend", "recover", "validate")
    private val suspiciousTlds = listOf(".xyz", ".top", ".club", ".work", ".click", ".gq", ".tk", ".ml")
    private fun cps(s: String): IntArray = s.codePoints().toArray()
    private fun count(s: String, ch: Char) = s.count { it == ch }

    fun extract(urlIn: String): Map<String, Double> {
        val raw = urlIn.trim()
        val p = UrlSplit.parse(if ("://" in raw) raw else "http://$raw")
        var host = p.host
        if (host.startsWith("www.")) host = host.substring(4)
        val path = p.path.trimEnd('/')
        val query = p.query
        val canon = host + path + (if (query.isNotEmpty()) "?$query" else "")
        val canonL = canon.lowercase()
        val canonCp = cps(canon)

        val isIp = if (IpUtil.isIp(host)) 1.0 else 0.0

        val ext = psl.extract(host)
        val subLabels = ext.subdomain.joinToString(".").split(".").filter { it.isNotEmpty() }
        val domainLabel = if (ext.domain.isNotEmpty()) ext.domain else host
        val dl = cps(domainLabel)
        val entropy = if (dl.isEmpty()) 0.0 else {
            val counts = dl.toList().groupingBy { it }.eachCount()
            -counts.values.sumOf { c -> val pr = c.toDouble() / dl.size; pr * (ln(pr) / ln(2.0)) }
        }
        val digits = canonCp.count { Character.isDigit(it) }
        val f = LinkedHashMap<String, Double>()
        f["url_length"] = canonCp.size.toDouble()
        f["host_length"] = cps(host).size.toDouble()
        f["path_length"] = cps(path).size.toDouble()
        f["query_length"] = cps(query).size.toDouble()
        f["dot_count"] = count(host, '.').toDouble()
        f["hyphen_count"] = count(canon, '-').toDouble()
        f["host_hyphen_count"] = count(host, '-').toDouble()
        f["at_count"] = count(canon, '@').toDouble()
        f["question_count"] = count(canon, '?').toDouble()
        f["equal_count"] = count(canon, '=').toDouble()
        f["digit_count"] = digits.toDouble()
        f["digit_ratio"] = digits.toDouble() / maxOf(canonCp.size, 1)
        f["special_count"] = canonCp.count { !Character.isLetterOrDigit(it) }.toDouble()
        f["subdomain_count"] = subLabels.size.toDouble()
        f["ip_address"] = isIp
        f["host_entropy"] = entropy
        f["has_punycode"] = if ("xn--" in host) 1.0 else 0.0
        f["has_non_ascii"] = if (host.any { it.code > 127 }) 1.0 else 0.0
        f["has_double_slash_path"] = if ("//" in path) 1.0 else 0.0
        f["has_port"] = if (p.port.isNotEmpty()) 1.0 else 0.0
        f["suspicious_tld"] = if (suspiciousTlds.any { host.endsWith(it) }) 1.0 else 0.0
        for (w in keywords) f["keyword_$w"] = if (w in canonL) 1.0 else 0.0
        return f
    }
}