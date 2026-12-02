package threat

/** Mimics Python's urlparse() for the parts the detectors need. */
object UrlSplit {
    class Parts(val host: String, val port: String, val path: String, val query: String)

    private val usesParams = setOf("", "ftp", "hdl", "prospero", "http", "imap", "https", "shttp",
        "rtsp", "rtspu", "sip", "sips", "mms", "sftp", "tel")
    private val schemeChars = ('a'..'z').toSet() + ('A'..'Z').toSet() + ('0'..'9').toSet() + setOf('+', '-', '.')

    /** Throws IllegalArgumentException where Python's urlparse() raises ValueError (unbalanced brackets). */
    fun parse(input: String): Parts {
        var url = input.trimStart { it.code <= 0x20 }
        url = url.replace("\t", "").replace("\r", "").replace("\n", "")
        var scheme = ""
        val i = url.indexOf(':')
        if (i > 0 && url[0].code < 128 && url[0].isLetter() && url.substring(0, i).all { it in schemeChars }) {
            scheme = url.substring(0, i).lowercase()
            url = url.substring(i + 1)
        }
        var netloc = ""
        if (url.startsWith("//")) {
            var delim = url.length
            for (c in "/?#") { val w = url.indexOf(c, 2); if (w >= 0) delim = minOf(delim, w) }
            netloc = url.substring(2, delim)
            url = url.substring(delim)
            if (('[' in netloc && ']' !in netloc) || (']' in netloc && '[' !in netloc))
                throw IllegalArgumentException("Invalid IPv6 URL")
        }
        val h = url.indexOf('#'); if (h >= 0) url = url.substring(0, h)
        var query = ""
        val q = url.indexOf('?'); if (q >= 0) { query = url.substring(q + 1); url = url.substring(0, q) }
        if (scheme in usesParams && ';' in url) {
            val j = if ('/' in url) url.indexOf(';', url.lastIndexOf('/')) else url.indexOf(';')
            if (j >= 0) url = url.substring(0, j)
        }
        val hostinfo = netloc.substringAfterLast('@')
        val host: String
        val port: String
        if ('[' in hostinfo) {
            val bracketed = hostinfo.substringAfter('[')
            host = bracketed.substringBefore(']')
            port = if (']' in bracketed) bracketed.substringAfter(']').substringAfter(':', "") else ""
        } else {
            host = hostinfo.substringBefore(':')
            port = hostinfo.substringAfter(':', "")
        }
        return Parts(host.lowercase(), port, url, query)
    }
}