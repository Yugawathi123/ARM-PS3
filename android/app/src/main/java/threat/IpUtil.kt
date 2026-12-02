package threat

/** Same acceptance rules as Python's ipaddress.ip_address() for strings. */
object IpUtil {
    private val v4 = Regex("(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])")

    fun isIPv4(s: String) = v4.matches(s)

    private fun hextet(h: String) =
        h.isNotEmpty() && h.length <= 4 && h.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    fun isIPv6(s0: String): Boolean {
        var s = s0
        val pct = s.indexOf('%')
        if (pct >= 0) {
            val zone = s.substring(pct + 1)
            if (zone.isEmpty() || '%' in zone || '/' in zone) return false
            s = s.substring(0, pct)
        }
        val parts = s.split(":").toMutableList()
        if (parts.size < 3) return false
        if ('.' in parts.last()) {
            val v4s = parts.removeAt(parts.size - 1)
            if (!isIPv4(v4s)) return false
            val o = v4s.split(".").map { it.toInt() }
            parts.add(Integer.toHexString((o[0] shl 8) or o[1]))
            parts.add(Integer.toHexString((o[2] shl 8) or o[3]))
        }
        if (parts.size > 9) return false
        var skip = -1
        for (i in 1 until parts.size - 1) if (parts[i].isEmpty()) { if (skip >= 0) return false; skip = i }
        val hi: Int
        val lo: Int
        if (skip >= 0) {
            var h = skip
            var l = parts.size - skip - 1
            if (parts[0].isEmpty()) { h--; if (h != 0) return false }
            if (parts.last().isEmpty()) { l--; if (l != 0) return false }
            if (8 - (h + l) < 1) return false
            hi = h; lo = l
        } else {
            if (parts.size != 8) return false
            if (parts[0].isEmpty() || parts.last().isEmpty()) return false
            hi = parts.size; lo = 0
        }
        for (i in 0 until hi) if (!hextet(parts[i])) return false
        for (i in parts.size - lo until parts.size) if (!hextet(parts[i])) return false
        return true
    }

    fun isIp(host: String) = isIPv4(host) || isIPv6(host)
}