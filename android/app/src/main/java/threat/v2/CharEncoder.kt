package threat.v2

import org.json.JSONObject

/**
 * Kotlin side of the char-CNN preprocessing spec (ml/common/charcnn.py `encode`, ml/preprocessing/CHAR_ENCODING.md).
 * Must give exactly the ids Python gives: checked by CharEncoderParityTest against artifacts/parity goldens.
 *
 * For each Unicode code point (not UTF-16 unit): ASCII digits -> '0' if mapDigits; a run of ASCII digits keeps
 * only its first digitRunCap digits; id = 2 + index in vocab, or 1 (UNK); first maxLen ids; pad with 0.
 */
class CharEncoder(
    val maxLen: Int,
    private val mapDigits: Boolean,
    private val digitRunCap: Int,
    vocab: IntArray,
) {
    private val index = HashMap<Int, Int>(vocab.size * 2).apply { vocab.forEachIndexed { i, cp -> put(cp, i) } }

    fun encode(text: String): LongArray {
        val ids = LongArray(maxLen)
        var n = 0
        var run = 0
        var i = 0
        while (i < text.length && n < maxLen) {
            var cp = text.codePointAt(i)
            i += Character.charCount(cp)
            if (cp in 0x30..0x39) {
                run++
                if (digitRunCap > 0 && run > digitRunCap) continue
                if (mapDigits) cp = 0x30
            } else {
                run = 0
            }
            ids[n++] = index[cp]?.let { (it + 2).toLong() } ?: 1L
        }
        return ids
    }

    companion object {
        /** Reads the spec written by ml/common/export_pte.py (artifacts/android/<model>.json). */
        fun fromSpecJson(json: String): CharEncoder {
            val o = JSONObject(json)
            val v = o.getJSONArray("vocab")
            return CharEncoder(
                o.getInt("max_len"), o.optBoolean("map_digits", false), o.optInt("digit_run_cap", 0),
                IntArray(v.length()) { v.getInt(it) })
        }
    }
}
