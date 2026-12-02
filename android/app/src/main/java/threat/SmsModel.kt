package threat

import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.InputStream
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.sqrt

/**
 * SMS classifier exported from sklearn: CalibratedClassifierCV(cv=3) over
 * Pipeline[FeatureUnion(word TF-IDF, char TF-IDF), LogisticRegression].
 * Reads android-assets/sms_model.bin written by export/export_sms_model.py.
 */
class SmsModel(input: InputStream) {

    private class Vec(
        val char: Boolean, val nMin: Int, val nMax: Int,
        val index: HashMap<String, Int>, val idf: DoubleArray, val coef: DoubleArray
    )

    private class Fold(val a: Double, val b: Double, val intercept: Double, val vecs: List<Vec>)

    private val folds: List<Fold>
    val threshold: Double

    init {
        DataInputStream(BufferedInputStream(input, 1 shl 16)).use { s ->
            val magic = ByteArray(4); s.readFully(magic)
            require(String(magic, Charsets.US_ASCII) == "SMS1") { "not an SMS model file" }
            threshold = s.readDouble()
            val nFolds = s.readInt()
            folds = List(nFolds) {
                val a = s.readDouble(); val b = s.readDouble(); val icpt = s.readDouble()
                val nVec = s.readInt()
                val vecs = List(nVec) {
                    val isChar = s.readInt() == 1
                    val lo = s.readInt(); val hi = s.readInt()
                    val n = s.readInt()
                    val idx = HashMap<String, Int>(n * 2)
                    for (i in 0 until n) {
                        val len = s.readInt()
                        val bytes = ByteArray(len); s.readFully(bytes)
                        idx[String(bytes, Charsets.UTF_8)] = i
                    }
                    val idf = DoubleArray(n) { s.readDouble() }
                    val coef = DoubleArray(n) { s.readDouble() }
                    Vec(isChar, lo, hi, idx, idf, coef)
                }
                Fold(a, b, icpt, vecs)
            }
        }
    }

    // ---- text handling that must match Python/sklearn exactly ----

    /** Python's str.isspace() / regex \s */
    private fun isPySpace(c: Int) =
        c in 9..13 || c in 28..32 || c == 0x85 || c == 0xA0 || c == 0x1680 ||
                c in 0x2000..0x200A || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000

    /** Python's str.isalnum() (letters and numbers) or underscore, i.e. regex \w */
    private fun isWordChar(c: Int): Boolean {
        if (c == '_'.code) return true
        return when (Character.getType(c).toByte()) {
            Character.UPPERCASE_LETTER, Character.LOWERCASE_LETTER, Character.TITLECASE_LETTER,
            Character.MODIFIER_LETTER, Character.OTHER_LETTER, Character.DECIMAL_DIGIT_NUMBER,
            Character.LETTER_NUMBER, Character.OTHER_NUMBER -> true
            else -> false
        }
    }

    /** sklearn: re.compile(r"\s\s+").sub(" ", text) */
    private fun collapseWhitespace(cps: IntArray): IntArray {
        val out = ArrayList<Int>(cps.size)
        var i = 0
        while (i < cps.size) {
            if (isPySpace(cps[i]) && i + 1 < cps.size && isPySpace(cps[i + 1])) {
                var j = i
                while (j < cps.size && isPySpace(cps[j])) j++
                out.add(' '.code); i = j
            } else { out.add(cps[i]); i++ }
        }
        return out.toIntArray()
    }

    private fun charGrams(cps: IntArray, lo: Int, hi: Int, sink: (String) -> Unit) {
        val n = cps.size
        for (k in lo..minOf(hi, n)) for (i in 0..n - k) sink(String(cps, i, k))
    }

    private fun wordGrams(cps: IntArray, lo: Int, hi: Int, sink: (String) -> Unit) {
        val toks = ArrayList<String>()
        var start = -1
        for (i in 0..cps.size) {
            val w = i < cps.size && isWordChar(cps[i])
            if (w && start < 0) start = i
            if (!w && start >= 0) {
                if (i - start >= 2) toks.add(String(cps, start, i - start))
                start = -1
            }
        }
        if (lo == 1) toks.forEach(sink)
        for (k in maxOf(lo, 2)..minOf(hi, toks.size)) {
            for (i in 0..toks.size - k) sink(toks.subList(i, i + k).joinToString(" "))
        }
    }

    /** Contribution of one TF-IDF block (sublinear tf, idf, L2 norm) to the logit. */
    private fun block(v: Vec, textLower: String): Double {
        var cps = textLower.codePoints().toArray()
        val counts = HashMap<Int, Int>()
        val sink = { g: String -> v.index[g]?.let { counts.merge(it, 1, Int::plus) }; Unit }
        if (v.char) { cps = collapseWhitespace(cps); charGrams(cps, v.nMin, v.nMax, sink) }
        else wordGrams(cps, v.nMin, v.nMax, sink)
        if (counts.isEmpty()) return 0.0
        var sq = 0.0
        val w = HashMap<Int, Double>(counts.size * 2)
        for ((j, c) in counts) { val x = (1.0 + ln(c.toDouble())) * v.idf[j]; w[j] = x; sq += x * x }
        val norm = sqrt(sq)
        if (norm == 0.0) return 0.0
        var dot = 0.0
        for ((j, x) in w) dot += v.coef[j] * (x / norm)
        return dot
    }

    /** Calibrated probability that the text is spam/scam (average of the three calibrated folds). */
    fun probability(text: String): Double {
        val lower = text.lowercase()
        var total = 0.0
        for (f in folds) {
            var dec = f.intercept
            for (v in f.vecs) dec += block(v, lower)
            total += 1.0 / (1.0 + exp(f.a * dec + f.b))
        }
        return total / folds.size
    }

    fun isSpam(text: String) = probability(text) >= threshold
}