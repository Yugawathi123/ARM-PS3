package threat

import org.json.JSONArray
import org.json.JSONObject

/** Gradient-boosted trees exported from sklearn's HistGradientBoostingClassifier, plus isotonic calibration. */
class UrlModel(json: String, private val features: UrlFeatures) {
    private class Tree(
        val feature: IntArray, val threshold: DoubleArray, val left: IntArray, val right: IntArray,
        val value: DoubleArray, val isLeaf: BooleanArray, val missingLeft: BooleanArray
    )

    private fun JSONArray.ints() = IntArray(length()) { getInt(it) }
    private fun JSONArray.doubles() = DoubleArray(length()) { getDouble(it) }

    private val cols: List<String>
    private val baseline: Double
    private val trees: List<Tree>
    private val calibX: DoubleArray
    private val calibY: DoubleArray
    val threshold: Double

    init {
        val o = JSONObject(json)
        cols = o.getJSONArray("features").let { a -> List(a.length()) { a.getString(it) } }
        baseline = o.getDouble("baseline")
        threshold = o.getDouble("threshold")
        calibX = o.getJSONArray("calib_x").doubles()
        calibY = o.getJSONArray("calib_y").doubles()
        val ta = o.getJSONArray("trees")
        trees = List(ta.length()) { k ->
            val t = ta.getJSONObject(k)
            val leaf = t.getJSONArray("is_leaf").ints()
            val ml = t.getJSONArray("missing_left").ints()
            Tree(t.getJSONArray("feature").ints(), t.getJSONArray("threshold").doubles(),
                t.getJSONArray("left").ints(), t.getJSONArray("right").ints(),
                t.getJSONArray("value").doubles(),
                BooleanArray(leaf.size) { leaf[it] != 0 }, BooleanArray(ml.size) { ml[it] != 0 })
        }
    }

    private fun interp(x: Double): Double {   // same as numpy.interp with clipping at both ends
        if (x <= calibX.first()) return calibY.first()
        if (x >= calibX.last()) return calibY.last()
        var lo = 0; var hi = calibX.size - 1
        while (hi - lo > 1) { val mid = (lo + hi) ushr 1; if (calibX[mid] <= x) lo = mid else hi = mid }
        val dx = calibX[hi] - calibX[lo]
        return if (dx == 0.0) calibY[hi] else calibY[lo] + (calibY[hi] - calibY[lo]) * (x - calibX[lo]) / dx
    }

    /** Calibrated phishing probability for a URL. */
    fun probability(url: String): Double {
        val f = features.extract(url)
        val x = DoubleArray(cols.size) { f.getValue(cols[it]) }
        var raw = baseline
        for (t in trees) {
            var i = 0
            while (!t.isLeaf[i]) {
                val v = x[t.feature[i]]
                i = if (v.isNaN()) { if (t.missingLeft[i]) t.left[i] else t.right[i] }
                else if (v <= t.threshold[i]) t.left[i] else t.right[i]
            }
            raw += t.value[i]
        }
        return interp(1.0 / (1.0 + Math.exp(-raw)))
    }

    fun isPhishing(url: String) = probability(url) >= threshold
}