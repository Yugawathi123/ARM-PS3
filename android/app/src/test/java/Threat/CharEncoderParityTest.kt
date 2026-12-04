package threat

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Test
import threat.v2.CharEncoder
import threat.v2.TextNorm
import java.io.File

/** Phase 3 parity: Kotlin preprocessing gives the same model input ids as Python on the 200 parity samples. */
class CharEncoderParityTest {
    private val dir = File("../android-assets")

    private fun check(model: String, normalizeFirst: Boolean) {
        val enc = CharEncoder.fromSpecJson(File(dir, "$model.json").readText(Charsets.UTF_8))
        val cases = JSONObject(File(dir, "${model}_goldens.json").readText(Charsets.UTF_8)).getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            // messages: raw text -> Kotlin normaliser -> encoder (the full app path)
            // URLs: Python canonical form -> encoder (UrlNorm.parse is checked separately in EngineV2ParityTest)
            val input = if (normalizeFirst) TextNorm.normalize(c.getString("raw")) else c.getString("input")
            val want = c.getJSONArray("ids").let { a -> LongArray(a.length()) { a.getLong(it) } }
            assertArrayEquals("$model ${c.getString("id")}", want, enc.encode(input))
        }
    }

    @Test fun messageIdsMatchPython() = check("message_v2", normalizeFirst = true)
    @Test fun urlIdsMatchPython() = check("url_v2", normalizeFirst = false)
}
