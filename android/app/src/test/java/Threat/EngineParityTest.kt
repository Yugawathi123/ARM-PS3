package threat

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class EngineParityTest {
    @Test fun matchesPython() {
        val dir = File("../android-assets")
        val psl = PublicSuffix(File(dir, "public_suffixes.txt").readLines())
        val rules = Rules(psl)
        val analyzer = Analyzer(
            UrlModel(File(dir, "url_model.json").readText(), UrlFeatures(psl)),
            SmsModel(File(dir, "sms_model.bin").inputStream()),
            Whitelist(File(dir, "whitelist_domains.txt").readLines(), rules), rules)
        val cases = JSONObject(File(dir, "engine_goldens.json").readText(Charsets.UTF_8)).getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val g = cases.getJSONObject(i)
            val input = g.getString("input")
            val a = analyzer.analyze(input)
            assertEquals(input, g.getString("verdict"), a.verdict)
            assertEquals(input, g.getString("reason"), a.reason)
            assertEquals(input, g.getDouble("score"), a.score, 6e-5)
            assertEquals(input, g.getString("explanation"), Explainer.templateExplanation(a.evidence()))
        }
    }
}