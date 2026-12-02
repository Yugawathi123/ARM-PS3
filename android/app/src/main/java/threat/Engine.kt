package threat

import android.content.Context

/** Loads every model and rule file from assets once. Call off the main thread (takes a moment). */
class Engine(context: Context) {
    val analyzer: Analyzer

    init {
        val assets = context.applicationContext.assets
        val psl = PublicSuffix(assets.open("public_suffixes.txt").bufferedReader().use { it.readLines() })
        val rules = Rules(psl)
        val urlModel = UrlModel(
            assets.open("url_model.json").bufferedReader().use { it.readText() }, UrlFeatures(psl))
        val smsModel = SmsModel(assets.open("sms_model.bin"))
        val whitelist = Whitelist(
            assets.open("whitelist_domains.txt").bufferedReader().use { it.readLines() }, rules)
        analyzer = Analyzer(urlModel, smsModel, whitelist, rules)
    }
}