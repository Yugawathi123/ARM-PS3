package yuga.app

import android.content.ContentValues
import android.content.Context
import net.zetetic.database.sqlcipher.SQLiteDatabase
import org.json.JSONArray
import org.json.JSONObject
import threat.v2.EvidenceV2
import threat.v2.llm.Explanation

/** One saved check. Only the MASKED message text is stored; the original text is never written to disk. */
data class HistoryItem(
    val id: Long,
    val createdAtMs: Long,
    val source: String,
    val verdict: String,
    val headline: String,
    val explanationStatus: String,
    val maskedText: String,
    val signals: List<Pair<String, String>>,       // (signal id, fact)
    val actionIds: List<String>,
)

/**
 * History (brief Phase 6): SQLCipher-encrypted database; its passphrase is random and wrapped by an Android
 * Keystore key (Keys.dbPassphrase). Rows older than 30 days are deleted on every open and every save.
 */
class HistoryStore(private val ctx: Context) {
    companion object {
        const val RETENTION_MS = 30L * 24 * 3600 * 1000
        private const val DB = "history.db"
    }

    private val db: SQLiteDatabase by lazy {
        System.loadLibrary("sqlcipher")
        val f = ctx.getDatabasePath(DB).apply { parentFile?.mkdirs() }
        SQLiteDatabase.openOrCreateDatabase(f, Keys.dbPassphrase(ctx), null, null, null).also {
            it.execSQL("""CREATE TABLE IF NOT EXISTS checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER NOT NULL, source TEXT NOT NULL,
                verdict TEXT NOT NULL, headline TEXT NOT NULL, explanation_status TEXT NOT NULL,
                masked_text TEXT NOT NULL, signals TEXT NOT NULL, action_ids TEXT NOT NULL)""")
            purge(it)
        }
    }

    private fun purge(d: SQLiteDatabase) {
        d.delete("checks", "created_at < ?", arrayOf((System.currentTimeMillis() - RETENTION_MS).toString()))
    }

    @Synchronized
    fun save(ev: EvidenceV2, shown: Explanation, explanationStatus: String): Long {
        val ents = ev.entities
        val masked = Masker.mask(ev.text, ents?.phones ?: emptyList(), ents?.amounts ?: emptyList())
        val sigs = JSONArray().apply { ev.signals.forEach { put(JSONObject().put("id", it.id).put("fact", it.fact)) } }
        val cv = ContentValues().apply {
            put("created_at", ev.createdAtMs); put("source", ev.source); put("verdict", ev.verdict)
            put("headline", shown.headline); put("explanation_status", explanationStatus); put("masked_text", masked)
            put("signals", sigs.toString()); put("action_ids", JSONArray(shown.actionIds).toString())
        }
        val id = db.insert("checks", null, cv)
        purge(db)
        return id
    }

    @Synchronized
    fun updateExplanation(id: Long, shown: Explanation, status: String) {
        db.update("checks", ContentValues().apply {
            put("headline", shown.headline); put("explanation_status", status)
            put("action_ids", JSONArray(shown.actionIds).toString())
        }, "id = ?", arrayOf(id.toString()))
    }

    @Synchronized
    fun list(): List<HistoryItem> {
        purge(db)
        val out = ArrayList<HistoryItem>()
        db.rawQuery("SELECT id, created_at, source, verdict, headline, explanation_status, masked_text, signals, " +
                "action_ids FROM checks ORDER BY created_at DESC", null).use { c ->
            while (c.moveToNext()) {
                val sigs = JSONArray(c.getString(7)).let { a -> (0 until a.length()).map { a.getJSONObject(it) }
                    .map { it.getString("id") to it.getString("fact") } }
                val acts = JSONArray(c.getString(8)).let { a -> (0 until a.length()).map { a.getString(it) } }
                out.add(HistoryItem(c.getLong(0), c.getLong(1), c.getString(2), c.getString(3), c.getString(4),
                    c.getString(5), c.getString(6), sigs, acts))
            }
        }
        return out
    }

    @Synchronized fun delete(id: Long) { db.delete("checks", "id = ?", arrayOf(id.toString())) }
    @Synchronized fun clear() { db.delete("checks", null, null) }
}
