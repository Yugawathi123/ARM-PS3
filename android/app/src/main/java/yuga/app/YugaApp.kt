package yuga.app

import android.app.Application
import android.content.Context
import org.json.JSONObject
import org.pytorch.executorch.EValue
import org.pytorch.executorch.Module
import org.pytorch.executorch.Tensor
import threat.v2.Bloom
import threat.v2.CharModelV2
import threat.v2.CharScorer
import threat.v2.EngineAssets
import threat.v2.EngineV2
import threat.v2.RawScore
import threat.v2.llm.ExplainV2
import threat.v2.llm.LlmEngineV2
import java.io.File
import java.security.MessageDigest

class YugaApp : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        registerComponentCallbacks(container.llmCallbacks)
    }
}

/**
 * Builds everything once. Nothing here touches the network (the app has no INTERNET permission).
 *  - the v2 engine from the shipped assets (same files the Python evaluation used; hashes in ASSET_MANIFEST.json)
 *  - the two char-CNN .pte models, loaded lazily through ExecuTorch on first use
 *  - Llama 3.2 1B (not shipped in the APK: pushed to the app's own folder, see scripts/push_llama.sh), lazy
 *  - the encrypted History store
 */
class AppContainer(private val ctx: Context) {
    private fun asset(name: String) = ctx.assets.open(name).use { it.readBytes() }
    private fun assetText(name: String) = String(asset(name), Charsets.UTF_8)

    val manifest: JSONObject = runCatching { JSONObject(assetText("ASSET_MANIFEST.json")) }.getOrElse { JSONObject() }
    val explain = ExplainV2(assetText("llm_config.json"))

    val assets: EngineAssets by lazy {
        EngineAssets(assetText("engine_v2.json"), assetText("psl_v2.txt"), assetText("allowlist_v2.txt"),
            assetText("confusables_v2.tsv"), assetText("scripts_v2.tsv"),
            runCatching { Bloom(asset("feed.bloom")) }.getOrNull())      // missing feed = no feed signal, never a crash
    }

    /** ExecuTorch needs a file path: copy the .pte out of the APK once (name includes its hash, so updates re-copy). */
    private fun modelFile(name: String): File {
        val bytes = asset(name)
        val sha = MessageDigest.getInstance("SHA-256").digest(bytes).take(8).joinToString("") { "%02x".format(it) }
        val dir = File(ctx.filesDir, "models").apply { mkdirs() }
        val f = File(dir, "${name.removeSuffix(".pte")}-$sha.pte")
        if (!f.exists() || f.length() != bytes.size.toLong()) {
            dir.listFiles()?.filter { it.name.startsWith(name.removeSuffix(".pte") + "-") && it != f }?.forEach { it.delete() }
            val tmp = File(dir, f.name + ".tmp")
            tmp.writeBytes(bytes)
            tmp.renameTo(f)
        }
        return f
    }

    private fun pteModel(name: String, mlKey: String): CharModelV2 {
        val scorer = PteScorer(modelFile("$name.pte").absolutePath)
        val ece = assets.cfg.getJSONObject("ml").getJSONObject(mlKey).let { if (it.isNull("ece")) null else it.getDouble("ece") }
        return CharModelV2(assetText("$name.json"), scorer, ece)
    }

    private val messageModel by lazy { pteModel("message_v2", "message") }
    private val urlModel by lazy { pteModel("url_v2", "url") }

    val engine: EngineV2 by lazy {
        EngineV2(assets, { messageModel }, { urlModel }, explain, { Keys.hmac() })
    }

    // ---- Llama (optional; the template explanation is always there)
    // scripts/push_llama.sh copies the files into the app's own folder; /data/local/tmp/llama is the ExecuTorch demo
    // location, used only if the first folder has no model (some phones block adb from writing Android/data).
    private val appLlamaDir: File get() = File(ctx.getExternalFilesDir(null) ?: ctx.filesDir, "llama")
    private val dirs get() = listOf(appLlamaDir, File("/data/local/tmp/llama"))
    private fun pteIn(d: File) = runCatching { d.listFiles()?.filter { it.name.endsWith(".pte") && it.canRead() }?.maxByOrNull { it.length() } }.getOrNull()
    val llamaDir: File get() = dirs.firstOrNull { pteIn(it) != null } ?: appLlamaDir
    val llamaModel: File? get() = pteIn(llamaDir)
    val llamaTokenizer: File? get() = File(llamaDir, "tokenizer.model").takeIf { it.canRead() }

    @Volatile private var llm: LlmEngineV2? = null
    fun llm(): LlmEngineV2? {
        llm?.let { return it }
        val m = llamaModel ?: return null
        val t = llamaTokenizer ?: return null
        return LlmEngineV2(m.absolutePath, t.absolutePath, explain, ::aroundLlamaLoad).also { llm = it }
    }

    /**
     * Phase 7 crash on the phone (SIGBUS in Module.forward of the char-CNN, right after Llama had loaded): loading
     * Llama resets ExecuTorch's process-wide thread pool, and .pte programs loaded before keep a pointer to the old
     * one. So: no char-CNN runs while Llama loads (same lock), and every char-CNN is reloaded after a Llama load.
     */
    private fun aroundLlamaLoad(load: () -> Unit) = synchronized(NativeLock) {
        try { load() } finally { PteScorer.invalidateAll() }
    }

    /** The Llama engine only if it was already created (never loads the model). */
    fun llmIfLoaded(): LlmEngineV2? = llm

    /** Forwards memory warnings to the Llama engine (it frees its ~1 GB on TRIM_MEMORY_RUNNING_LOW and above). */
    val llmCallbacks = object : android.content.ComponentCallbacks2 {
        override fun onTrimMemory(level: Int) { llm?.onTrimMemory(level) }
        override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {}
        @Deprecated("Deprecated in Java") override fun onLowMemory() { llm?.release() }
    }

    val history: HistoryStore by lazy { HistoryStore(ctx) }
    val prefs = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)
}

/** One lock for every ExecuTorch call that touches the shared thread pool's lifetime (see aroundLlamaLoad). */
object NativeLock

/** Runs a char-CNN .pte: ids int64 (1, max_len) -> (logit (1,), attribution (1, max_len)). */
class PteScorer(private val path: String) : CharScorer {
    companion object {
        @Volatile private var generation = 0
        /** After a Llama load: every char-CNN loads its program again before its next run. */
        fun invalidateAll() { generation++ }
    }

    private var module: Module? = null
    private var loadedAt = -1

    override fun run(ids: LongArray, input: String): RawScore = synchronized(NativeLock) {
        if (module == null || loadedAt != generation) {
            module?.let { runCatching { it.destroy() } }
            module = Module.load(path)
            loadedAt = generation
        }
        val out = module!!.forward(EValue.from(Tensor.fromBlob(ids, longArrayOf(1, ids.size.toLong()))))
        RawScore(out[0].toTensor().dataAsFloatArray[0], out[1].toTensor().dataAsFloatArray)
    }
}
