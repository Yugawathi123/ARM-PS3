package threat

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.pytorch.executorch.extension.llm.LlmCallback
import org.pytorch.executorch.extension.llm.LlmModule
import java.util.concurrent.atomic.AtomicBoolean

sealed class GenResult {
    data class Ok(val text: String, val stats: String) : GenResult()
    object Timeout : GenResult()
    data class Error(val msg: String) : GenResult()
}

/** Runs Llama 3.2 1B on the phone through ExecuTorch. */
class LlmEngine(private val modelPath: String, private val tokenizerPath: String) {
    companion object {
        private const val SEQ_LEN = 512        // prompt + answer tokens (the model was exported with 1024)
        private const val MAX_CHARS = 420      // hard cap on the answer length
        private const val TEMPERATURE = 0.1f
    }

    private var module: LlmModule? = null

    @Volatile var ready = false
        private set
    @Volatile var loadError: String? = null
        private set
    @Volatile var loadMillis = 0L
        private set

    /** Loads the model. Takes seconds: call once, off the main thread. */
    fun load() {
        val t0 = System.currentTimeMillis()
        try {
            val m = LlmModule(modelPath, tokenizerPath, TEMPERATURE)
            val status: Any = m.load()      // older versions return an Int status, newer ones throw on failure
            if (status == Unit || status == 0) { module = m; ready = true }
            else loadError = "load() returned status $status"
        } catch (t: Throwable) {
            loadError = t.toString()
        }
        loadMillis = System.currentTimeMillis() - t0
    }

    suspend fun generate(prompt: String, timeoutMs: Long): GenResult = withContext(Dispatchers.Default) {
        val m = module
        if (m == null || !ready) return@withContext GenResult.Error("Llama is not loaded")

        val sb = StringBuilder()
        var stats = ""
        val timedOut = AtomicBoolean(false)
        val earlyStop = AtomicBoolean(false)

        val callback = object : LlmCallback {
            override fun onResult(result: String) {
                sb.append(result)
                // two complete sentences are enough: stop the model instead of letting it ramble
                if (!earlyStop.get() && (sb.length >= MAX_CHARS || LlmText.sentenceEnds(sb) >= 2)) {
                    earlyStop.set(true)
                    m.stop()
                }
            }

            override fun onStats(s: String) { stats = s }
        }

        try {
            coroutineScope {
                val watchdog = launch {
                    delay(timeoutMs)
                    timedOut.set(true)
                    m.stop()
                }
                try {
                    m.generate(prompt, SEQ_LEN, callback, false)    // blocks until finished or stopped
                } finally {
                    watchdog.cancel()
                }
            }
            if (timedOut.get()) GenResult.Timeout
            else GenResult.Ok(LlmText.firstTwoSentences(sb.toString().trim()), stats)
        } catch (e: CancellationException) {
            m.stop()
            throw e
        } catch (t: Throwable) {
            when {
                timedOut.get() -> GenResult.Timeout
                earlyStop.get() && sb.isNotBlank() -> GenResult.Ok(LlmText.firstTwoSentences(sb.toString().trim()), stats)
                else -> GenResult.Error(t.toString())
            }
        }
    }
}