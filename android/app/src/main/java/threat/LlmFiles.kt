package threat

import android.content.Context
import java.io.File

object LlmFiles {
    class Found(val model: File, val tokenizer: File)

    /** Folders the app looks in, in this order. The first one is the easiest to fill with adb push. */
    fun folders(context: Context): List<File> = listOfNotNull(
        context.getExternalFilesDir(null)?.let { File(it, "llama").also { d -> d.mkdirs() } },
        File(context.filesDir, "llama")
    )

    fun find(context: Context): Found? {
        for (dir in folders(context)) {
            val files = dir.listFiles() ?: continue
            val model = files.firstOrNull { it.isFile && it.name.endsWith(".pte") }
            val tokenizer = files.firstOrNull { it.isFile && it.name.startsWith("tokenizer") }
            if (model != null && tokenizer != null) return Found(model, tokenizer)
        }
        return null
    }
}