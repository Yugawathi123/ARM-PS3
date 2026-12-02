package threat

/** Small helpers to keep the Llama answer short, whatever the model decides to write. */
object LlmText {
    private val sentenceEnd = Regex("[.!?](?=\\s)")

    /** Number of sentence ends that are followed by whitespace, i.e. a following sentence has started. */
    fun sentenceEnds(s: CharSequence): Int = sentenceEnd.findAll(s).count()

    /** Cuts the text after the second sentence. */
    fun firstTwoSentences(text: String): String {
        val ends = sentenceEnd.findAll(text).toList()
        return if (ends.size >= 2) text.substring(0, ends[1].range.last + 1).trim() else text.trim()
    }
}