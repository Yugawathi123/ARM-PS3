package threat

/** Character classes the way Python's str methods define them. */
object PyText {
    /** str.isspace() / regex \s */
    fun isSpace(c: Int) =
        c in 9..13 || c in 28..32 || c == 0x85 || c == 0xA0 || c == 0x1680 ||
                c in 0x2000..0x200A || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000

    /** str.isalpha() */
    fun isAlpha(c: Int): Boolean = when (Character.getType(c).toByte()) {
        Character.UPPERCASE_LETTER, Character.LOWERCASE_LETTER, Character.TITLECASE_LETTER,
        Character.MODIFIER_LETTER, Character.OTHER_LETTER -> true
        else -> false
    }
}