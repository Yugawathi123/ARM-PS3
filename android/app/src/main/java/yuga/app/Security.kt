package yuga.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Per-install keys in the Android Keystore (they never leave the secure hardware / keystore daemon):
 *  - yuga_input_hmac  HMAC-SHA256 key for evidence.input_hmac_sha256 (lets two checks of the same text be matched
 *                     without storing the text; useless off this phone)
 *  - yuga_db_wrap     AES-256-GCM key that encrypts the random SQLCipher passphrase stored in app preferences
 */
object Keys {
    private const val STORE = "AndroidKeyStore"
    private const val HMAC = "yuga_input_hmac"
    private const val WRAP = "yuga_db_wrap"

    private fun ks() = KeyStore.getInstance(STORE).apply { load(null) }

    private fun hmacKey(): SecretKey {
        (ks().getKey(HMAC, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, STORE).apply {
            init(KeyGenParameterSpec.Builder(HMAC, KeyProperties.PURPOSE_SIGN).build())
        }.generateKey()
    }

    fun hmac(): Mac = Mac.getInstance("HmacSHA256").apply { init(hmacKey()) }

    private fun wrapKey(): SecretKey {
        (ks().getKey(WRAP, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE).apply {
            init(KeyGenParameterSpec.Builder(WRAP, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build())
        }.generateKey()
    }

    /** The History database passphrase: 32 random bytes, stored only encrypted by the Keystore key. */
    @Synchronized
    fun dbPassphrase(ctx: Context): ByteArray {
        val prefs = ctx.getSharedPreferences("keys", Context.MODE_PRIVATE)
        prefs.getString("db", null)?.let { s ->
            val (iv, ct) = s.split(':').map { Base64.decode(it, Base64.NO_WRAP) }
            return Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, iv)); doFinal(ct)
            }
        }
        val pass = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, wrapKey()) }
        val ct = c.doFinal(pass)
        prefs.edit().putString("db", Base64.encodeToString(c.iv, Base64.NO_WRAP) + ":" +
                Base64.encodeToString(ct, Base64.NO_WRAP)).apply()
        return pass
    }
}
