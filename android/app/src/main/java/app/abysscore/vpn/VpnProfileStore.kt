package app.abysscore.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import org.amnezia.awg.config.Config
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object VpnProfileStore {
    private const val ALIAS = "abysscore.vpn.profile.v1"
    private fun file(context: Context) = AtomicFile(File(context.noBackupFilesDir, "vpn-profile.bin"))
    fun exists(context: Context) = file(context).baseFile.exists()
    fun parse(text: String): Config = VpnProfileImport.parse(text)
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).setRandomizedEncryptionRequired(true).build())
        }.generateKey()
    }
    @Synchronized fun save(context: Context, text: String) {
        val normalized = VpnProfileImport.normalize(text)
        parse(normalized)
        val bytes = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
            byteArrayOf(1, cipher.iv.size.toByte()) + cipher.iv + cipher.doFinal(normalized.toByteArray(Charsets.UTF_8))
        } catch (_: Exception) { throw VpnProfileImport.failure("STORAGE_KEY") }
        val target = file(context)
        val stream = try { target.startWrite() }
            catch (_: Exception) { throw VpnProfileImport.failure("STORAGE_WRITE") }
        try { stream.write(bytes); target.finishWrite(stream) }
        catch (_: Exception) {
            runCatching { target.failWrite(stream) }
            throw VpnProfileImport.failure("STORAGE_WRITE")
        }
    }
    @Synchronized fun load(context: Context): Config {
        val bytes = file(context).readFully()
        require(bytes.size in 30..70000 && bytes[0] == 1.toByte() && bytes[1] == 12.toByte())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes.copyOfRange(2, 14)))
        }
        return parse(String(cipher.doFinal(bytes.copyOfRange(14, bytes.size)), Charsets.UTF_8))
    }
    @Synchronized fun delete(context: Context) { file(context).delete() }
}
