package app.abysscore.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import org.amnezia.awg.config.Config
import java.io.ByteArrayInputStream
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
    fun parse(text: String): Config {
        require(text.toByteArray(Charsets.UTF_8).size <= 65536) { "Профиль слишком большой." }
        val config = Config.parse(ByteArrayInputStream(text.toByteArray(Charsets.UTF_8)))
        require(config.peers.size == 1 && config.peers[0].endpoint.isPresent) { "Нужен профиль одного сервера с Endpoint." }
        require(config.`interface`.addresses.isNotEmpty() && config.`interface`.dnsServers.isNotEmpty()) { "В профиле должны быть адрес и DNS." }
        return config
    }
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
        parse(text)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
        val bytes = byteArrayOf(1, cipher.iv.size.toByte()) + cipher.iv + cipher.doFinal(text.toByteArray(Charsets.UTF_8))
        val target = file(context)
        val stream = target.startWrite()
        try { stream.write(bytes); target.finishWrite(stream) }
        catch (error: Exception) { target.failWrite(stream); throw error }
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
