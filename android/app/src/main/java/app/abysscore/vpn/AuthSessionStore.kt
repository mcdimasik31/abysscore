package app.abysscore.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Private, atomic, non-backed-up storage. Passwords and email codes never enter this store. */
object AuthSessionStore {
    private const val ALIAS="abysscore.auth.session.v1"
    private fun file(ctx:Context)=AtomicFile(File(ctx.noBackupFilesDir,"auth-session.bin"))
    private fun key():SecretKey {
        val store=KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS,null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).setRandomizedEncryptionRequired(true).build())
        }.generateKey()
    }
    @Synchronized fun save(ctx:Context,base:String,session:AuthReply) {
        val json=JSONObject().put("base",base).put("username",session.username).put("accessToken",session.token)
            .put("refreshToken",session.refreshToken).put("accountId",session.accountId)
            .put("sessionId",session.sessionId).put("expiresAt",session.expiresAt)
        val cipher=Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE,key()) }
        val bytes=byteArrayOf(1)+cipher.iv+cipher.doFinal(json.toString().toByteArray(Charsets.UTF_8))
        val target=file(ctx);val stream=target.startWrite()
        try { stream.write(bytes);target.finishWrite(stream) } catch(e:Exception) { target.failWrite(stream);throw e }
    }
    @Synchronized fun load(ctx:Context,base:String):AuthReply? {
        val target=file(ctx)
        if(!target.baseFile.exists())return null
        val bytes=target.readFully()
        require(bytes.size in 30..8192 && bytes[0]==1.toByte())
        val cipher=Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE,key(),GCMParameterSpec(128,bytes.copyOfRange(1,13)))
        }
        val json=JSONObject(String(cipher.doFinal(bytes.copyOfRange(13,bytes.size)),Charsets.UTF_8))
        if(json.getString("base")!=base) { delete(ctx);return null }
        require(Regex("[A-Za-z0-9_-]{43}").matches(json.getString("accessToken")) &&
            Regex("[A-Za-z0-9_-]{43}").matches(json.getString("refreshToken")))
        return AuthReply(json.getString("username"),json.getString("accessToken"),json.getString("refreshToken"),
            json.getString("accountId"),json.getString("sessionId"),json.getLong("expiresAt"))
    }
    @Synchronized fun delete(ctx:Context) { file(ctx).delete() }
}
