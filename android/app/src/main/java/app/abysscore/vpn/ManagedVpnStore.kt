package app.abysscore.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import org.amnezia.awg.crypto.KeyPair
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Account/device/origin-bound identity. Never uses the diagnostic import store. */
internal object ManagedVpnStore {
    private const val ALIAS="abysscore.managed.identity.v1"
    internal fun target(ctx:Context,scope:ManagedScope):AtomicFile {
        val hash=MessageDigest.getInstance("SHA-256").digest(scope.aad()).joinToString(""){"%02x".format(it.toInt() and 255)}
        return AtomicFile(File(ctx.noBackupFilesDir,"managed-$hash.bin"))
    }
    private fun key():SecretKey {
        val store=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
        (store.getKey(ALIAS,null) as? SecretKey)?.let{return it}
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).setRandomizedEncryptionRequired(true).build())
        }.generateKey()
    }
    @Synchronized fun load(ctx:Context,scope:ManagedScope):ManagedKey? {
        val file=target(ctx,scope)
        try {
            val raw=try{file.readFully()}catch(_:java.io.FileNotFoundException){return null};require(raw.size in 30..4096&&raw[0]==1.toByte())
            val c=Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE,key(),GCMParameterSpec(128,raw.copyOfRange(1,13)));updateAAD(scope.aad())
            }
            val j=JSONObject(String(c.doFinal(raw.copyOfRange(13,raw.size)),Charsets.UTF_8))
            val result=ManagedKey(j.getString("serverId"),j.getString("privateKey"),if(j.isNull("requestId"))null else j.getString("requestId"))
            require(ManagedVpnContract.uuid(result.serverId)&&(result.requestId==null||ManagedVpnContract.uuid(result.requestId)))
            require(result.publicKey.isNotEmpty())
            return result
        }catch(_:Exception){throw ManagedVpnException("STORAGE")}
    }
    @Synchronized fun save(ctx:Context,scope:ManagedScope,value:ManagedKey) {
        try {
            require(ManagedVpnContract.uuid(value.serverId)&&(value.requestId==null||ManagedVpnContract.uuid(value.requestId)))
            require(value.publicKey.isNotEmpty())
            val j=JSONObject().put("serverId",value.serverId).put("privateKey",value.privateKey).put("requestId",value.requestId?:JSONObject.NULL)
            val c=Cipher.getInstance("AES/GCM/NoPadding").apply {init(Cipher.ENCRYPT_MODE,key());updateAAD(scope.aad())}
            val raw=byteArrayOf(1)+c.iv+c.doFinal(j.toString().toByteArray(Charsets.UTF_8))
            val file=target(ctx,scope);val stream=file.startWrite()
            try {stream.write(raw);file.finishWrite(stream)}catch(e:Exception){file.failWrite(stream);throw e}
        }catch(_:Exception){throw ManagedVpnException("STORAGE")}
    }
    @Synchronized fun create(ctx:Context,scope:ManagedScope,server:String):ManagedKey {
        load(ctx,scope)?.let {require(it.serverId==server);return it}
        val value=ManagedKey(server,KeyPair().privateKey.toBase64())
        save(ctx,scope,value) // Persist before any enrollment mutation can be sent.
        return value
    }
    @Synchronized fun rotateRetired(ctx:Context,scope:ManagedScope,server:String):ManagedKey {
        val value=ManagedKey(server,KeyPair().privateKey.toBase64());save(ctx,scope,value);return value
    }
    @Synchronized fun delete(ctx:Context,scope:ManagedScope)=target(ctx,scope).delete()
}
