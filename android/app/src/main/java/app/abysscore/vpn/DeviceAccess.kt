package app.abysscore.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HttpsURLConnection

internal object DeviceTokenStore {
    private const val alias="abysscore.device.token.v1"
    private fun file(ctx:Context,base:String,account:String):AtomicFile {
        require(account.matches(Regex("[0-9a-fA-F-]{36}")))
        val digest=MessageDigest.getInstance("SHA-256").digest((base.trimEnd('/')+"|"+account).toByteArray())
        return AtomicFile(File(ctx.noBackupFilesDir,"device-"+digest.joinToString("") { "%02x".format(it.toInt() and 255) }+".bin"))
    }
    private fun key():SecretKey {
        val ks=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
        (ks.getKey(alias,null) as? SecretKey)?.let{return it}
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).setRandomizedEncryptionRequired(true).build())
        }.generateKey()
    }
    @Synchronized fun load(ctx:Context,base:String,account:String):String? {
        val target=file(ctx,base,account)
        if(!target.baseFile.exists())return null
        val bytes=target.readFully()
        require(bytes.size==72&&bytes[0]==1.toByte())
        val cipher=Cipher.getInstance("AES/GCM/NoPadding").apply {init(Cipher.DECRYPT_MODE,key(),GCMParameterSpec(128,bytes.copyOfRange(1,13)))}
        return String(cipher.doFinal(bytes.copyOfRange(13,bytes.size)),Charsets.UTF_8).also {require(it.matches(Regex("[A-Za-z0-9_-]{43}")))}
    }
    @Synchronized fun token(ctx:Context,base:String,account:String):String {
        load(ctx,base,account)?.let{return it}
        val secret=Base64.encodeToString(ByteArray(32).also {SecureRandom().nextBytes(it)},Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        val cipher=Cipher.getInstance("AES/GCM/NoPadding").apply {init(Cipher.ENCRYPT_MODE,key())}
        val bytes=byteArrayOf(1)+cipher.iv+cipher.doFinal(secret.toByteArray(Charsets.UTF_8))
        val target=file(ctx,base,account);val stream=target.startWrite()
        try {stream.write(bytes);target.finishWrite(stream)} catch(e:Exception){target.failWrite(stream);throw e}
        return secret
    }
}
internal object DeviceAccess {
    fun message(error:Throwable):String = when((error as? AuthApiException)?.error) {
        "device_limit"->"Свободных мест нет."
        "invitation_unavailable"->"Приглашение истекло, отозвано или уже использовано."
        "invalid_access_key"->"Ключ недействителен или принадлежит другому аккаунту."
        "device_conflict"->"Устройство уже привязано. Проверьте список устройств."
        "subscription_required"->"Необходима действующая подписка."
        "invalid_current_password"->"Неверный текущий пароль."
        else->(error as? AuthApiException)?.message ?: "Не удалось выполнить запрос. Обновите список перед повтором."
    }
    private fun request(base:String,path:String,method:String,authorization:String,body:JSONObject?=null):JSONObject {
        val c=AuthApi.endpoint(base,path).openConnection() as HttpsURLConnection
        try {
            c.requestMethod=method;c.instanceFollowRedirects=false;c.connectTimeout=10000;c.readTimeout=15000;c.useCaches=false
            c.setRequestProperty("Authorization",authorization);c.setRequestProperty("Cache-Control","no-store")
            if(body!=null){c.doOutput=true;c.setRequestProperty("Content-Type","application/json");c.outputStream.use {it.write(body.toString().toByteArray(Charsets.UTF_8))}}
            val status=c.responseCode
            if(status==204)return JSONObject()
            val stream=if(status in 200..299)c.inputStream else c.errorStream
            val raw=stream?.bufferedReader(Charsets.UTF_8)?.use {reader->
                val out=StringBuilder();val buffer=CharArray(2048)
                while(true){val n=reader.read(buffer);if(n<0)break;require(out.length+n<=65536);out.append(buffer,0,n)}
                out.toString()
            }.orEmpty()
            val json=runCatching{JSONObject(raw)}.getOrNull()
            if(status !in 200..299)throw AuthApiException(status,json?.optString("error")?:"unavailable")
            return requireNotNull(json)
        }finally{c.disconnect()}
    }
    fun account(base:String,account:String,path:String,method:String="GET",body:JSONObject?=null):JSONObject =
        AuthApi.forAccount(base,account) {token->request(base,path,method,"Bearer $token",body)}
    fun device(ctx:Context,base:String,account:String,path:String,method:String="GET",body:JSONObject?=null):JSONObject {
        if(!AuthApi.matches(base,account))throw ManagedVpnException("SESSION")
        val token=DeviceTokenStore.load(ctx,base,account)?:throw ManagedVpnException("NO_DEVICE")
        val result=request(base,path,method,"Device $token",body)
        if(!AuthApi.matches(base,account))throw ManagedVpnException("SESSION")
        return result
    }
    fun current(ctx:Context,base:String,account:String):JSONObject? {
        val token=DeviceTokenStore.load(ctx,base,account)?:return null
        val result=try{request(base,"/v1/access/device","GET","Device $token")}catch(e:AuthApiException){if(e.status==401)return null;throw e}
        require(result.optString("recipientAccountId")==account)
        return result
    }
    fun activate(ctx:Context,base:String,account:String,code:String,invite:Boolean,name:String):JSONObject {
        require(code.matches(Regex("[A-Z0-9]{24}"))||(!invite&&code.matches(Regex("AC-[A-Za-z0-9_-]{43}"))))
        require(name.isNotBlank())
        if(current(ctx,base,account)!=null)throw AuthApiException(409,"device_conflict")
        val secret=DeviceTokenStore.token(ctx,base,account)
        // New owner keys and invitations are bound to an authenticated recipient. Legacy anonymous
        // codes are not accepted in this UI, because their recipient cannot be verified.
        require(code.matches(Regex("[A-Z0-9]{24}")))
        return account(base,account,if(invite)"/v1/access/invitations/redeem" else "/v1/access/activate","POST",
            JSONObject().put(if(invite)"key" else "accessKey",code).put("deviceToken",secret).put("name",name.take(80)))
    }
    fun withCurrent(ctx:Context,base:String,account:String,snapshot:HomeSnapshot):HomeSnapshot {
        val value=current(ctx,base,account)?:return snapshot
        val code=value.getString("planCode")
        val expiry=if(value.isNull("expiresAt"))null else Instant.parse(value.getString("expiresAt")).toEpochMilli()
        val sub=HomeSubscription(if(code=="standard")"STANDART" else code.uppercase(),value.optBoolean("lifetime"),expiry)
        return snapshot.copy(subscription=sub,device=HomeDevice(value.getString("deviceId"),"",true,false))
    }
}
