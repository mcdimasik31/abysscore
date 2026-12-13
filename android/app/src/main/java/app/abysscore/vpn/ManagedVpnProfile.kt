package app.abysscore.vpn

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import org.amnezia.awg.crypto.Key
import org.amnezia.awg.crypto.KeyPair
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** One locally generated private key per server origin, account and activated device.
 * No private key is sent to the API, or exposed through UI, logs or clipboard. */
internal object ManagedVpnIdentity {
    private const val alias="abysscore.managed.vpn.identity.v1"
    private fun key():SecretKey {
        val ks=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
        (ks.getKey(alias,null) as? SecretKey)?.let{return it}
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore").apply{
            init(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).setRandomizedEncryptionRequired(true).build())
        }.generateKey()
    }
    @Synchronized fun load(ctx:Context,base:String,account:String,device:String,create:Boolean):KeyPair? {
        UUID.fromString(account);UUID.fromString(device)
        val binding=(base.trimEnd('/')+"|"+account+"|"+device).toByteArray(Charsets.UTF_8)
        val hash=MessageDigest.getInstance("SHA-256").digest(binding).joinToString(""){"%02x".format(it.toInt() and 255)}
        val target=AtomicFile(File(ctx.noBackupFilesDir,"managed-key-$hash.bin"))
        if(target.baseFile.exists()){
            val bytes=target.readFully()
            require(bytes.size==61&&bytes[0]==1.toByte())
            val cipher=Cipher.getInstance("AES/GCM/NoPadding").apply{
                init(Cipher.DECRYPT_MODE,key(),GCMParameterSpec(128,bytes.copyOfRange(1,13)));updateAAD(binding)
            }
            val raw=cipher.doFinal(bytes.copyOfRange(13,bytes.size))
            return try{KeyPair(Key.fromBytes(raw))}finally{raw.fill(0)}
        }
        if(!create)return null
        val pair=KeyPair()
        val cipher=Cipher.getInstance("AES/GCM/NoPadding").apply{init(Cipher.ENCRYPT_MODE,key());updateAAD(binding)}
        val raw=pair.privateKey.bytes
        val bytes=try{byteArrayOf(1)+cipher.iv+cipher.doFinal(raw)}finally{raw.fill(0)}
        val stream=target.startWrite()
        try{stream.write(bytes);target.finishWrite(stream)}catch(e:Exception){target.failWrite(stream);throw e}
        return pair
    }
}

internal object ManagedVpnProfile {
    private fun rows(json:JSONObject,key:String):List<JSONObject> = json.optJSONArray(key)?.let{arr->(0 until arr.length()).mapNotNull{arr.optJSONObject(it)}}?:emptyList()
    private fun uuid(value:String):String=UUID.fromString(value).toString().also{require(it==value.lowercase())}
    private fun ipv4(value:String):Boolean{
        val parts=value.split(".")
        return parts.size==4&&parts.all{it.isNotEmpty()&&it.length<=3&&it.all{c->c in '0'..'9'}&&(it.toIntOrNull()?:-1) in 0..255}
    }
    fun inspect(ctx:Context,base:String,account:String,create:Boolean):String {
        val local=DeviceAccess.current(ctx,base,account)?:return "Сначала активируйте это устройство."
        val device=uuid(local.getString("deviceId"))
        // Never rotate a key behind a previously registered peer, even if the local key is missing.
        val existing=rows(DeviceAccess.device(ctx,base,account,"/v1/vpn/requests"),"requests")
        if(existing.size>1)return "Обнаружено несколько заявок. Требуется проверка администратора."
        val prior=existing.singleOrNull()
        val pair=ManagedVpnIdentity.load(ctx,base,account,device,create&&prior==null)
            ?:return if(prior!=null)"Локальный ключ существующего профиля отсутствует. Требуется безопасный перевыпуск." else "VPN-профиль ещё не запрошен."
        val publicKey=pair.publicKey.toBase64()
        if(prior!=null&&prior.optString("publicKey")!=publicKey)return "Ключ существующего профиля не совпадает. Требуется перевыпуск."
        if(prior==null){
            if(!create)return "VPN-профиль ещё не запрошен."
            val servers=rows(DeviceAccess.device(ctx,base,account,"/v1/vpn/servers"),"servers")
            val server=servers.firstOrNull{it.optBoolean("smartReady")&&it.optString("protocol")=="WireGuard"}
                ?:return "Нет доступного управляемого VPN-сервера."
            DeviceAccess.device(ctx,base,account,"/v1/vpn/requests","POST",JSONObject().put("serverId",uuid(server.getString("id"))).put("publicKey",publicKey).put("deviceName",Build.MODEL.take(80).ifBlank{"Android"}))
            return "Заявка отправлена. Обновите статус после подтверждения сервером."
        }
        if(prior.optString("status")=="revoked")return "Профиль отозван. Требуется безопасный перевыпуск."
        if(prior.optString("status")!="provisioned")return "Заявка ожидает подтверждения VPN-сервером."
        val requestId=uuid(prior.getString("id"))
        val params=try{DeviceAccess.device(ctx,base,account,"/v1/vpn/requests/$requestId/connection")}catch(e:AuthApiException){if(e.status==409)return "Сервер пока не подтвердил параметры профиля.";throw e}
        require(params.getString("requestId")==requestId&&params.getString("serverId")==prior.getString("serverId")&&params.getString("clientPublicKey")==publicKey)
        require(params.getString("protocol")=="WireGuard")
        val address=params.getString("address");val dns=params.getString("dns");val endpoint=params.getString("endpoint").split(":")
        require(address.endsWith("/32")&&ipv4(address.removeSuffix("/32"))&&ipv4(dns)&&endpoint.size==2&&ipv4(endpoint[0])&&(endpoint[1].toIntOrNull()?:0) in 1..65535)
        Key.fromBase64(params.getString("serverPublicKey"))
        val permission=DeviceAccess.device(ctx,base,account,"/v1/vpn/requests/$requestId/authorization")
        require(permission.getString("requestId")==requestId&&permission.getInt("remainingSeconds") in 1..120)
        // Do not install a plain WireGuard config as an AmneziaWG config. Actual tunnel integration follows.
        return "Параметры WireGuard подтверждены. Подключение AmneziaWG ещё не настроено."
    }
}
