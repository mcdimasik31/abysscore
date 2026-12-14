package app.abysscore.vpn

import android.content.Context
import org.json.JSONObject
import java.net.URL
import javax.net.ssl.HttpsURLConnection

data class AuthReply(val username:String,val token:String?=null,val refreshToken:String?=null,
    val accountId:String="",val sessionId:String="",val expiresAt:Long=0) {
    override fun toString()="AuthReply(redacted)"
}
class AuthApiException(val status:Int,val error:String):IllegalStateException(messageFor(error)) {
    companion object {
        fun messageFor(error:String)=when(error) {
            "invalid_credentials" -> "Неверный логин или пароль. Либо войдите в аккаунт повторно."
            "otp_required" -> "Введите код из приложения-аутентификатора."
            "invalid_otp" -> "Неверный код аутентификатора. Попробуйте новый код."
            "rate_limited" -> "Слишком много попыток. Подождите и повторите."
            "verification_expired" -> "Код истёк. Повторите регистрацию."
            "invalid_code" -> "Неверный код подтверждения."
            "verification_locked" -> "Попытки исчерпаны. Повторите регистрацию."
            "resend_cooldown" -> "Подождите перед повторной отправкой кода."
            "registration_unavailable" -> "Этот логин или email недоступен."
            "session_limit" -> "Достигнут лимит входов. Завершите лишние сеансы."
            "email_unavailable","mfa_unavailable","service_unavailable","try_again" -> "Сервис временно недоступен. Попробуйте позже."
            "session_changed" -> "Войдите в аккаунт повторно."
            else -> "Не удалось выполнить запрос. Попробуйте позже."
        }
    }
}
data class RegistrationChallenge(val verificationId:String,val expiresAt:Long,val serverNow:Long,
    val receivedAt:Long=android.os.SystemClock.elapsedRealtime())

object AuthApi {
    private var context:Context?=null
    @Volatile private var configuredBase=""
    @Volatile private var current:AuthReply?=null
    @Synchronized fun configure(ctx:Context,base:String) {
        context=ctx.applicationContext
        val normalized=base.trimEnd('/')
        if(configuredBase==normalized && current!=null)return
        current=null
        configuredBase=normalized
        current=runCatching { AuthSessionStore.load(ctx,normalized) }.getOrElse {
            AuthSessionStore.delete(ctx);null
        }
    }
    @Synchronized fun saved():AuthReply?=current
    internal fun matches(base:String,account:String)=account.isNotBlank()&&configuredBase==base.trimEnd('/')&&current?.accountId==account
    @Synchronized internal fun <T> forAccount(base:String,account:String,work:(String)->T):T {
        if(current?.accountId!=account)throw AuthApiException(401,"session_changed")
        val token=access(base)
        if(current?.accountId!=account)throw AuthApiException(401,"session_changed")
        return work(token) // No automatic replay of a mutation.
    }
    private fun save(base:String,value:AuthReply) {
        check(base.trimEnd('/')==configuredBase && context!=null)
        AuthSessionStore.save(requireNotNull(context),configuredBase,value)
        current=value
    }
    @Synchronized fun clear() { context?.let(AuthSessionStore::delete);current=null }
    fun register(base:String,values:Map<String,String>):RegistrationChallenge =
        challenge(base,"/v1/auth/register",values+("deviceName" to "Android"))
    fun resend(base:String,id:String):RegistrationChallenge =
        challenge(base,"/v1/auth/resend-email",mapOf("verificationId" to id))
    private fun challenge(base:String,path:String,values:Map<String,String>):RegistrationChallenge {
        val started=android.os.SystemClock.elapsedRealtime()
        val json=post(base,path,values,202)
        val id=json.getString("verificationId")
        require(Regex("[A-Za-z0-9_-]{43}").matches(id))
        return RegistrationChallenge(id,java.time.Instant.parse(json.getString("expiresAt")).toEpochMilli(),
            java.time.Instant.parse(json.getString("serverNow")).toEpochMilli(),started)
    }
    @Synchronized fun verify(base:String,id:String,code:String):AuthReply =
        accepted(base,post(base,"/v1/auth/verify-email",mapOf("verificationId" to id,"code" to code),200))
    fun cancel(base:String,id:String) { post(base,"/v1/auth/cancel-registration",mapOf("verificationId" to id),204) }
    private fun accepted(base:String,json:JSONObject):AuthReply {
        val account=json.getJSONObject("account")
        val value=tokens(json,account.getString("username"),account.getString("id"))
        save(base,value)
        return value
    }
    internal fun tokens(json:JSONObject,username:String,accountId:String):AuthReply {
        val access=json.getString("accessToken");val refresh=json.getString("refreshToken")
        val session=json.getString("sessionId");val seconds=json.getInt("expiresIn")
        require(username.isNotBlank() && json.getString("tokenType")=="Bearer" &&
            Regex("[A-Za-z0-9_-]{43}").matches(access) && Regex("[A-Za-z0-9_-]{43}").matches(refresh) &&
            Regex("[0-9a-fA-F-]{36}").matches(session) && Regex("[0-9a-fA-F-]{36}").matches(accountId) && seconds in 1..900)
        return AuthReply(username,access,refresh,accountId,session,System.currentTimeMillis()+seconds*1000L)
    }
    internal fun endpoint(base:String,path:String):URL {
        require(base.isNotBlank()) { "Сервис временно недоступен. Попробуйте позже." }
        val url=URL(base.trimEnd('/')+path)
        require(url.protocol=="https" && url.host.isNotBlank() && url.userInfo==null && url.query==null && url.ref==null)
        return url
    }
    private fun post(base:String,path:String,values:Map<String,String>,expected:Int,token:String?=null):JSONObject {
        val connection=endpoint(base,path).openConnection() as HttpsURLConnection
        try {
            connection.requestMethod="POST";connection.instanceFollowRedirects=false
            connection.connectTimeout=10000;connection.readTimeout=20000;connection.doOutput=true;connection.useCaches=false
            connection.setRequestProperty("Content-Type","application/json; charset=utf-8")
            token?.let { connection.setRequestProperty("Authorization","Bearer $it") }
            connection.outputStream.use { it.write(JSONObject(values).toString().toByteArray(Charsets.UTF_8)) }
            val status=connection.responseCode
            if(status==expected && expected==204)return JSONObject()
            val stream=if(status in 200..299)connection.inputStream else connection.errorStream
            val raw=stream?.bufferedReader(Charsets.UTF_8)?.use {
                val text=StringBuilder();val buffer=CharArray(1024)
                while(true) { val count=it.read(buffer);if(count<0)break;check(text.length+count<=16384);text.append(buffer,0,count) };text.toString()
            }.orEmpty()
            val json=runCatching { JSONObject(raw) }.getOrNull()
            if(status!=expected)throw AuthApiException(status,json?.optString("error") ?: "unavailable")
            return requireNotNull(json)
        } finally { connection.disconnect() }
    }
    @Synchronized fun request(base:String,login:Boolean,values:Map<String,String>):AuthReply {
        check(login)
        val identifier=values["identifier"] ?: values["username"] ?: ""
        // Username works before and after the email feature is enabled. Never retry a login POST.
        val payload=values.filterKeys { it!="identifier" && it!="username" }+
            ((if(identifier.contains("@"))"identifier" else "username") to identifier)+("deviceName" to "Android")
        return accepted(base,post(base,"/v1/auth/login",payload,200))
    }
    @Synchronized fun access(base:String,force:Boolean=false):String {
        val old=current ?: throw AuthApiException(401,"session_changed")
        check(base.trimEnd('/')==configuredBase)
        if(!force && old.expiresAt-System.currentTimeMillis()>60000)return requireNotNull(old.token)
        val fresh=try {
            tokens(post(base,"/v1/auth/refresh",mapOf("refreshToken" to requireNotNull(old.refreshToken)),200),old.username,old.accountId)
        } catch(e:AuthApiException) { if(e.status==401)clear();throw e }
        check(fresh.sessionId==old.sessionId)
        try { save(base,fresh) } catch(e:Exception) { clear();throw e }
        return requireNotNull(fresh.token)
    }
    // Only read-only operations may be retried after refreshing a rejected access token.
    @Synchronized fun <T> read(base:String,operation:(String)->T):T {
        val first=access(base)
        return try { operation(first) } catch(e:HomeApiException) {
            if(e.code!=401)throw e
            try { operation(access(base,true)) } catch(last:HomeApiException) {
                if(last.code==401)clear()
                throw last
            }
        }
    }
    @Synchronized fun logout(base:String,@Suppress("UNUSED_PARAMETER") token:String) {
        try {
            val active=access(base)
            try { post(base,"/v1/auth/logout",emptyMap(),204,active) }
            catch(e:AuthApiException) {
                if(e.status!=401)throw e
                post(base,"/v1/auth/logout",emptyMap(),204,access(base,true))
            }
        } catch(e:AuthApiException) { if(e.status!=401)throw e }
        clear()
    }
}
