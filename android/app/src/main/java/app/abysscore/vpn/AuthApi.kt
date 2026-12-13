package app.abysscore.vpn

import org.json.JSONObject
import java.net.URL
import javax.net.ssl.HttpsURLConnection

data class AuthReply(val username: String, val token: String? = null)

data class RegistrationChallenge(val verificationId:String,val expiresAt:Long,val serverNow:Long,val receivedAt:Long=android.os.SystemClock.elapsedRealtime())
object AuthApi {
    fun register(base:String,values:Map<String,String>):RegistrationChallenge =
        challenge(base,"/v1/auth/register",values)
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
    fun verify(base:String,id:String,code:String):AuthReply =
        reply(post(base,"/v1/auth/verify-email",mapOf("verificationId" to id,"code" to code),200))
    fun cancel(base:String,id:String) { post(base,"/v1/auth/cancel-registration",mapOf("verificationId" to id),204) }
    private fun reply(json:JSONObject):AuthReply {
        val user=json.getJSONObject("user").getString("username")
        val token=json.getString("token")
        check(user.isNotBlank() && Regex("[A-Za-z0-9_-]{43}").matches(token))
        return AuthReply(user,token)
    }
    private fun post(base:String,path:String,values:Map<String,String>,expected:Int):JSONObject {
        require(base.isNotBlank()) { "Сервис временно недоступен. Попробуйте позже." }
        val url=URL(base.trimEnd('/')+path)
        require(url.protocol=="https" && url.host.isNotBlank() && url.userInfo==null && url.query==null && url.ref==null)
        val connection=url.openConnection() as HttpsURLConnection
        try {
            connection.requestMethod="POST";connection.instanceFollowRedirects=false
            connection.connectTimeout=10000;connection.readTimeout=20000;connection.doOutput=true
            connection.setRequestProperty("Content-Type","application/json; charset=utf-8")
            connection.outputStream.use { it.write(JSONObject(values).toString().toByteArray(Charsets.UTF_8)) }
            val status=connection.responseCode
            if(status==expected && expected==204)return JSONObject()
            val stream=if(status in 200..299)connection.inputStream else connection.errorStream
            val raw=stream?.bufferedReader(Charsets.UTF_8)?.use {
                val text=StringBuilder();val buffer=CharArray(1024)
                while(true) { val count=it.read(buffer);if(count<0)break;check(text.length+count<=16384);text.append(buffer,0,count) };text.toString()
            }.orEmpty()
            val json=runCatching { JSONObject(raw) }.getOrNull()
            check(status==expected) { json?.optString("message")?.takeIf { it.isNotBlank() } ?: "Не удалось выполнить запрос. Попробуйте позже." }
            return requireNotNull(json)
        } finally { connection.disconnect() }
    }
    fun request(base: String, login: Boolean, values: Map<String, String>): AuthReply {
        check(login) { "Для регистрации необходимо подтверждение почты." }
        return reply(post(base,"/v1/auth/login",values,200))
    }

    fun logout(base: String, token: String) {
        val connection = URL(base.trimEnd('/') + "/v1/auth/logout").openConnection() as HttpsURLConnection
        try {
            connection.requestMethod = "POST"
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 10000
            connection.readTimeout = 15000
            connection.setRequestProperty("Authorization", "Bearer $token")
            check(connection.responseCode == 204 || connection.responseCode == 401) {
                "Не удалось выйти. Попробуйте позже."
            }
        } finally { connection.disconnect() }
    }
}
