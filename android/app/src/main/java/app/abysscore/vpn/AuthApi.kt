package app.abysscore.vpn

import org.json.JSONObject
import java.net.URL
import javax.net.ssl.HttpsURLConnection

data class AuthReply(val username: String, val token: String? = null)

object AuthApi {
    fun request(base: String, login: Boolean, values: Map<String, String>): AuthReply {
        if (base.isBlank()) error("Сервис временно недоступен. Попробуйте позже.")
        val endpoint = URL(base.trimEnd('/') + if (login) "/v1/auth/login" else "/v1/auth/register")
        require(endpoint.protocol == "https" && endpoint.host.isNotBlank() &&
            endpoint.userInfo == null && endpoint.query == null && endpoint.ref == null) {
            "Сервис временно недоступен. Попробуйте позже."
        }
        val connection = endpoint.openConnection() as HttpsURLConnection
        try {
            connection.requestMethod = "POST"
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 10000
            connection.readTimeout = 15000
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            val payload = JSONObject()
            values.forEach { (key, value) -> payload.put(key, value) }
            connection.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val json = runCatching { JSONObject(text) }.getOrNull()
            if (code != if (login) 200 else 201) {
                val message = json?.optString("message").orEmpty()
                error(message.ifBlank { "Не удалось выполнить запрос. Попробуйте позже." })
            }
            val username = json?.optJSONObject("user")?.optString("username").orEmpty()
            check(username.isNotBlank()) { "Не удалось выполнить запрос. Попробуйте позже." }
            val token = if (login) json?.optString("token") else null
            if (login) check(token != null && Regex("[A-Za-z0-9_-]{43}").matches(token)) {
                "Не удалось выполнить запрос. Попробуйте позже."
            }
            return AuthReply(username, token)
        } finally { connection.disconnect() }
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
