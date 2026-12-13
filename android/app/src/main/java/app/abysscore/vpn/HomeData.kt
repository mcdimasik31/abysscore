package app.abysscore.vpn

import android.content.Context
import android.os.SystemClock
import org.json.JSONObject
import java.net.URL
import java.time.Instant
import java.util.UUID
import javax.net.ssl.HttpsURLConnection
import kotlin.math.ceil
import kotlin.math.max

data class HomeSubscription(val plan: String, val lifetime: Boolean, val expiresAt: Long?)
data class HomeDevice(val id: String, val publicKey: String, val entitled: Boolean, val ready: Boolean)
data class HomeSnapshot(val serverNow: Long, val validUntil: Long, val receivedAt: Long,
    val subscription: HomeSubscription?, val device: HomeDevice?,
    val countryCode: String = "DE", val countryName: String = "Германия", val protocol: String = "AmneziaWG") {
    fun serverTime(elapsed: Long) = serverNow + max(0, elapsed - receivedAt)
    fun active(elapsed: Long) = subscription?.let { it.lifetime || (it.expiresAt ?: 0) > serverTime(elapsed) } == true
    fun fresh(elapsed: Long) = serverTime(elapsed) < validUntil
    fun canConnect(elapsed: Long, publicKey: String) = active(elapsed) && fresh(elapsed) &&
        device?.let { it.entitled && it.ready && it.publicKey == publicKey } == true
    fun remaining(elapsed: Long): String {
        val sub = subscription ?: return "—"
        if (sub.lifetime) return "Бессрочно"
        val days = ceil(max(0, (sub.expiresAt ?: 0) - serverTime(elapsed)) / 86400000.0).toInt()
        val suffix = if (days % 100 in 11..14) "дней" else when (days % 10) { 1 -> "день"; 2,3,4 -> "дня"; else -> "дней" }
        return "$days $suffix"
    }
}
class HomeApiException(val code: Int, message: String) : Exception(message)

object HomeApi {
    @Synchronized fun installationId(context: Context): String {
        val prefs = context.getSharedPreferences("installation", Context.MODE_PRIVATE)
        return prefs.getString("id", null) ?: UUID.randomUUID().toString().also {
            check(prefs.edit().putString("id", it).commit())
        }
    }
    private fun connection(base: String, path: String): HttpsURLConnection {
        require(base.isNotBlank()) { "Не удалось обновить подписку. Попробуйте позже." }
        val url = URL(base.trimEnd('/') + path)
        require(url.protocol == "https" && url.host.isNotBlank() && url.userInfo == null && url.query == null && url.ref == null)
        return (url.openConnection() as HttpsURLConnection).apply {
            instanceFollowRedirects = false; connectTimeout = 5000; readTimeout = 5000
            useCaches = false
            setRequestProperty("Cache-Control", "no-cache")
        }
    }
    private fun readJson(connection: HttpsURLConnection): JSONObject {
        val raw = connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
            val result = StringBuilder(); val buffer = CharArray(2048)
            while (true) {
                val count = reader.read(buffer)
                if (count < 0) break
                check(result.length + count <= 16384)
                result.append(buffer,0,count)
            }
            result.toString()
        }
        return JSONObject(raw)
    }
    fun fetch(base: String, token: String, installationId: String): HomeSnapshot {
        val start = SystemClock.elapsedRealtime()
        val connection = connection(base, "/v1/home")
        try {
            connection.requestMethod = "POST"; connection.doOutput = true
            connection.setRequestProperty("Authorization", "Bearer $token")
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            val payload = JSONObject().put("installationId", installationId).toString()
            connection.outputStream.use { it.write(payload.toByteArray(Charsets.UTF_8)) }
            val code = connection.responseCode
            if (code != 200) throw HomeApiException(code,
                if (code == 401) "Войдите в аккаунт повторно." else "Не удалось обновить подписку. Попробуйте позже.")
            val json = readJson(connection)
            fun date(value: String) = Instant.parse(value).toEpochMilli()
            val serverTime = date(json.getString("serverNow")); val validUntil = date(json.getString("validUntil"))
            require(validUntil - serverTime in 0..60000)
            val sub = json.optJSONObject("subscription")?.let {
                HomeSubscription(it.getString("plan"), it.getBoolean("lifetime"),
                    if (it.isNull("expiresAt")) null else date(it.getString("expiresAt")))
            }
            val device = json.optJSONObject("device")?.let {
                HomeDevice(it.getString("id"), it.getString("publicKey"), it.getBoolean("entitled"), it.getBoolean("vpnReady"))
            }
            val server = json.getJSONObject("server")
            return HomeSnapshot(serverTime, validUntil, start, sub, device,
                server.getString("countryCode"), server.getString("countryName"), server.getString("protocol"))
        } finally { connection.disconnect() }
    }
    // HTTPS request/response RTT to this VPS, not ICMP and not a throughput test.
    fun latency(base: String): Int? {
        return runCatching {
            val values = (0..2).map {
                val connection = connection(base, "/health")
                try {
                    val start = SystemClock.elapsedRealtimeNanos()
                    check(connection.responseCode == 200)
                    check(readJson(connection).getString("status") == "ok")
                    max(1, ((SystemClock.elapsedRealtimeNanos() - start) / 1000000).toInt())
                } finally { connection.disconnect() }
            }
            values.sorted()[1]
        }.getOrNull()
    }
}
