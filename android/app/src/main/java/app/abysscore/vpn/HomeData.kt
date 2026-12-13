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
    fun fetch(base:String,@Suppress("UNUSED_PARAMETER") token:String,installationId:String):HomeSnapshot =
        AuthApi.read(base) { active ->
            val start=SystemClock.elapsedRealtime()
            val connection=connection(base,"/v1/subscription")
            try {
                connection.setRequestProperty("Authorization","Bearer $active")
                val code=connection.responseCode
                if(code!=200)throw HomeApiException(code,"Не удалось обновить подписку. Попробуйте позже.")
                val json=readJson(connection)
                val serverTime=connection.date.takeIf { it>0 } ?: throw HomeApiException(503,"Не удалось проверить время сервера.")
                val paid=json.getString("planCode") in setOf("standard","medium","family") && json.getInt("effectiveLimit")>0
                val expiry=if(json.isNull("expiresAt"))null else Instant.parse(json.getString("expiresAt")).toEpochMilli()
                val plan=when(json.getString("planCode")) { "standard"->"STANDART";"family"->"FAMILY";else->"MEDIUM" }
                val sub=if(paid)HomeSubscription(plan,expiry==null,expiry) else null
                // A paid account is not proof that this installation owns a provisioned peer.
                HomeSnapshot(serverTime,serverTime+60000,start,sub,null)
            } finally { connection.disconnect() }
        }
    // HTTPS request/response RTT to this VPS, not ICMP and not a throughput test.
    fun latency(base: String): Int? {
        return runCatching {
            val values = (0..2).map {
                val connection = connection(base, "/v1/me")
                try {
                    val start = SystemClock.elapsedRealtimeNanos()
                    connection.setRequestProperty("Authorization","Bearer "+AuthApi.access(base))
                    check(connection.responseCode == 200)
                    check(readJson(connection).has("account"))
                    max(1, ((SystemClock.elapsedRealtimeNanos() - start) / 1000000).toInt())
                } finally { connection.disconnect() }
            }
            values.sorted()[1]
        }.getOrNull()
    }
}
