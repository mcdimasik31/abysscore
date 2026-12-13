package app.abysscore.vpn

import android.app.*
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import org.amnezia.awg.backend.GoBackend
import org.amnezia.awg.backend.Tunnel
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

data class VpnSnapshot(val state: String = "Отключено", val running: Boolean = false,
    val rx: Long = 0, val tx: Long = 0, val handshake: Long = 0)
object VpnRuntime {
    @Volatile var snapshot = VpnSnapshot()
}

class VpnConnectionService : Service() {
    private val worker = Executors.newSingleThreadScheduledExecutor()
    private val authorizationWorker = Executors.newSingleThreadScheduledExecutor()
    private data class Authorization(val token: String, val installation: String, val publicKey: String)
    @Volatile private var authorization: Authorization? = null
    @Volatile private var access: HomeSnapshot? = null
    private var backend: GoBackend? = null
    private var startedAt = 0L
    private val tunnel = object : Tunnel {
        override fun getName() = "ABYSSCORE"
        override fun onStateChange(state: Tunnel.State) {
            if (state == Tunnel.State.DOWN) VpnRuntime.snapshot = VpnSnapshot()
        }
    }
    override fun onBind(intent: Intent?): IBinder? = null
    override fun onCreate() {
        super.onCreate()
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("vpn", "VPN-соединение", NotificationManager.IMPORTANCE_LOW))
        worker.scheduleWithFixedDelay({ poll() }, 2, 2, TimeUnit.SECONDS)
        authorizationWorker.scheduleWithFixedDelay({ renewAccess() }, 20, 20, TimeUnit.SECONDS)
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "disconnect") { worker.execute { stopTunnel() }; return START_NOT_STICKY }
        val notification = notification("Подключение…")
        if (Build.VERSION.SDK_INT >= 34) startForeground(21, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(21, notification)
        worker.execute {
            if (backend?.getState(tunnel) == Tunnel.State.UP) return@execute
            try {
                VpnRuntime.snapshot = VpnSnapshot("Подключение…", true)
                val config = VpnProfileStore.load(this)
                if (intent?.action == "subscription-connect") {
                    val token = intent.getStringExtra("token") ?: error("Missing session")
                    val install = HomeApi.installationId(this)
                    val key = config.`interface`.keyPair.publicKey.toBase64()
                    val confirmed = HomeApi.fetch(getString(R.string.api_base_url), token, install)
                    check(confirmed.canConnect(SystemClock.elapsedRealtime(), key))
                    authorization = Authorization(token, install, key); access = confirmed
                } else check(BuildConfig.DEBUG) { "Subscription authorization required" }
                val engine = backend ?: GoBackend(applicationContext).also { backend = it }
                startedAt = System.currentTimeMillis()
                engine.setState(tunnel, Tunnel.State.UP, config)
                poll()
            } catch (_: Exception) { stopTunnel("Не удалось запустить VPN. Проверьте профиль и разрешение VPN.") }
        }
        return START_NOT_STICKY
    }
    private fun notification(message: String): Notification {
        val open = PendingIntent.getActivity(this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getService(this, 1, Intent(this, VpnConnectionService::class.java).setAction("disconnect"), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, "vpn").setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("ABYSSCORE").setContentText(message).setOngoing(true).setContentIntent(open)
            .addAction(Notification.Action.Builder(null, "Отключить", stop).build()).build()
    }
    private fun poll() {
        val engine = backend ?: return
        try {
            val auth = authorization
            if (auth != null && access?.canConnect(SystemClock.elapsedRealtime(), auth.publicKey) != true) {
                stopTunnel("Не удалось подтвердить подписку. Обновите её в приложении."); return
            }
            if (engine.getState(tunnel) != Tunnel.State.UP) { stopTunnel(); return }
            val stats = engine.getStatistics(tunnel)
            val last = stats.peers().maxOfOrNull { stats.peer(it)?.latestHandshakeEpochMillis() ?: 0L } ?: 0L
            val fresh = last >= startedAt - 1000 && System.currentTimeMillis() - last <= 180000
            val state = if (fresh) "Handshake подтверждён" else "Туннель запущен. Ожидается handshake"
            VpnRuntime.snapshot = VpnSnapshot(state, true, stats.totalRx(), stats.totalTx(), last)
            if (Build.VERSION.SDK_INT < 33 || checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) == android.content.pm.PackageManager.PERMISSION_GRANTED)
                getSystemService(NotificationManager::class.java).notify(21, notification(state))
        } catch (_: Exception) { stopTunnel("Ошибка VPN-соединения.") }
    }
    private fun stopTunnel(message: String = "Отключено") {
        authorization = null; access = null
        runCatching { backend?.setState(tunnel, Tunnel.State.DOWN, null) }
        VpnRuntime.snapshot = VpnSnapshot(message)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }
    override fun onDestroy() {
        authorization = null; access = null
        authorizationWorker.shutdownNow()
        worker.execute { runCatching { backend?.setState(tunnel, Tunnel.State.DOWN, null) } }
        worker.shutdown()
        super.onDestroy()
    }
    private fun renewAccess() {
        val auth = authorization ?: return
        val result = runCatching { HomeApi.fetch(getString(R.string.api_base_url), auth.token, auth.installation) }
        if (worker.isShutdown) return
        runCatching { worker.execute {
            if (authorization !== auth) return@execute
            result.onSuccess {
                access = it
                if (!it.canConnect(SystemClock.elapsedRealtime(), auth.publicKey)) stopTunnel("Подписка или доступ устройства изменились.")
            }.onFailure { if (it is HomeApiException && it.code == 401) stopTunnel("Войдите в аккаунт повторно.") }
        } }
    }
}
