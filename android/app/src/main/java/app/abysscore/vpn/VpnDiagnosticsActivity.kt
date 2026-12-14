package app.abysscore.vpn

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.*
import java.util.concurrent.Executors

class VpnDiagnosticsActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var status: TextView
    private lateinit var importButton: Button
    private lateinit var connectButton: Button
    private lateinit var deleteButton: Button
    private var importing = false
    private var importFailure: String? = null
    private val update = object : Runnable {
        override fun run() {
            val state = VpnRuntime.snapshot
            if (!importing) status.text = "${state.state}\nПолучено: ${state.rx} байт\nОтправлено: ${state.tx} байт" +
                (if (VpnProfileStore.exists(this@VpnDiagnosticsActivity)) "\nЛичный профиль сохранён" else "\nИмпортируйте личный .conf") +
                (importFailure?.let { "\n\n$it" } ?: "")
            importButton.isEnabled = !state.running && !importing
            deleteButton.isEnabled = !state.running && !importing
            connectButton.isEnabled = !importing && VpnProfileStore.exists(this@VpnDiagnosticsActivity)
            connectButton.text = if (state.running) "Отключить" else "Подключить"
            handler.postDelayed(this, 1000)
        }
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(32, 48, 32, 32) }
        root.addView(TextView(this).apply { text = "Проверка VPN"; textSize = 26f })
        root.addView(TextView(this).apply { text = "Это экран проверки подключения. Он не заменяет будущий главный экран." })
        status = TextView(this).apply { textSize = 16f; setPadding(0, 24, 0, 24) }; root.addView(status)
        importButton = Button(this).apply { text = "Импортировать .conf"; setOnClickListener {
            @Suppress("DEPRECATION")
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE), 101)
        } }; root.addView(importButton)
        connectButton = Button(this).apply { setOnClickListener {
            if (VpnRuntime.snapshot.running) startService(Intent(this@VpnDiagnosticsActivity, VpnConnectionService::class.java).setAction("disconnect"))
            else requestConnect()
        } }; root.addView(connectButton)
        deleteButton = Button(this).apply { text = "Удалить профиль"; setOnClickListener { VpnProfileStore.delete(this@VpnDiagnosticsActivity); importFailure = null } }; root.addView(deleteButton)
        root.addView(Button(this).apply { text = "Назад"; setOnClickListener { finish() } })
        for (index in 0 until root.childCount) {
            (root.getChildAt(index) as? TextView)?.let { Manrope.apply(it, if (it is Button) 600 else 400); it.gravity = android.view.Gravity.CENTER }
        }
        setContentView(ScrollView(this).apply { addView(root) })
    }
    private fun requestConnect() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 103); return
        }
        prepareVpn()
    }
    private fun prepareVpn() {
        val permission = VpnService.prepare(this)
        if (permission != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(permission, 102)
        } else startForegroundService(Intent(this, VpnConnectionService::class.java))
    }
    override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(code, permissions, results)
        if (code == 103) prepareVpn()
    }
    @Deprecated("Activity result compatibility with API 26")
    override fun onActivityResult(code: Int, result: Int, data: Intent?) {
        super.onActivityResult(code, result, data)
        if (code == 102 && result == RESULT_OK) startForegroundService(Intent(this, VpnConnectionService::class.java))
        if (code != 101 || result != RESULT_OK || VpnRuntime.snapshot.running) return
        val uri = data?.data ?: return
        importFailure = null; importing = true; status.text = "Проверка профиля…"
        worker.execute {
            val imported = runCatching {
                val text = try {
                    contentResolver.openInputStream(uri)?.use { VpnProfileImport.read(it) }
                        ?: throw VpnProfileImport.failure("READ")
                } catch (_: SecurityException) { throw VpnProfileImport.failure("READ_PERMISSION") }
                  catch (_: java.io.IOException) { throw VpnProfileImport.failure("READ") }
                VpnProfileStore.save(this, text)
            }
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                importing = false
                if (imported.isSuccess) {
                    Toast.makeText(this, "Профиль сохранён", Toast.LENGTH_LONG).show()
                } else {
                    val message = VpnProfileImport.message(requireNotNull(imported.exceptionOrNull()))
                    importFailure = message
                    android.app.AlertDialog.Builder(this).setTitle("Профиль не импортирован")
                        .setMessage(message).setPositiveButton("Понятно", null).show()
                }
            }
        }
    }
    override fun onResume() { super.onResume(); handler.post(update) }
    override fun onPause() { handler.removeCallbacks(update); super.onPause() }
    override fun onDestroy() { handler.removeCallbacksAndMessages(null); worker.shutdown(); super.onDestroy() }
}
