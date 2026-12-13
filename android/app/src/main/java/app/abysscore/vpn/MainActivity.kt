package app.abysscore.vpn

import android.app.Activity
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.content.Context
import android.content.res.Configuration
import java.util.concurrent.Executors
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController

class MainActivity : Activity() {
    private var home: HomeView? = null
    private val worker = Executors.newSingleThreadExecutor()
    private val handler = Handler(Looper.getMainLooper())
    private fun chosenDark(): Boolean {
        val prefs = getSharedPreferences("appearance", Context.MODE_PRIVATE)
        return if (prefs.contains("dark")) prefs.getBoolean("dark", false)
        else resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
    }
    override fun onDestroy() {
        home?.dispose()
        handler.removeCallbacksAndMessages(null)
        worker.shutdownNow()
        super.onDestroy()
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 31) {
            splashScreen.setOnExitAnimationListener { it.remove() }
        }
        val dark = chosenDark()
        val configuration = Configuration(resources.configuration).apply {
            uiMode = (uiMode and Configuration.UI_MODE_NIGHT_MASK.inv()) or
                if (dark) Configuration.UI_MODE_NIGHT_YES else Configuration.UI_MODE_NIGHT_NO
        }
        setContentView(StartupView(createConfigurationContext(configuration)))
        worker.execute {
            AuthApi.configure(this,getString(R.string.api_base_url))
            val restored=AuthApi.saved()
            handler.postDelayed({
                if (!isFinishing && !isDestroyed) {
                    window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_FULLSCREEN)
                    restored?.let { showHome(it) } ?: showAuthentication()
                }
            },if(savedInstanceState==null)1000L else 0L)
        }
        hideSystemBars()
        if(Build.VERSION.SDK_INT>=33) onBackInvokedDispatcher.registerOnBackInvokedCallback(
            android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT) {
                if(home?.handleBack()!=true)moveTaskToBack(true)
            }
    }
    private fun showHome(reply:AuthReply) {
        home=HomeView(this,reply,chosenDark(),{ worker.execute {AuthApi.clear()};showAuthentication(true) })
        setContentView(home)
    }
    private fun showAuthentication(login:Boolean=false) {
        home?.dispose(); home=null
        setContentView(AuthForm(this,worker,chosenDark(),themeChanged={ value ->
            window.decorView.setBackgroundColor(if(value)android.graphics.Color.BLACK else android.graphics.Color.WHITE)
        },authenticated={ reply ->
            showHome(reply)
        },initialLogin=login))
    }
    @Deprecated("Legacy navigation on Android 8–12")
    override fun onBackPressed() { if(home?.handleBack()!=true)super.onBackPressed() }
    @Deprecated("VPN system permission result")
    override fun onActivityResult(requestCode:Int,resultCode:Int,data:android.content.Intent?) {
        super.onActivityResult(requestCode,resultCode,data)
        home?.permissionResult(requestCode,resultCode==RESULT_OK)
    }
    override fun onRequestPermissionsResult(code:Int,permissions:Array<out String>,results:IntArray) {
        super.onRequestPermissionsResult(code,permissions,results)
        home?.permissionResult(code,results.firstOrNull()==android.content.pm.PackageManager.PERMISSION_GRANTED)
    }
    override fun onResume() { super.onResume(); home?.resume() }
    override fun onPause() { home?.pause();super.onPause() }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) hideSystemBars()
    }

    @Suppress("DEPRECATION")
    private fun hideSystemBars() {
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            window.insetsController?.apply {
                hide(WindowInsets.Type.systemBars())
                systemBarsBehavior =
                    WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            }
        } else {
            window.decorView.systemUiVisibility =
                View.SYSTEM_UI_FLAG_FULLSCREEN or
                View.SYSTEM_UI_FLAG_HIDE_NAVIGATION or
                View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY or
                View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION or
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE
        }
    }
}
