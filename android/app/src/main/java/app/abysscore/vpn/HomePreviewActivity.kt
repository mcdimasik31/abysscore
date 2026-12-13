package app.abysscore.vpn

import android.app.Activity
import android.os.*
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.widget.*

/** Registered only in the Debug manifest; all fixtures are read-only and cannot start VPN. */
class HomePreviewActivity:Activity() {
    private val authWorker=java.util.concurrent.Executors.newSingleThreadExecutor()
    private var home:HomeView?=null
    override fun onCreate(state:Bundle?) {
        super.onCreate(state)
        check(BuildConfig.DEBUG)
        val scenario=intent.getStringExtra("scenario")
        if(scenario=="purchase")setContentView(PurchaseView(this,"","",intent.getBooleanExtra("dark",false),true,{gallery()},{gallery()},{ }))
        else if(scenario=="devices")setContentView(DeviceManagerView(this,"","",intent.getBooleanExtra("dark",false),true,{gallery()},{ }))
        else if(scenario=="email")showEmail()
        else if(scenario=="registration" || scenario=="login") {
            setContentView(AuthForm(this,authWorker,intent.getBooleanExtra("dark",false),{},initialLogin=scenario=="login"))
        }
        else if(intent.hasExtra("scenario"))show(intent.getStringExtra("scenario")=="active",intent.getBooleanExtra("dark",false))
        else gallery()
        hideBars()
        if(Build.VERSION.SDK_INT>=33)onBackInvokedDispatcher.registerOnBackInvokedCallback(
            android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT) { back() }
    }
    private fun showEmail() {
        val form=AuthForm(this,authWorker,intent.getBooleanExtra("dark",false),{})
        setContentView(form);form.post { form.previewEmailVerification() }
    }
    private fun gallery() {
        home?.dispose();home=null
        val column=LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; gravity=Gravity.CENTER;setBackgroundColor(android.graphics.Color.WHITE) }
        column.addView(TextView(this).apply { text="Предпросмотр главной";textSize=24f;Manrope.apply(this,700);gravity=Gravity.CENTER;setTextColor(android.graphics.Color.BLACK) })
        for(active in listOf(true,false))for(dark in listOf(false,true))column.addView(Button(this).apply {
            text=(if(active)"С подпиской" else "Без подписки")+" · "+if(dark)"Тёмная" else "Светлая"
            isAllCaps=false;Manrope.apply(this,600);gravity=Gravity.CENTER;setOnClickListener { show(active,dark) }
        })
        setContentView(column)
    }
    private fun show(active:Boolean,dark:Boolean) {
        home?.dispose()
        home=HomeView(this,null,dark,{ gallery() },preview=true,previewSubscribed=active)
        setContentView(home)
    }
    @Suppress("DEPRECATION") private fun hideBars() {
        if(Build.VERSION.SDK_INT>=30) { window.setDecorFitsSystemWindows(false);window.insetsController?.apply {
            hide(WindowInsets.Type.systemBars());systemBarsBehavior=WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        } } else window.decorView.systemUiVisibility=View.SYSTEM_UI_FLAG_FULLSCREEN or View.SYSTEM_UI_FLAG_HIDE_NAVIGATION or View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY or View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
    }
    private fun back() { if(home?.handleBack()!=true) { if(home!=null)gallery() else finish() } }
    override fun onResume() { super.onResume();home?.resume() }
    override fun onPause() { home?.pause();super.onPause() }
    @Deprecated("Legacy navigation") override fun onBackPressed() { back() }
    override fun onDestroy() { home?.dispose();authWorker.shutdownNow();super.onDestroy() }
}
