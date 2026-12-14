package app.abysscore.vpn

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.*
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.*
import android.view.Gravity
import android.view.View
import android.widget.*
import java.util.concurrent.Executors
import kotlin.math.*

class HomeView(private val activity: Activity, private val session: AuthReply?, initialDark: Boolean,
    private val signedOut: () -> Unit, private val preview: Boolean = false,
    private val previewSubscribed: Boolean = false) : FrameLayout(activity) {
    private var dark=initialDark
    private val handler=Handler(Looper.getMainLooper())
    private val network=Executors.newFixedThreadPool(2)
    private val base get()=activity.getString(R.string.api_base_url)
    private val token get()=session?.token ?: ""
    private val installation=if(preview) "" else HomeApi.installationId(activity)
    private var snapshot: HomeSnapshot?=null
    private var ping: Int?=null
    private var refreshing=false
    private var disposed=false
    private var lastRefresh=0L
    private var page: String?=null
    private var gateVisible=false
    private var pendingConnect=false
    private var preparing=false
    private var managedReady:ManagedReady?=null
    private var lastVpnState="Отключено"
    private val artwork=HomeArtwork(activity)
    private val board=object:FrameLayout(activity) {
        override fun onLayout(changed: Boolean,l: Int,t: Int,r: Int,b: Int) {
            super.onLayout(changed,l,t,r,b)
            for((view,rect) in targets) {
                val bounds=scaled(rect,width,height)
                view.layout(bounds.left.toInt(),bounds.top.toInt(),bounds.right.toInt(),bounds.bottom.toInt())
            }
        }
        override fun onMeasure(w: Int,h: Int) {
            super.onMeasure(w,h)
            for((view,rect) in targets) { val bounds=scaled(rect,measuredWidth,measuredHeight)
                view.measure(MeasureSpec.makeMeasureSpec(bounds.width().toInt(),MeasureSpec.EXACTLY),
                    MeasureSpec.makeMeasureSpec(bounds.height().toInt(),MeasureSpec.EXACTLY)) }
        }
    }
    private val targets=mutableListOf<Pair<View,RectF>>()
    private val scroll=ScrollView(activity).apply { isFillViewport=true; isVerticalScrollBarEnabled=false }
    private val backdrop=ImageView(activity).apply { scaleType=ImageView.ScaleType.FIT_XY; visibility=GONE }
    private val overlay=FrameLayout(activity).apply { isClickable=true; isFocusableInTouchMode=true; visibility=GONE }
    private val gateArtwork=SubscriptionGateArtwork(activity)
    private val pageView=LinearLayout(activity).apply { orientation=LinearLayout.VERTICAL; gravity=Gravity.CENTER; visibility=GONE }
    private val errorLabel=TextView(activity).apply { textSize=13f; Manrope.apply(this); gravity=Gravity.CENTER; setPadding(dp(12f),0,dp(12f),0)
        accessibilityLiveRegion=ACCESSIBILITY_LIVE_REGION_POLITE }
    private val buy=hit("Купить подписку") { showPage("purchase") }
    private val power=hit("Включить VPN") { power() }
    private val pulse=object:Runnable {
        override fun run() {
            if(disposed) return
            if(!preview && SystemClock.elapsedRealtime()-lastRefresh>30000) refresh()
            update()
            handler.postDelayed(this,1000)
        }
    }
    init {
        check(!preview || BuildConfig.DEBUG)
        scroll.addView(board,FrameLayout.LayoutParams(LayoutParams.MATCH_PARENT,LayoutParams.MATCH_PARENT))
        board.addView(artwork,LayoutParams(LayoutParams.MATCH_PARENT,LayoutParams.MATCH_PARENT))
        addView(scroll,LayoutParams(LayoutParams.MATCH_PARENT,LayoutParams.MATCH_PARENT))
        addView(backdrop,LayoutParams(LayoutParams.MATCH_PARENT,LayoutParams.MATCH_PARENT))
        addView(overlay,LayoutParams(LayoutParams.MATCH_PARENT,LayoutParams.MATCH_PARENT))
        addView(pageView,LayoutParams(LayoutParams.MATCH_PARENT,LayoutParams.MATCH_PARENT))
        overlay.addView(gateArtwork); overlay.addView(buy)
        gateArtwork.contentDescription="У вас ещё нет подписки! Приобретите подписку чтобы пользоваться сервисом VPN от ABYSSCORE."
        gateArtwork.importantForAccessibility=IMPORTANT_FOR_ACCESSIBILITY_YES
        addTarget(power,RectF(312f,248f,840f,776f))
        addTarget(hit("Переключить тему") { changeTheme() },RectF(970f,15f,1135f,175f))
        addTarget(hit("Обновить подписку") { refresh() },RectF(917f,1210f,1060f,1350f))
        addTarget(hit("Измерить задержку до сервера") { measurePing(true) },RectF(774f,1210f,917f,1350f))
        addTarget(hit("Главная") { page=null; update() },RectF(36f,1680f,396f,2048f))
        addTarget(hit("Профиль") { showPage("profile") },RectF(396f,1680f,756f,2048f))
        addTarget(hit("Настройки") { showPage("settings") },RectF(756f,1680f,1116f,2048f))
        board.addView(errorLabel); targets.add(errorLabel to RectF(100f,1490f,1052f,1620f))
        if(preview) {
            val now=System.currentTimeMillis()
            snapshot=HomeSnapshot(now,now+60000,SystemClock.elapsedRealtime(),
                if(previewSubscribed)HomeSubscription("STANDART",false,now+30L*86400000) else null,null)
        }
    }
    private fun dp(value: Float)=(value*resources.displayMetrics.density).roundToInt()
    private fun scaled(rect: RectF,w: Int,h: Int)=RectF(rect.left*w/1152f,rect.top*h/2048f,rect.right*w/1152f,rect.bottom*h/2048f)
    private fun hit(description: String,run:()->Unit)=Button(activity).apply {
        contentDescription=description; setBackgroundColor(Color.TRANSPARENT); stateListAnimator=null
        setOnClickListener { run() }
    }
    private fun addTarget(view: View,rect: RectF) { targets.add(view to rect); board.addView(view) }
    override fun onSizeChanged(w:Int,h:Int,oldw:Int,oldh:Int) {
        super.onSizeChanged(w,h,oldw,oldh)
        board.layoutParams=FrameLayout.LayoutParams(LayoutParams.MATCH_PARENT,max(h,(w*2048f/1152).roundToInt()))
    }
    override fun onLayout(changed:Boolean,l:Int,t:Int,r:Int,b:Int) {
        super.onLayout(changed,l,t,r,b)
        val cardWidth=min(width*0.83f,min(dp(500f).toFloat(),height*0.90f*1200/1240))
        val cardHeight=cardWidth*1240/1200
        val x=(width-cardWidth)/2; val y=height/2f-cardHeight/2
        gateArtwork.layout(x.roundToInt(),y.roundToInt(),(x+cardWidth).roundToInt(),(y+cardHeight).roundToInt())
        val tap=RectF(x+cardWidth*375/1200,y+cardHeight*930/1240,
            x+cardWidth*825/1200,y+cardHeight*1083/1240)
        if(tap.height()<dp(48f))tap.inset(0f,-(dp(48f)-tap.height())/2)
        buy.layout(tap.left.roundToInt(),tap.top.roundToInt(),tap.right.roundToInt(),tap.bottom.roundToInt())
        if(changed && gateVisible) post { applyBlur(true) }
    }
    override fun onMeasure(w:Int,h:Int) {
        super.onMeasure(w,h)
        val cardWidth=min(measuredWidth*0.83f,min(dp(500f).toFloat(),measuredHeight*0.90f*1200/1240)).roundToInt()
        gateArtwork.measure(MeasureSpec.makeMeasureSpec(cardWidth,MeasureSpec.EXACTLY),MeasureSpec.makeMeasureSpec(cardWidth*1240/1200,MeasureSpec.EXACTLY))
    }
    override fun onAttachedToWindow() { super.onAttachedToWindow(); handler.post(pulse); if(!preview) { refresh(); measurePing() } }
    override fun onDetachedFromWindow() { handler.removeCallbacks(pulse); super.onDetachedFromWindow() }
    fun dispose() { disposed=true; handler.removeCallbacksAndMessages(null); network.shutdownNow(); backdrop.setImageDrawable(null) }
    fun pause() { handler.removeCallbacks(pulse) }
    fun resume() {
        if(disposed)return
        handler.removeCallbacks(pulse);handler.post(pulse)
        if(!preview) { refresh();measurePing() }
    }
    fun handleBack(): Boolean {
        if(page!=null) { pageView.removeAllViews();page=null; update(); return true }
        return gateVisible
    }
    private fun update() {
        val elapsed=SystemClock.elapsedRealtime()
        val active=snapshot?.active(elapsed)==true
        artwork.dark=dark; artwork.snapshot=snapshot; artwork.pingMs=ping; artwork.preview=preview
        val runtime=VpnRuntime.snapshot
        if(!preview && runtime.state!=lastVpnState) {
            lastVpnState=runtime.state
            if(runtime.state.startsWith("Не ") || runtime.state.startsWith("Ошибка") || runtime.state.startsWith("Войдите") || runtime.state.startsWith("Подписка"))
                errorLabel.text=runtime.state
        }
        artwork.powerLabel=if(preparing)"Подготовка…" else if(!preview && runtime.running) { if(runtime.handshake>0)"Выключить" else "Подключение…" } else "Включить"
        power.contentDescription=if(!preview && runtime.running)"Отключить VPN" else "Включить VPN"
        artwork.contentDescription="Подписка: ${snapshot?.subscription?.plan ?: "не загружена"}. Срок: ${snapshot?.remaining(elapsed) ?: "не загружен"}. Германия. ${ping?.let { "$it миллисекунд" } ?: "Задержка не измерена"}."
        artwork.importantForAccessibility=IMPORTANT_FOR_ACCESSIBILITY_YES
        artwork.invalidate()
        errorLabel.setTextColor(if(dark)Color.LTGRAY else Color.DKGRAY)
        gateArtwork.dark=dark; gateArtwork.invalidate()
        setBackgroundColor(if(dark)Color.BLACK else Color.WHITE)
        if(page!=null) { scroll.visibility=GONE; overlay.visibility=GONE; backdrop.visibility=GONE; pageView.visibility=VISIBLE; return }
        pageView.visibility=GONE; scroll.visibility=VISIBLE
        val gate=snapshot!=null && !active
        val reveal=gate && overlay.visibility!=VISIBLE
        overlay.visibility=if(gate)VISIBLE else GONE
        if(reveal) {
            gateArtwork.animate().cancel()
            gateArtwork.alpha=0f;gateArtwork.scaleX=0.96f;gateArtwork.scaleY=0.96f
            gateArtwork.animate().alpha(1f).scaleX(1f).scaleY(1f).setDuration(220).start()
        }
        if(gate!=gateVisible) {
            gateVisible=gate; overlay.visibility=if(gate)VISIBLE else GONE
            scroll.importantForAccessibility=if(gate)IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS else IMPORTANT_FOR_ACCESSIBILITY_AUTO
            applyBlur(gate)
            if(gate)buy.requestFocus()
        }
        if(gate && Build.VERSION.SDK_INT<31 && backdrop.visibility!=VISIBLE)post { applyBlur(true) }
        if(!preview && gate && runtime.running) stopVpn()
    }
    private fun refresh() {
        if(preview) { note("Предпросмотр. Подписка не изменяется."); return }
        if(refreshing || disposed)return
        refreshing=true; lastRefresh=SystemClock.elapsedRealtime(); errorLabel.text="Обновление подписки…"
        network.execute {
            val result=runCatching {
                val own=HomeApi.fetch(base,token,installation)
                DeviceAccess.withCurrent(activity,base,session?.accountId.orEmpty(),own)
            }
            handler.post {
                if(disposed)return@post
                refreshing=false
                result.onSuccess { snapshot=it; errorLabel.text=""; update();measurePing() }.onFailure {
                    errorLabel.text="Не удалось обновить подписку. Нажмите ↻ для повтора."
                    if((it is HomeApiException && it.code==401)||(it is AuthApiException && it.status==401)) { stopVpn(); signedOut() }
                }
            }
        }
    }
    private var measuring=false
    private fun measurePing(explain:Boolean=false) {
        if(explain) note("Задержка до VPS по HTTPS: до 100 мс — хорошая, выше — высокая.")
        if(preview || disposed || measuring)return
        measuring=true
        network.execute { val value=HomeApi.latency(base); handler.post { if(!disposed) { measuring=false; ping=value; update() } } }
    }
    private fun power() {
        if(preview) { note("Предпросмотр. Подключение VPN недоступно."); return }
        if(VpnRuntime.snapshot.running) { stopVpn(); return }
        val data=snapshot ?: run { refresh(); return }
        if(!data.active(SystemClock.elapsedRealtime())) { update(); return }
        if(!data.fresh(SystemClock.elapsedRealtime())) { refresh(); note("Обновите подписку перед подключением."); return }
        if(preparing||pendingConnect)return
        if(data.device==null) { note("Добавьте это устройство в подписку.");showPage("devices");return }
        preparing=true;errorLabel.text="Подготавливаем подключение…";update()
        val account=session?.accountId.orEmpty()
        network.execute {
            val result=runCatching {
                val ready=ManagedVpn.prepare(activity,base,account)
                val latest=DeviceAccess.withCurrent(activity,base,account,HomeApi.fetch(base,token,installation))
                ready to latest
            }
            handler.post {
                if(disposed)return@post
                preparing=false
                result.onSuccess { (ready,latest)->
                    if(!AuthApi.matches(base,account))return@onSuccess
                    managedReady=ready;snapshot=latest;errorLabel.text="";pendingConnect=true;update()
                    if(Build.VERSION.SDK_INT>=33 && activity.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)
                        activity.requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS),910)
                    else prepareVpn()
                }.onFailure {errorLabel.text=ManagedVpn.message(it)}
                update()
            }
        }
    }
    private fun prepareVpn() {
        val permission=VpnService.prepare(activity)
        if(permission!=null) { @Suppress("DEPRECATION") activity.startActivityForResult(permission,909) }
        else startVpn()
    }
    private fun startVpn() {
        if(!pendingConnect)return
        pendingConnect=false
        val ready=managedReady?:return
        if(!AuthApi.matches(base,ready.scope.account))return
        activity.startForegroundService(Intent(activity,VpnConnectionService::class.java).setAction("managed-connect")
            .putExtra("account",ready.scope.account).putExtra("device",ready.scope.device).putExtra("request",ready.requestId))
    }
    fun permissionResult(code:Int,allowed:Boolean) {
        if(code==910 && pendingConnect)prepareVpn()
        if(code==909) { if(allowed)startVpn() else pendingConnect=false }
    }
    private fun stopVpn() { if(VpnRuntime.snapshot.running)activity.startService(Intent(activity,VpnConnectionService::class.java).setAction("disconnect")) }
    private fun changeTheme() {
        dark=!dark
        activity.getSharedPreferences("appearance",Context.MODE_PRIVATE).edit().putBoolean("dark",dark).apply()
        update(); if(page!=null)showPage(page!!)
        if(gateVisible)post { applyBlur(true) }
    }
    private fun showPage(value:String) {
        page=value; pageView.removeAllViews()
        val ink=if(dark)Color.WHITE else Color.BLACK; val paper=if(dark)Color.BLACK else Color.WHITE
        pageView.setBackgroundColor(paper); pageView.setPadding(dp(24f),dp(32f),dp(24f),dp(32f))
        if(value=="devices") {
            pageView.setPadding(0,0,0,0)
            pageView.addView(DeviceManagerView(activity,base,session?.accountId.orEmpty(),dark,preview,{showPage("profile")},{refresh()}),LinearLayout.LayoutParams(-1,-1))
            update();return
        }
        fun label(value:String,size:Float) { pageView.addView(TextView(activity).apply { text=value; textSize=size; Manrope.apply(this,if(size>=26f)700 else 400); setTextColor(ink); gravity=Gravity.CENTER; setPadding(0,dp(10f),0,dp(10f)) }) }
        fun action(value:String,run:()->Unit) { pageView.addView(Button(activity).apply {
            text=value; isAllCaps=false; Manrope.apply(this,600); gravity=Gravity.CENTER; setTextColor(paper); background=GradientDrawable().apply { setColor(ink); cornerRadius=dp(14f).toFloat() }
            setPadding(dp(24f),0,dp(24f),0); setOnClickListener { run() }
        },LinearLayout.LayoutParams(LayoutParams.WRAP_CONTENT,dp(48f)).apply { topMargin=dp(16f); gravity=Gravity.CENTER_HORIZONTAL }) }
        label(when(value){"purchase"->"Покупка подписки";"profile"->"Профиль";else->"Настройки"},26f)
        if(value=="purchase") { label("Покупка подписки пока недоступна",17f);action("Активировать ключ или приглашение"){showPage("devices")} }
        if(value=="profile") {
            label(session?.username ?: "Предпросмотр",20f)
            action("Устройства и доступ"){showPage("devices")}
            action("Выйти") {
                if(preview) { signedOut(); return@action }
                stopVpn()
                network.execute { val result=runCatching { AuthApi.logout(base,token) }
                    handler.post { if(!disposed) { if(result.isSuccess)signedOut() else note("Не удалось выйти. Попробуйте позже.") } } }
            }
        }
        if(value=="settings")action(if(dark)"Светлая тема" else "Тёмная тема") { changeTheme() }
        if(preview && value=="purchase")action("Все предпросмотры") { signedOut() }
        action("Назад") { pageView.removeAllViews();page=null; update() }
        update()
    }
    private fun note(value:String) { Toast.makeText(activity,value,Toast.LENGTH_LONG).show() }
    private fun applyBlur(enabled:Boolean) {
        if(Build.VERSION.SDK_INT>=31) {
            board.setRenderEffect(if(enabled)RenderEffect.createBlurEffect(dp(14f).toFloat(),dp(14f).toFloat(),Shader.TileMode.CLAMP) else null)
        } else {
            if(!enabled) { backdrop.visibility=GONE; backdrop.setImageDrawable(null); return }
            if(board.width==0 || board.height==0) { post { applyBlur(true) }; return }
            val bitmap=Bitmap.createBitmap(max(1,board.width/6),max(1,board.height/6),Bitmap.Config.ARGB_8888)
            val canvas=Canvas(bitmap); canvas.scale(bitmap.width.toFloat()/board.width,bitmap.height.toFloat()/board.height); board.draw(canvas)
            val pixels=IntArray(bitmap.width*bitmap.height); bitmap.getPixels(pixels,0,bitmap.width,0,0,bitmap.width,bitmap.height)
            val output=IntArray(pixels.size)
            for(horizontal in listOf(true,false)) {
                val source=if(horizontal)pixels else output; val target=if(horizontal)output else pixels
                val rows=if(horizontal)bitmap.height else bitmap.width; val cols=if(horizontal)bitmap.width else bitmap.height
                for(row in 0 until rows) {
                    var red=0; var green=0; var blue=0
                    fun index(col:Int)=if(horizontal)row*bitmap.width+col.coerceIn(0,cols-1) else col.coerceIn(0,cols-1)*bitmap.width+row
                    for(col in -8..8) { val color=source[index(col)]; red+=Color.red(color); green+=Color.green(color); blue+=Color.blue(color) }
                    for(col in 0 until cols) {
                        target[index(col)]=Color.rgb(red/17,green/17,blue/17)
                        val before=source[index(col-8)]; val after=source[index(col+9)]
                        red+=Color.red(after)-Color.red(before); green+=Color.green(after)-Color.green(before); blue+=Color.blue(after)-Color.blue(before)
                    }
                }
            }
            bitmap.setPixels(pixels,0,bitmap.width,0,0,bitmap.width,bitmap.height)
            backdrop.setImageBitmap(bitmap); backdrop.visibility=VISIBLE
        }
    }
}
