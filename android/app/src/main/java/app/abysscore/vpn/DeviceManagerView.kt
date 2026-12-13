package app.abysscore.vpn

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.PersistableBundle
import android.text.InputType
import android.view.Gravity
import android.widget.*
import org.json.JSONObject
import java.util.concurrent.Executors
import kotlin.math.roundToInt

internal class DeviceManagerView(private val host:Activity,private val base:String,private val account:String,
    private val dark:Boolean,private val preview:Boolean,private val back:()->Unit,private val changed:()->Unit):ScrollView(host){
    private val ink=if(dark)Color.WHITE else Color.BLACK
    private val paper=if(dark)Color.BLACK else Color.WHITE
    private val panel=if(dark)0xFF202020.toInt() else 0xFFF1F1F1.toInt()
    private val root=LinearLayout(host).apply {orientation=LinearLayout.VERTICAL;gravity=Gravity.CENTER_HORIZONTAL;setPadding(dp(20),dp(26),dp(20),dp(26))}
    private val work=Executors.newSingleThreadExecutor()
    private var closed=false
    private var busy=false
    private var info=JSONObject()
    private var invitations=JSONObject()
    private var local:JSONObject?=null
    private var secret:String?=null
    private var notice=""
    @Volatile private var profileStatus="VPN-профиль ещё не проверен."
    private var loaded=false
    private var previewLoaded=false
    private fun dp(n:Int)=(n*resources.displayMetrics.density).roundToInt()
    init {isFillViewport=true;setBackgroundColor(paper);addView(root);render()}
    override fun onAttachedToWindow(){super.onAttachedToWindow();if(!loaded&&!busy&&!preview)refresh()}
    override fun onDetachedFromWindow(){closed=true;secret=null;work.shutdownNow();super.onDetachedFromWindow()}
    private fun rounded(color:Int)=GradientDrawable().apply {setColor(color);cornerRadius=dp(18).toFloat()}
    private fun label(text:String,size:Float=15f,bold:Boolean=false,parent:LinearLayout=root){
        parent.addView(TextView(host).apply {this.text=text;textSize=size;Manrope.apply(this,if(bold)700 else 400);setTextColor(ink);gravity=Gravity.CENTER;setPadding(dp(8),dp(8),dp(8),dp(8))},LinearLayout.LayoutParams(-1,-2))
    }
    private fun button(text:String,parent:LinearLayout=root,allowBusy:Boolean=false,run:()->Unit){
        parent.addView(Button(host).apply {this.text=text;isAllCaps=false;Manrope.apply(this,600);textSize=15f;gravity=Gravity.CENTER;setTextColor(paper);background=rounded(ink);minHeight=dp(48);setPadding(dp(14),dp(8),dp(14),dp(8));isEnabled=allowBusy||(!busy&&!preview);setOnClickListener{run()}},LinearLayout.LayoutParams(-1,-2).apply{topMargin=dp(8)})
    }
    private fun card():LinearLayout=LinearLayout(host).apply{orientation=LinearLayout.VERTICAL;background=rounded(panel);setPadding(dp(12),dp(12),dp(12),dp(12));root.addView(this,LinearLayout.LayoutParams(-1,-2).apply{topMargin=dp(14)})}
    private fun rows(json:JSONObject,key:String):List<JSONObject> = json.optJSONArray(key)?.let {arr->(0 until arr.length()).mapNotNull{arr.optJSONObject(it)}}?:emptyList()
    private fun render(){
        root.removeAllViews()
        label("Устройства и доступ",26f,true)
        label(if(preview)"Предпросмотр — операции недоступны" else if(busy)"Выполняется запрос…" else notice)
        button("Назад",allowBusy=true,run=back)
        if(preview&&!previewLoaded){
            info=JSONObject("""{"deviceLimit":10,"hasKey":true,"keyVersion":2,"devices":[{"id":"preview1","name":"Мой телефон","recipientUsername":"Владелец"},{"id":"preview2","name":"Android","recipientUsername":"Участник"}],"receivedDevices":[]}""")
            previewLoaded=true;loaded=true
        }
        if(!loaded){button("Обновить"){refresh()};return}
        val owned=rows(info,"devices");val received=rows(info,"receivedDevices");val limit=info.optInt("deviceLimit")
        val summary=card();label("Моя подписка",18f,true,summary);label("Занято ${owned.size} из $limit · Свободно ${(limit-owned.size).coerceAtLeast(0)}",15f,false,summary)
        label(if(local!=null)"Это устройство: активировано" else "Это устройство: не активировано",15f,true,summary)
        if(secret!=null){
            val c=card();label("Код показан один раз",15f,true,c);label(secret.orEmpty(),16f,true,c)
            button("Копировать",c){
                val clip=ClipData.newPlainText("ABYSSCORE",secret.orEmpty())
                if(Build.VERSION.SDK_INT>=33)clip.description.extras=PersistableBundle().apply{putBoolean("android.content.extra.IS_SENSITIVE",true)}
                (host.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(clip)
            }
            button("Скрыть код",c){secret=null;render()}
        }
        val profile=card();label("Персональный VPN-профиль",18f,true,profile)
        label(profileStatus,parent=profile)
        if(local!=null){
            button("Запросить VPN-профиль",profile){mutate{profileStatus=ManagedVpnProfile.inspect(host,base,account,true);null}}
            button("Проверить VPN-профиль",profile){mutate{profileStatus=ManagedVpnProfile.inspect(host,base,account,false);null}}
        }else label("Активируйте устройство перед запросом профиля.",parent=profile)
        val controls=card()
        label(if(info.optBoolean("hasKey"))"Ключ доступа · формат ${info.optInt("keyVersion")}" else "Ключ ещё не создан",16f,true,controls)
        if(limit>0){
            button(if(info.optBoolean("hasKey"))"Перевыпустить ключ" else "Создать ключ",controls){issueKey()}
            button("Создать приглашение",controls){confirm("Новое приглашение аннулирует предыдущий неиспользованный код."){mutate {DeviceAccess.account(base,account,"/v1/access/invitations","POST").getString("key")}}}
        }
        button("Активировать свой ключ",controls){activate(false)}
        button("Принять приглашение",controls){activate(true)}
        val ownCard=card();label("Устройства моей подписки",18f,true,ownCard)
        if(owned.isEmpty())label("Нет устройств",parent=ownCard)
        owned.forEach{item->label(item.optString("name")+" · "+item.optString("recipientUsername","—").let{if(it=="null")"Старое устройство" else it},parent=ownCard);button("Удалить устройство",ownCard){remove(item)}}
        val receivedCard=card();label("Полученный доступ",18f,true,receivedCard)
        if(received.isEmpty())label("Нет полученных приглашений",parent=receivedCard)
        received.forEach{item->label(item.optString("name")+" · "+if(item.optBoolean("entitled"))"Доступ активен" else "Доступ недоступен",parent=receivedCard);button("Отказаться от доступа",receivedCard){remove(item)}}
        val invites=card();label("История приглашений",18f,true,invites)
        rows(invitations,"invitations").forEach{item->
            val status=when(item.optString("status")){"pending"->"Ожидает активации";"consumed"->"Использовано";"revoked"->"Отозвано";else->"Истекло"}
            label(status+" · "+item.optString("expiresAt").take(10),parent=invites)
            if(item.optString("status")=="pending")button("Отозвать",invites){confirm("Отозвать приглашение?"){mutate{DeviceAccess.account(base,account,"/v1/access/invitations/"+item.getString("id"),"DELETE");null}}}
        }
        button("Обновить"){refresh()}
    }
    private fun confirm(text:String,run:()->Unit){AlertDialog.Builder(host).setTitle("ABYSSCORE").setMessage(text).setNegativeButton("Отмена",null).setPositiveButton("Продолжить"){_,_->run()}.show()}
    private fun field(hint:String,password:Boolean=false)=EditText(host).apply{this.hint=hint;setSingleLine(true);Manrope.apply(this);inputType=if(password)InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD else InputType.TYPE_CLASS_TEXT;gravity=Gravity.CENTER_VERTICAL;minHeight=dp(48)}
    private fun issueKey(){
        val box=LinearLayout(host).apply{orientation=LinearLayout.VERTICAL;setPadding(dp(20),0,dp(20),0)}
        val password=field("Текущий пароль",true);val otp=field("Код 2FA (если включён)");otp.inputType=InputType.TYPE_CLASS_NUMBER;box.addView(password);box.addView(otp)
        AlertDialog.Builder(host).setTitle("Выдать новый ключ").setMessage("Старый ключ перестанет действовать. Устройства сохранятся.").setView(box).setNegativeButton("Отмена",null).setPositiveButton("Выдать"){_,_->
            val payload=JSONObject().put("currentPassword",password.text.toString())
            if(otp.text.isNotBlank())payload.put("otp",otp.text.toString())
            password.text.clear();otp.text.clear()
            mutate{DeviceAccess.account(base,account,"/v1/access/key","POST",payload).getString("accessKey")}
        }.show()
    }
    private fun activate(invite:Boolean){
        val box=LinearLayout(host).apply{orientation=LinearLayout.VERTICAL;setPadding(dp(20),0,dp(20),0)}
        val code=field("24 символа");val name=field("Название устройства").apply{setText(Build.MODEL.take(80))};box.addView(code);box.addView(name)
        AlertDialog.Builder(host).setTitle(if(invite)"Принять приглашение" else "Активировать ключ").setView(box).setNegativeButton("Отмена",null).setPositiveButton("Активировать"){_,_->
            val key=code.text.toString().trim();val deviceName=name.text.toString().trim();code.text.clear()
            if(!key.matches(Regex("[A-Z0-9]{24}"))||deviceName.isBlank()){notice="Введите 24 заглавные латинские буквы и цифры и название устройства.";render()}
            else mutate{DeviceAccess.activate(host,base,account,key,invite,deviceName);null}
        }.show()
    }
    private fun remove(item:JSONObject){confirm("Удалить устройство «"+item.optString("name")+"»? Его VPN-доступ будет отозван."){mutate{DeviceAccess.account(base,account,"/v1/access/devices/"+item.getString("id"),"DELETE");null}}}
    private fun refresh()=mutate{null}
    private fun mutate(operation:()->String?){
        if(busy||closed||preview)return
        busy=true;notice="";secret=null;render()
        work.execute{
            var generated:String?=null
            val operationResult=runCatching{generated=operation()}
            val result=runCatching{
                Triple(DeviceAccess.account(base,account,"/v1/access"),DeviceAccess.account(base,account,"/v1/access/invitations"),DeviceAccess.current(host,base,account))
            }
            host.runOnUiThread{
                if(closed)return@runOnUiThread
                busy=false;secret=generated
                result.onSuccess{info=it.first;invitations=it.second;local=it.third;loaded=true}
                notice=operationResult.exceptionOrNull()?.let(DeviceAccess::message)?:result.exceptionOrNull()?.let(DeviceAccess::message)?:"Данные обновлены"
                render();changed()
            }
        }
    }
}
