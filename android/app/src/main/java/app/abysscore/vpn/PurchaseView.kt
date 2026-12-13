package app.abysscore.vpn

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.widget.*
import org.json.JSONObject
import java.util.concurrent.Executors
import kotlin.math.roundToInt

internal class PurchaseView(private val host:Activity,private val base:String,private val account:String,
    private val dark:Boolean,private val preview:Boolean,private val back:()->Unit,
    private val devices:()->Unit,private val changed:()->Unit):ScrollView(host){
    private val ink=if(dark)Color.WHITE else Color.BLACK
    private val paper=if(dark)Color.BLACK else Color.WHITE
    private val panel=if(dark)0xFF202020.toInt() else 0xFFF1F1F1.toInt()
    private val column=LinearLayout(host).apply{orientation=LinearLayout.VERTICAL;gravity=Gravity.CENTER_HORIZONTAL;setPadding(dp(20),dp(26),dp(20),dp(26))}
    private val worker=Executors.newSingleThreadExecutor()
    private var data:JSONObject?=null
    private var selected="standard"
    private var days=30
    private var busy=false
    private var closed=false
    private var notice=""
    private fun dp(value:Int)=(value*resources.displayMetrics.density).roundToInt()
    init{
        isFillViewport=true;setBackgroundColor(paper);addView(column)
        if(preview)data=fixture()
        render()
    }
    override fun onAttachedToWindow(){super.onAttachedToWindow();if(!preview&&data==null&&!busy)load()}
    override fun onDetachedFromWindow(){closed=true;worker.shutdownNow();super.onDetachedFromWindow()}
    private fun shape(color:Int)=GradientDrawable().apply{setColor(color);cornerRadius=dp(18).toFloat()}
    private fun rows(json:JSONObject?,name:String):List<JSONObject> = json?.optJSONArray(name)?.let{arr->(0 until arr.length()).mapNotNull{arr.optJSONObject(it)}}?:emptyList()
    private fun plans()=rows(data,"plans").filter{(it.optString("code")=="standard"&&it.optInt("keyLimit")==5)||(it.optString("code")=="family"&&it.optInt("keyLimit")==10)}
    private fun prices()=rows(data,"prices").filter{it.optString("planCode")==selected&&it.optInt("days") in listOf(7,14,30,60,90,180,360)&&it.optString("currency")=="RUB"&&it.optInt("amountMinor") in 1..100000000}.sortedBy{it.optInt("days")}
    private fun title(code:String)=when(code){"standard"->"STANDART";"family"->"FAMILY";"none"->"Нет подписки";else->code.uppercase()}
    private fun money(minor:Int):String=if(minor%100==0)"${minor/100} ₽" else "${minor/100},${(minor%100).toString().padStart(2,'0')} ₽"
    private fun status(value:String)=when(value){"pending"->"Ожидает оплаты";"confirmed"->"Оплата подтверждена";"cancelled"->"Отменён";"expired"->"Срок заказа истёк";else->"Неизвестный статус"}
    private fun label(value:String,size:Float=15f,bold:Boolean=false,parent:LinearLayout=column){
        parent.addView(TextView(host).apply{text=value;textSize=size;Manrope.apply(this,if(bold)700 else 400);setTextColor(ink);gravity=Gravity.CENTER;setPadding(dp(4),dp(7),dp(4),dp(7))},LinearLayout.LayoutParams(-1,-2))
    }
    private fun card():LinearLayout=LinearLayout(host).apply{orientation=LinearLayout.VERTICAL;background=shape(panel);setPadding(dp(12),dp(12),dp(12),dp(12));column.addView(this,LinearLayout.LayoutParams(-1,-2).apply{topMargin=dp(12)})}
    private fun button(value:String,parent:LinearLayout=column,enabled:Boolean=true,choice:Boolean=false,chosen:Boolean=false,run:()->Unit){
        val fill=if(choice&&!chosen)panel else ink
        parent.addView(Button(host).apply{text=value;isAllCaps=false;Manrope.apply(this,600);textSize=15f;gravity=Gravity.CENTER;setTextColor(if(choice&&!chosen)ink else paper);background=shape(fill);minHeight=dp(48);setPadding(dp(10),dp(8),dp(10),dp(8));isEnabled=enabled;alpha=if(enabled)1f else 0.45f;setOnClickListener{run()}},LinearLayout.LayoutParams(if(parent.orientation==LinearLayout.HORIZONTAL)0 else -1,-2,if(parent.orientation==LinearLayout.HORIZONTAL)1f else 0f).apply{topMargin=dp(6);if(parent.orientation==LinearLayout.HORIZONTAL){leftMargin=dp(3);rightMargin=dp(3)}})
    }
    private fun row(parent:LinearLayout)=LinearLayout(host).apply{orientation=LinearLayout.HORIZONTAL;gravity=Gravity.CENTER;parent.addView(this,LinearLayout.LayoutParams(-1,-2))}
    private fun render(){
        column.removeAllViews()
        label("Покупка подписки",26f,true)
        label(if(preview)"Предпросмотр — реальный заказ недоступен" else if(busy)"Выполняется запрос…" else notice)
        button("Назад",run=back)
        button("Активировать ключ или приглашение",run=devices)
        val state=data?.optJSONObject("subscription")
        if(state==null){button("Обновить",enabled=!busy&&!preview){load()};return}
        val current=state.optString("planCode","none")
        val lifetime=state.optBoolean("lifetime")
        val pending=rows(data,"orders").firstOrNull{it.optString("status")=="pending"}
        val summary=card()
        label("Моя подписка",18f,true,summary);label(title(current),20f,true,summary)
        if(current!="none")label(if(lifetime)"Бессрочно" else "Осталось дней: "+state.optInt("daysRemaining"),parent=summary)
        if(lifetime)label("Продление не требуется.",parent=summary)
        val offers=plans().filter{current=="none"||current==it.optString("code")}
        if(offers.none{it.optString("code")==selected})selected=offers.firstOrNull()?.optString("code")?:""
        if(!lifetime&&offers.isNotEmpty()){
            val picker=card();label("Выберите тариф",18f,true,picker)
            val group=row(picker)
            offers.forEach{p->val code=p.getString("code");button(title(code)+"\n"+p.getInt("keyLimit")+" устройств",group,!busy,true,selected==code){selected=code;days=30;render()}}
            val available=prices()
            if(available.none{it.optInt("days")==days})days=available.firstOrNull()?.optInt("days")?:0
            label("Срок подписки",18f,true,picker)
            available.chunked(2).forEach{items->val r=row(picker);items.forEach{p->val term=p.getInt("days");button("$term дн.\n"+money(p.getInt("amountMinor")),r,!busy,true,days==term){days=term;render()}}}
            val quote=available.firstOrNull{it.optInt("days")==days}
            val total=card();label("Итого",16f,false,total);label(quote?.let{money(it.getInt("amountMinor"))}?:"—",30f,true,total)
            label("Заказ действует 24 часа. Онлайн-оплата пока не подключена.",14f,false,total)
            button(if(current=="none")"Оформить заказ" else "Оформить продление",total,!preview&&!busy&&pending==null&&quote!=null){
                if(quote!=null)confirm("Создать заказ: "+title(selected)+", $days дн., "+money(quote.getInt("amountMinor"))+"? Деньги не списываются."){
                    val body=JSONObject().put("planCode",quote.getString("planCode")).put("days",quote.getInt("days")).put("amountMinor",quote.getInt("amountMinor")).put("currency",quote.getString("currency"))
                    load{DeviceAccess.account(base,account,"/v1/orders","POST",body)}
                }
            }
        }else if(!lifetime)label("Новый каталог недоступен для текущего тарифа. Обновите данные.")
        val history=card();label("Мои заказы",18f,true,history)
        val orders=rows(data,"orders")
        if(orders.isEmpty())label("Заказов пока нет",parent=history)
        orders.forEach{order->
            label(title(order.optString("planCode"))+" · "+order.optInt("days")+" дн. · "+money(order.optInt("amountMinor")),15f,true,history)
            label(status(order.optString("status")),parent=history)
            if(order.optString("status")=="pending"){
                label("Действует до "+order.optString("expiresAt").replace("T"," ").take(16)+" UTC",14f,false,history)
                button("Отменить заказ",history,!preview&&!busy){confirm("Отменить неоплаченный заказ?"){load{DeviceAccess.account(base,account,"/v1/orders/"+order.getString("id")+"/cancel","POST")}}}
            }
        }
        val events=card();label("История подписки",18f,true,events)
        val historyRows=rows(data,"events")
        if(historyRows.isEmpty())label("История пока пуста",parent=events)
        historyRows.forEach{event->val action=when(event.optString("kind")){"grant"->"Выдана";"renew"->"Продлена";"upgrade"->"Изменена";"cancel"->"Отменена";else->"Изменение"};label(action+" · "+event.optString("createdAt").take(10),parent=events)}
        button("Обновить",enabled=!preview&&!busy){load()}
    }
    private fun confirm(message:String,action:()->Unit){AlertDialog.Builder(host).setTitle("ABYSSCORE").setMessage(message).setNegativeButton("Отмена",null).setPositiveButton("Продолжить"){_,_->action()}.show()}
    private fun errorMessage(e:Throwable)=when((e as? AuthApiException)?.error){
        "price_changed"->"Цена изменилась. Проверьте обновлённую стоимость."
        "pending_order_exists"->"У вас уже есть неоплаченный заказ."
        "paid_plan_change_unavailable"->"Смена действующего тарифа через покупку пока недоступна."
        "lifetime_subscription_active"->"У вас бессрочная подписка."
        "order_unavailable"->"Заказ больше недоступен."
        "subscription_term_limit"->"Достигнут максимальный срок подписки."
        else->DeviceAccess.message(e)
    }
    private fun load(operation:(()->Any)?=null){
        if(closed||busy||preview)return
        busy=true;notice="";render()
        worker.execute{
            val mutation=runCatching{operation?.invoke()}
            val result=runCatching{DeviceAccess.account(base,account,"/v1/subscription/center")}
            host.runOnUiThread{
                if(closed)return@runOnUiThread
                busy=false
                result.onSuccess{data=it}.onFailure{data=null}
                notice=mutation.exceptionOrNull()?.let(::errorMessage)?:result.exceptionOrNull()?.let(::errorMessage)?:if(operation!=null)"Заказы обновлены" else ""
                render();changed()
            }
        }
    }
    private fun fixture():JSONObject {
        val standard=listOf(90,150,290,490,690,1190,2390)
        val family=listOf(180,300,490,690,890,1590,3190)
        val offers=org.json.JSONArray()
        listOf(7,14,30,60,90,180,360).forEachIndexed{idx,term->
            offers.put(JSONObject().put("planCode","standard").put("days",term).put("amountMinor",standard[idx]*100).put("currency","RUB"))
            offers.put(JSONObject().put("planCode","family").put("days",term).put("amountMinor",family[idx]*100).put("currency","RUB"))
        }
        return JSONObject("""{"subscription":{"planCode":"none","lifetime":false},"plans":[{"code":"standard","keyLimit":5},{"code":"family","keyLimit":10}],"orders":[],"events":[]}""").put("prices",offers)
    }
}
