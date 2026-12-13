package app.abysscore.vpn

import android.content.Context
import android.graphics.*
import android.os.SystemClock
import android.view.View
import kotlin.math.*

internal object HomeGraphics {
    fun squircle(rect: RectF): Path {
        val path = Path()
        for (i in 0..128) {
            val angle = i * 2.0 * PI / 128
            val x = cos(angle); val y = sin(angle)
            val px = rect.centerX() + rect.width()/2 * (sign(x)*abs(x).pow(0.45)).toFloat()
            val py = rect.centerY() + rect.height()/2 * (sign(y)*abs(y).pow(0.45)).toFloat()
            if (i == 0) path.moveTo(px,py) else path.lineTo(px,py)
        }
        path.close(); return path
    }
    fun icon(canvas: Canvas, rect: RectF, kind: String, ink: Int, paper: Int) {
        val state = canvas.save(); canvas.translate(rect.left,rect.top); canvas.scale(rect.width()/32,rect.height()/32)
        val p = Paint(Paint.ANTI_ALIAS_FLAG).apply { color=ink; strokeCap=Paint.Cap.ROUND; strokeJoin=Paint.Join.ROUND }
        fun stroke(width: Float=3f) { p.style=Paint.Style.STROKE; p.strokeWidth=width; p.color=ink }
        when (kind) {
            "power" -> { stroke(3.2f); canvas.drawArc(RectF(4f,4f,28f,28f),-55f,290f,false,p); canvas.drawLine(16f,2f,16f,16f,p) }
            "sun" -> { canvas.drawCircle(16f,16f,8f,p); stroke(2.4f)
                for(i in 0..7) { canvas.save(); canvas.rotate(i*45f,16f,16f); canvas.drawLine(16f,2f,16f,4f,p); canvas.restore() } }
            "moon" -> { canvas.drawCircle(15f,17f,12f,p); p.color=paper; canvas.drawCircle(21f,10f,12f,p) }
            "gauge" -> { stroke(2.8f); canvas.drawArc(RectF(3f,3f,29f,29f),135f,270f,false,p); canvas.drawLine(16f,17f,23f,10f,p) }
            "refresh" -> { stroke(2.8f); canvas.drawArc(RectF(4f,4f,28f,28f),200f,140f,false,p)
                canvas.drawLine(27f,3f,27f,11f,p); canvas.drawLine(20f,11f,27f,11f,p)
                canvas.drawArc(RectF(4f,4f,28f,28f),20f,140f,false,p)
                canvas.drawLine(5f,21f,5f,29f,p); canvas.drawLine(5f,21f,12f,21f,p) }
            "home" -> { val path=Path().apply { moveTo(3f,15f); lineTo(16f,3f); lineTo(29f,15f); lineTo(25f,15f)
                lineTo(25f,29f); lineTo(19f,29f); lineTo(19f,21f); lineTo(13f,21f); lineTo(13f,29f)
                lineTo(7f,29f); lineTo(7f,15f); close() }; canvas.drawPath(path,p) }
            "person", "key" -> { canvas.drawCircle(16f,9f,5.8f,p); canvas.drawRoundRect(RectF(7f,17f,25f,28f),6f,6f,p)
                if(kind=="key") { p.color=paper; canvas.drawCircle(24.5f,22f,7.5f,p)
                    p.style=Paint.Style.STROKE; p.strokeWidth=6f; canvas.drawLine(22f,26f,16f,32f,p)
                    p.style=Paint.Style.FILL; p.color=ink; canvas.drawCircle(25f,22f,6f,p)
                    canvas.drawPath(Path().apply { moveTo(23f,25f); lineTo(16f,32f); lineTo(16f,35f); lineTo(21f,35f)
                        lineTo(21f,32f); lineTo(24f,32f); lineTo(24f,29f); lineTo(27f,29f); lineTo(27f,25f); close() },p)
                    p.color=paper; canvas.drawCircle(27f,20f,1.3f,p) } }
            "settings" -> { for(i in 0..7) { canvas.save(); canvas.rotate(i*45f,16f,16f)
                    canvas.drawRoundRect(RectF(12.5f,2f,19.5f,11f),2f,2f,p); canvas.restore() }
                canvas.drawCircle(16f,16f,11.8f,p); p.color=paper; canvas.drawCircle(16f,16f,5.6f,p) }
        }
        canvas.restoreToCount(state)
    }
}

internal class HomeArtwork(context: Context) : View(context) {
    var dark = false
    var snapshot: HomeSnapshot? = null
    var pingMs: Int? = null
    var powerLabel = "Включить"
    var preview = false
    private val paint=Paint(Paint.ANTI_ALIAS_FLAG)
    override fun onDraw(canvas: Canvas) {
        val sx=width/1152f; val sy=height/2048f
        val ink=if(dark) Color.WHITE else Color.BLACK; val paper=if(dark) Color.BLACK else Color.WHITE
        canvas.drawColor(paper)
        val latencyColor=when { pingMs==null -> 0xFF888888.toInt(); pingMs!!<=100 -> 0xFF169C51.toInt(); else -> 0xFFE53935.toInt() }
        fun rect(x: Float,y: Float,w: Float,h: Float)=RectF(x*sx,y*sy,(x+w)*sx,y*sy+h*sx)
        fun text(value: String,x: Float,y: Float,size: Float,bold: Boolean=false,color: Int=ink,align: Paint.Align=Paint.Align.CENTER) {
            paint.style=Paint.Style.FILL; paint.color=color; paint.textSize=size*sx; paint.textAlign=align
            paint.typeface=Manrope.font(context,if(bold)700 else 400)
            canvas.drawText(value,x*sx,Manrope.baseline(paint,y*sy),paint)
        }
        fun row(label: String,value: String,y: Float) {
            paint.textSize=52*sx; paint.typeface=Manrope.font(context)
            val labelWidth=paint.measureText(label); paint.typeface=Manrope.font(context,700)
            val valueWidth=paint.measureText(value); val left=width/2-(labelWidth+valueWidth)/2
            text(label,left/sx,y,52f,align=Paint.Align.LEFT)
            text(value,(left+labelWidth)/sx,y,52f,true,align=Paint.Align.LEFT)
        }
        HomeGraphics.icon(canvas,rect(1013f,52f,86f,86f),if(dark)"sun" else "moon",ink,paper)
        paint.style=Paint.Style.FILL; paint.color=ink
        canvas.drawCircle(width/2f,512*sy,264*sx,paint)
        paint.style=Paint.Style.STROKE; paint.color=0xFFB4B4B4.toInt(); paint.strokeWidth=20*sx
        canvas.drawCircle(width/2f,512*sy,254*sx,paint)
        HomeGraphics.icon(canvas,RectF(472*sx,512*sy-104*sx,680*sx,512*sy+104*sx),"power",paper,ink)
        text(powerLabel,576f,890f,76f,true)
        row("Подписка: ",snapshot?.subscription?.plan ?: "—",1067f)
        row("Срок подписки: ",snapshot?.remaining(SystemClock.elapsedRealtime()) ?: "—",1137f)
        text("Протокол ${snapshot?.protocol ?: "AmneziaWG"}",260f,1280f,31f,align=Paint.Align.LEFT)
        HomeGraphics.icon(canvas,RectF(816*sx,1280*sy-29*sx,874*sx,1280*sy+29*sx),"gauge",latencyColor,paper)
        HomeGraphics.icon(canvas,RectF(959*sx,1280*sy-29*sx,1017*sx,1280*sy+29*sx),"refresh",ink,paper)
        val flag=rect(122f,1329f,110f,110f); val path=HomeGraphics.squircle(flag)
        val save=canvas.save(); canvas.clipPath(path)
        for((i,color) in listOf(Color.BLACK,0xFFDD0000.toInt(),0xFFFFCE00.toInt()).withIndex()) {
            paint.style=Paint.Style.FILL; paint.color=color
            canvas.drawRect(flag.left,flag.top+flag.height()*i/3,flag.right,flag.top+flag.height()*(i+1)/3+1,paint)
        }
        canvas.restoreToCount(save)
        paint.color=ink; paint.style=Paint.Style.STROKE; paint.strokeWidth=3*sx; canvas.drawPath(path,paint)
        paint.style=Paint.Style.FILL; paint.color=if(dark)0xFF333333.toInt() else 0xFFD9D9D9.toInt()
        canvas.drawRoundRect(rect(260f,1329f,770f,110f),42*sx,42*sx,paint)
        val countryCentre=flag.centerY()/sy
        text(snapshot?.countryName ?: "Германия",292f,countryCentre,52f,true,align=Paint.Align.LEFT)
        text(pingMs?.let { "$it мс" } ?: "— мс",998f,countryCentre,50f,color=latencyColor,align=Paint.Align.RIGHT)
        paint.color=ink; canvas.drawRoundRect(RectF(34*sx,1804*sy,1118*sx,height+180*sx),130*sx,130*sx,paint)
        val nav=listOf(216f to 200f,576f to 126f,936f to 126f)
        for((i,item) in nav.withIndex()) {
            val cx=item.first*sx; val radius=item.second*sx/2; val cy=1805*sy
            val badge=RectF(cx-radius,cy-radius,cx+radius,cy+radius)
            paint.color=paper; canvas.drawPath(HomeGraphics.squircle(badge),paint)
            paint.color=ink; paint.style=Paint.Style.STROKE; paint.strokeWidth=(if(i==0)8 else 5)*sx
            canvas.drawPath(HomeGraphics.squircle(badge),paint); paint.style=Paint.Style.FILL
            val inset=badge.width()*0.22f
            HomeGraphics.icon(canvas,RectF(badge.left+inset,badge.top+inset,badge.right-inset,badge.bottom-inset),
                listOf("home","person","settings")[i],ink,paper)
        }
        text("Главная",216f,1962f,48f,color=paper)
        text("Профиль",576f,1962f,48f,color=paper)
        text("Настройки",936f,1962f,48f,color=paper)
        if(preview) text("Предпросмотр",576f,55f,28f,color=0xFF888888.toInt())
    }
}

internal class SubscriptionGateArtwork(context: Context) : View(context) {
    var dark=false
    override fun onDraw(canvas: Canvas) {
        val save=canvas.save(); canvas.scale(width/1200f,height/1240f)
        val ink=if(dark)Color.WHITE else Color.BLACK; val paper=if(dark)Color.BLACK else Color.WHITE
        val p=Paint(Paint.ANTI_ALIAS_FLAG).apply { color=ink }
        canvas.drawPath(HomeGraphics.squircle(RectF(0f,120f,1200f,1240f)),p)
        p.color=paper; canvas.drawPath(HomeGraphics.squircle(RectF(480f,0f,720f,240f)),p)
        p.color=ink; p.style=Paint.Style.STROKE; p.strokeWidth=10f
        canvas.drawPath(HomeGraphics.squircle(RectF(480f,0f,720f,240f)),p); p.style=Paint.Style.FILL
        HomeGraphics.icon(canvas,RectF(500f,20f,700f,215f),"key",ink,paper)
        fun text(value: String,y: Float,size: Float,bold: Boolean,color: Int) {
            p.textAlign=Paint.Align.CENTER; p.color=color; p.textSize=size
            p.typeface=Manrope.font(context,if(bold)700 else 400)
            canvas.drawText(value,600f,Manrope.baseline(p,y),p)
        }
        text("У вас ещё нет",405f,96f,true,paper); text("подписки!",535f,96f,true,paper)
        val secondary=if(dark)0xFF737373.toInt() else 0xFFAAAAAA.toInt()
        text("Приобретите подписку чтобы пользоваться",710f,47f,false,secondary)
        text("сервисом VPN от ABYSSCORE",775f,47f,false,secondary)
        p.color=paper; canvas.drawPath(HomeGraphics.squircle(RectF(375f,930f,825f,1083f)),p)
        text("Купить",1006.5f,62f,true,ink)
        canvas.restoreToCount(save)
    }
}
