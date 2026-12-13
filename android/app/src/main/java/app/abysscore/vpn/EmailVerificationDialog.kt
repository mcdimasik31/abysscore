package app.abysscore.vpn

import android.app.Activity
import android.app.Dialog
import android.graphics.*
import android.os.*
import android.text.*
import android.view.*
import android.view.inputmethod.InputMethodManager
import android.content.Context
import android.widget.*
import java.util.concurrent.ExecutorService
import kotlin.math.*

/** A real six-digit field supports paste, deletion and accessibility; cells are only its visual presentation. */
class EmailVerificationDialog(private val activity:Activity,private val source:View,
    private val worker:ExecutorService,private val dark:Boolean,private var challenge:RegistrationChallenge,
    private val verified:(AuthReply)->Unit,private val cancelled:()->Unit,
    private val preview:Boolean=false):Dialog(activity) {
    private val handler=Handler(Looper.getMainLooper())
    private var busy=false
    private var status=""
    private var code=""
    private var deadline=challenge.receivedAt+max(0,challenge.expiresAt-challenge.serverNow)
    private var fallback:Bitmap?=null
    private val artwork=CodeArtwork(activity)
    private val input=EditText(activity)
    private val confirm=Button(activity)
    private val cancel=Button(activity)
    private val resend=Button(activity)
    private fun canResend()=SystemClock.elapsedRealtime() in (deadline-840000) until deadline
    private val root=object:FrameLayout(activity) {
        override fun onLayout(changed:Boolean,l:Int,t:Int,r:Int,b:Int) {
            super.onLayout(changed,l,t,r,b)
            val w=min(width*.88f,height*.94f*1200/1360);val h=w*1360/1200
            val x=(width-w)/2;val y=max(0f,(height-h)/2)
            fun place(view:View,left:Float,top:Float,right:Float,bottom:Float) {
                view.layout((x+left*w/1200).roundToInt(),(y+top*h/1360).roundToInt(),
                    (x+right*w/1200).roundToInt(),(y+bottom*h/1360).roundToInt())
            }
            artwork.layout(x.roundToInt(),y.roundToInt(),(x+w).roundToInt(),(y+h).roundToInt())
            place(input,120f,510f,1080f,655f);place(confirm,370f,855f,830f,1015f)
            place(cancel,180f,1030f,1020f,1135f);place(resend,140f,1140f,1060f,1240f)
        }
    }
    private val tick=object:Runnable {
        override fun run() {
            if(!isShowing)return
            resend.isEnabled=!busy && canResend()
            if(!busy && SystemClock.elapsedRealtime()>=deadline && status.isEmpty())status="Код истёк. Отмените и повторите регистрацию."
            artwork.invalidate();handler.postDelayed(this,1000)
        }
    }
    init {
        check(!preview || BuildConfig.DEBUG)
        requestWindowFeature(Window.FEATURE_NO_TITLE)
        setCancelable(false);setCanceledOnTouchOutside(false)
        root.addView(artwork)
        input.apply {
            contentDescription="Код подтверждения почты из 6 цифр"
            inputType=android.text.InputType.TYPE_CLASS_NUMBER
            filters=arrayOf(InputFilter.LengthFilter(6))
            setSingleLine(true);Manrope.apply(this);gravity=Gravity.CENTER;setBackgroundColor(Color.TRANSPARENT);setTextColor(Color.TRANSPARENT)
            isCursorVisible=false;isSaveEnabled=false;importantForAutofill=View.IMPORTANT_FOR_AUTOFILL_YES
            imeOptions=android.view.inputmethod.EditorInfo.IME_ACTION_DONE
            addTextChangedListener(object:TextWatcher {
                override fun beforeTextChanged(s:CharSequence?,start:Int,count:Int,after:Int) {}
                override fun onTextChanged(s:CharSequence?,start:Int,before:Int,count:Int) { code=s.toString();artwork.invalidate() }
                override fun afterTextChanged(s:Editable?) {}
            })
            setOnEditorActionListener { _,action,_ -> if(action==android.view.inputmethod.EditorInfo.IME_ACTION_DONE){verify();true}else false }
        }
        input.filters=arrayOf(InputFilter.LengthFilter(6))
        input.keyListener=android.text.method.DigitsKeyListener.getInstance("0123456789")
        root.addView(input)
        confirm.contentDescription="Подтвердить почту";cancel.contentDescription="Отменить регистрацию";resend.contentDescription="Отправить код повторно";resend.isEnabled=false
        for(button in listOf(confirm,cancel,resend)) { button.setBackgroundColor(Color.TRANSPARENT);button.stateListAnimator=null;root.addView(button) }
        confirm.setOnClickListener { verify() };cancel.setOnClickListener { perform(false) };resend.setOnClickListener { resendCode() }
        setContentView(root)
        window?.apply {
            setBackgroundDrawableResource(android.R.color.transparent);clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND)
            setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        }
        setOnShowListener {
            window?.setLayout(WindowManager.LayoutParams.MATCH_PARENT,WindowManager.LayoutParams.MATCH_PARENT)
            blur(true);handler.post(tick)
            if(!preview)input.postDelayed({
                if(isShowing) { input.requestFocus();(activity.getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager).showSoftInput(input,InputMethodManager.SHOW_IMPLICIT) }
            },250)
        }
    }
    private fun verify() {
        if(code.length!=6) { status="Введите код из 6 цифр.";artwork.invalidate();return }
        if(SystemClock.elapsedRealtime()>=deadline){status="Код истёк. Повторите регистрацию.";artwork.invalidate();return}
        perform(true)
    }
    private fun resendCode() {
        if(busy || !canResend())return
        if(preview){status="Предпросмотр. Письмо не отправляется.";artwork.invalidate();return}
        busy=true;status="Подождите…";input.isEnabled=false;confirm.isEnabled=false;cancel.isEnabled=false;resend.isEnabled=false;artwork.invalidate()
        worker.execute {
            val result=runCatching {AuthApi.resend(activity.getString(R.string.api_base_url),challenge.verificationId)}
            activity.runOnUiThread {
                if(!isShowing || activity.isDestroyed)return@runOnUiThread
                busy=false;input.isEnabled=true;confirm.isEnabled=true;cancel.isEnabled=true
                result.onSuccess {
                    challenge=it;deadline=it.receivedAt+max(0,it.expiresAt-it.serverNow)
                    input.setText("");status="Новый код отправлен."
                }.onFailure {
                    status=if(it is IllegalStateException || it is IllegalArgumentException)it.message.orEmpty()
                        else "Нет связи с сервером. Попробуйте ещё раз."
                }
                resend.isEnabled=canResend();artwork.invalidate();input.announceForAccessibility(status)
            }
        }
    }
    private fun perform(check:Boolean) {
        if(busy)return
        if(preview){if(!check){dismiss();cancelled()}else{status="Предпросмотр. Письмо не отправляется.";artwork.invalidate()};return}
        busy=true;status="Подождите…";input.isEnabled=false;confirm.isEnabled=false;cancel.isEnabled=false;resend.isEnabled=false;artwork.invalidate()
        val value=code
        worker.execute {
            val result=runCatching {
                val base=activity.getString(R.string.api_base_url)
                if(check)AuthApi.verify(base,challenge.verificationId,value)
                else { AuthApi.cancel(base,challenge.verificationId);null }
            }
            activity.runOnUiThread {
                if(!isShowing || activity.isDestroyed)return@runOnUiThread
                busy=false;input.isEnabled=true;confirm.isEnabled=true;cancel.isEnabled=true;resend.isEnabled=canResend()
                result.onSuccess { reply -> dismiss();if(reply!=null)verified(reply) else cancelled() }.onFailure {
                    status=if(it is IllegalStateException || it is IllegalArgumentException)it.message.orEmpty()
                        else "Нет связи с сервером. Попробуйте ещё раз."
                    artwork.invalidate();input.announceForAccessibility(status)
                }
            }
        }
    }
    override fun dismiss() {
        handler.removeCallbacksAndMessages(null);blur(false);super.dismiss()
        code="";input.setText("")
    }
    private fun blur(enabled:Boolean) {
        source.importantForAccessibility=if(enabled)View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS else View.IMPORTANT_FOR_ACCESSIBILITY_AUTO
        val content=activity.findViewById<ViewGroup>(android.R.id.content)
        val original=content.getChildAt(0) ?: return
        if(Build.VERSION.SDK_INT>=31) {
            original.setRenderEffect(if(enabled)RenderEffect.createBlurEffect(18f*activity.resources.displayMetrics.density,18f*activity.resources.displayMetrics.density,Shader.TileMode.CLAMP) else null)
        } else if(enabled && original.width>0 && original.height>0) {
            fallback=Bitmap.createBitmap(max(1,original.width/12),max(1,original.height/12),Bitmap.Config.ARGB_8888).also { bitmap ->
                val canvas=Canvas(bitmap);canvas.scale(bitmap.width.toFloat()/original.width,bitmap.height.toFloat()/original.height);original.draw(canvas)
                root.background=android.graphics.drawable.BitmapDrawable(activity.resources,bitmap).apply { isFilterBitmap=true }
            }
            original.visibility=View.INVISIBLE
        } else {original.visibility=View.VISIBLE;root.background=null;fallback=null}
    }
    private inner class CodeArtwork(context:Context):View(context) {
        private val paint=Paint(Paint.ANTI_ALIAS_FLAG)
        init {contentDescription="Подтверждение почты. Введите код.";importantForAccessibility=View.IMPORTANT_FOR_ACCESSIBILITY_YES}
        override fun onDraw(canvas:Canvas) {
            val save=canvas.save();canvas.scale(width/1200f,height/1360f)
            val paper=if(dark)Color.WHITE else Color.BLACK;val ink=if(dark)Color.BLACK else Color.WHITE
            paint.style=Paint.Style.FILL;paint.color=paper
            canvas.drawPath(HomeGraphics.squircle(RectF(0f,125f,1200f,1360f)),paint)
            paint.color=ink;canvas.drawPath(HomeGraphics.squircle(RectF(478f,5f,722f,250f)),paint)
            paint.style=Paint.Style.STROKE;paint.strokeWidth=8f;paint.color=paper
            canvas.drawPath(HomeGraphics.squircle(RectF(478f,5f,722f,250f)),paint);paint.style=Paint.Style.FILL
            val shield=Path().apply {moveTo(600f,43f);lineTo(679f,85f);cubicTo(679f,160f,652f,192f,600f,218f);cubicTo(548f,192f,521f,160f,521f,85f);close()}
            canvas.drawPath(shield,paint);paint.color=ink;paint.style=Paint.Style.STROKE;paint.strokeWidth=16f
            val check=Path().apply {moveTo(573f,134f);lineTo(593f,154f);lineTo(630f,115f)};canvas.drawPath(check,paint);paint.style=Paint.Style.FILL
            fun text(value:String,y:Float,size:Float,bold:Boolean=false,color:Int=ink) {
                paint.color=color;paint.textSize=size;paint.textAlign=Paint.Align.CENTER;paint.typeface=Manrope.font(context,if(bold)700 else 400)
                canvas.drawText(value,600f,Manrope.baseline(paint,y),paint)
            }
            text("Введите код",405f,94f,true)
            for(i in 0..5) {
                val x=125f+i*147f+if(i>=3)74f else 0f
                paint.color=ink;canvas.drawPath(HomeGraphics.squircle(RectF(x,513f,x+138f,651f)),paint)
                paint.color=if(i<code.length)paper else if(dark)0xFF666666.toInt() else 0xFFAAAAAA.toInt()
                paint.textSize=96f;paint.textAlign=Paint.Align.CENTER;paint.typeface=Manrope.font(context,700)
                canvas.drawText(if(i<code.length)code[i].toString() else (i+1).toString(),x+69f,Manrope.baseline(paint,582f),paint)
            }
            text("−",582f,70f)
            text("Код отправлен на указанную почту.",716f,42f,color=if(dark)Color.DKGRAY else Color.LTGRAY)
            val seconds=max(0,(deadline-SystemClock.elapsedRealtime())/1000)
            text("Действует ещё %02d:%02d".format(seconds/60,seconds%60),774f,42f,color=if(dark)Color.DKGRAY else Color.LTGRAY)
            paint.color=ink;canvas.drawPath(HomeGraphics.squircle(RectF(375f,858f,825f,1011f)),paint)
            text(if(busy)"Подождите…" else "Подтвердить",934.5f,57f,true,paper)
            text("Отменить регистрацию",1082.5f,55f,true)
            val wait=max(0,(deadline-840000-SystemClock.elapsedRealtime()+999)/1000)
            val resendLabel=if(seconds==0L)"Код истёк" else if(wait>0)"Отправить код через $wait с" else "Отправить код повторно"
            text(resendLabel,1190f,43f,true,if(canResend() && !busy)ink else if(dark)Color.DKGRAY else Color.LTGRAY)
            if(status.isNotEmpty()) {
                paint.textSize=28f;paint.typeface=Manrope.font(context)
                val statusSize=min(28f,28f*1000f/max(1000f,paint.measureText(status)))
                text(status,1305f,statusSize,color=if(dark)Color.DKGRAY else Color.LTGRAY)
            }
            canvas.restoreToCount(save)
        }
    }
}
