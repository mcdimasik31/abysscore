package app.abysscore.vpn

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.InputType
import android.util.Patterns
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.inputmethod.InputMethodManager
import android.view.inputmethod.EditorInfo
import android.content.Context
import android.widget.*
import java.util.concurrent.ExecutorService
import kotlin.math.max
import kotlin.math.min

class AuthForm(
    private val activity: Activity,
    private val worker: ExecutorService,
    private var dark: Boolean,
    private val themeChanged: (Boolean) -> Unit,
    private val authenticated: (AuthReply) -> Unit = {},
    initialLogin: Boolean = false
) : ScrollView(activity) {
    private var verification: EmailVerificationDialog? = null
    private var login = initialLogin
    private var otpRequired=false
    private var otpValue=""
    private var otpField:EditText?=null
    private var busy = false
    private var session: AuthReply? = null
    private var emailValue = ""
    private var usernameValue = ""
    private var passwordValue = ""
    private var emailField: EditText? = null
    private var usernameField: EditText? = null
    private var passwordField: EditText? = null
    private lateinit var message: TextView
    private var notice = ""
    private val ink get() = if (dark) Color.WHITE else Color.BLACK
    private val paper get() = if (dark) Color.BLACK else Color.WHITE
    private val prefs = activity.getSharedPreferences("appearance", Context.MODE_PRIVATE)

    init {
        isFillViewport = true
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            setOnApplyWindowInsetsListener { _, insets ->
                setPadding(0, 0, 0, insets.getInsets(android.view.WindowInsets.Type.ime()).bottom)
                insets
            }
        }
        clipToPadding = false
        render()
    }
    private fun dp(value: Float) = (value * resources.displayMetrics.density).toInt()
    private fun rounded(color: Int, radius: Float) = GradientDrawable().apply {
        setColor(color); cornerRadius = dp(radius).toFloat()
    }
    private fun capture() {
        emailField?.let { emailValue = it.text.toString() }
        usernameField?.let { usernameValue = it.text.toString() }
        passwordField?.let { passwordValue = it.text.toString() }
        otpField?.let { otpValue=it.text.toString() }
    }
    private fun text(value: String, size: Float, bold: Boolean = false) = TextView(activity).apply {
        text = value; setTextColor(ink); textSize = size
        Manrope.apply(this, if (bold) 700 else 400)
        gravity = Gravity.CENTER
    }
    private fun render() {
        removeAllViews()
        emailField = null; usernameField = null; passwordField = null; otpField=null
        setBackgroundColor(paper)
        val root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20f), dp(12f), dp(20f), dp(32f))
        }
        addView(root, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))
        val toolbar = LinearLayout(activity).apply { gravity = Gravity.END }
        val theme = FrameLayout(activity).apply {
            contentDescription = if (dark) "Включить светлую тему" else "Включить тёмную тему"
            isEnabled = !busy
            addView(AuthIcon(activity, if (dark) "sun" else "moon", ink, paper),
                FrameLayout.LayoutParams(dp(30f), dp(30f), Gravity.CENTER))
            setOnClickListener {
                capture(); dark = !dark
                prefs.edit().putBoolean("dark", dark).apply()
                themeChanged(dark); render()
            }
        }
        toolbar.addView(theme, LinearLayout.LayoutParams(dp(48f), dp(48f)))
        root.addView(toolbar)
        root.addView(Space(activity), LinearLayout.LayoutParams(1, dp(24f)))
        val logo = object : View(activity) {
            private val image = requireNotNull(activity.getDrawable(R.drawable.startup_logo)).mutate().apply { setTint(ink) }
            override fun onDraw(canvas: Canvas) {
                val save = canvas.save()
                canvas.scale(width / 601f, height / 463f)
                canvas.translate(-276f, -662f)
                image.setBounds(0, 0, 1152, 2048); image.draw(canvas)
                canvas.restoreToCount(save)
            }
        }
        root.addView(logo, LinearLayout.LayoutParams(dp(110f), dp(85f)).apply { gravity = Gravity.CENTER_HORIZONTAL })
        root.addView(text(if (session != null) "ABYSSCORE" else if (login) "АВТОРИЗАЦИЯ" else "РЕГИСТРАЦИЯ", 26f, true).apply { minHeight = dp(48f); setSingleLine(true); setAutoSizeTextTypeUniformWithConfiguration(18,26,1,TypedValue.COMPLEX_UNIT_SP) },
            LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, dp(48f)).apply { topMargin = dp(12f) })
        root.addView(Space(activity), LinearLayout.LayoutParams(1, dp(24f)))
        val form = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
        val screenWidth = resources.displayMetrics.widthPixels / resources.displayMetrics.density
        root.addView(form, LinearLayout.LayoutParams(dp(minOf(380f, max(0f, screenWidth - 40f), max(280f, screenWidth * 0.82f))), LayoutParams.WRAP_CONTENT).apply {
            gravity = Gravity.CENTER_HORIZONTAL
        })
        message = text(notice, 14f).apply {
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = if (notice.isEmpty()) GONE else VISIBLE
            setPadding(0, dp(8f), 0, dp(12f))
        }
        form.addView(message)
        if (session != null) {
            form.addView(text("Здравствуйте, ${session!!.username}", 20f, true))
            form.addView(text("Вы вошли в аккаунт", 16f))
            form.addView(action("Выйти") { logout() })
            addVpnCheck(form)
            return
        }
        emailField = null; usernameField = null; passwordField = null; otpField=null
        if (!login) emailField = field(form, "Укажите email", "Укажите почту", "email",
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS, emailValue)
        usernameField = field(form, if (login) "Логин" else "Придумайте логин",
            if (login) "Укажите свой логин или email" else "Укажите желаемый логин", "user",
            InputType.TYPE_CLASS_TEXT or (if (login) InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS else InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD), usernameValue)
        passwordField = field(form, if (login) "Пароль" else "Придумайте пароль",
            if (login) "Введите свой пароль" else "Укажите пароль от 8 символов", "lock",
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD, passwordValue)
        if(login && otpRequired) otpField=field(form,"Код аутентификатора","6 цифр","otp",
            InputType.TYPE_CLASS_NUMBER,otpValue).apply { filters=arrayOf(android.text.InputFilter.LengthFilter(6));importantForAutofill=View.IMPORTANT_FOR_AUTOFILL_NO }
        if (login) {
            val links = LinearLayout(activity).apply { gravity = Gravity.CENTER_VERTICAL }
            val recovery = text("Забыли пароль?", 14f).apply {
                minHeight = dp(44f); gravity = Gravity.CENTER_VERTICAL or Gravity.START
                setPadding(0, 0, 0, 0); isEnabled = !busy
                setOnClickListener { showPasswordRecovery() }
            }
            val register = text("Создать аккаунт", 14f).apply {
                minHeight = dp(44f); gravity = Gravity.CENTER_VERTICAL or Gravity.END
                setPadding(0, 0, 0, 0); isEnabled = !busy
                setOnClickListener { switchMode() }
            }
            links.addView(recovery, LinearLayout.LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f))
            links.addView(register, LinearLayout.LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(8f) })
            form.addView(links)
        } else {
            form.addView(text("Уже есть аккаунт?", 15f).apply {
                minHeight = dp(48f); isEnabled = !busy
                setOnClickListener { switchMode() }
            })
            form.addView(Space(activity), LinearLayout.LayoutParams(1, dp(16f)))
        }
        form.addView(action(if (busy) "Подождите…" else if (login) "Войти" else "Создать") { submit() },
            LinearLayout.LayoutParams(LayoutParams.WRAP_CONTENT, dp(48f)).apply { gravity = Gravity.CENTER_HORIZONTAL })
        addVpnCheck(form)
    }
    private fun switchMode() {
        if (busy) return
        capture()
        if (login && usernameValue.contains("@")) {
            emailValue = usernameValue.trim(); usernameValue = ""
        }
        passwordValue = ""; otpValue="";otpRequired=false;login = !login; notice = ""; render()
    }
    private fun showPasswordRecovery() {
        if (busy) return
        AlertDialog.Builder(android.view.ContextThemeWrapper(activity,
            if (dark) android.R.style.Theme_Material_Dialog_Alert else android.R.style.Theme_Material_Light_Dialog_Alert))
            .setTitle("Восстановление пароля")
            .setMessage("Восстановление пароля по email пока недоступно.")
            .setPositiveButton("Понятно", null)
            .show()
    }
    fun previewEmailVerification() {
        check(BuildConfig.DEBUG)
        val now=System.currentTimeMillis()
        verification=EmailVerificationDialog(activity,this,worker,dark,RegistrationChallenge("",now+900000,now),{}, {verification=null},preview=true)
        verification?.show()
    }
    private fun addVpnCheck(parent: LinearLayout) {
        if (!BuildConfig.DEBUG) return
        parent.addView(action("Проверить VPN") {
            activity.startActivity(android.content.Intent(activity, VpnDiagnosticsActivity::class.java))
        }, LinearLayout.LayoutParams(LayoutParams.WRAP_CONTENT, dp(48f)).apply {
            gravity = Gravity.CENTER_HORIZONTAL; topMargin = dp(24f)
        })
        parent.addView(action("Предпросмотр подтверждения почты") { previewEmailVerification() },
            LinearLayout.LayoutParams(LayoutParams.WRAP_CONTENT,dp(48f)).apply {gravity=Gravity.CENTER_HORIZONTAL;topMargin=dp(12f)})
        parent.addView(action("Предпросмотр главной") {
            activity.startActivity(android.content.Intent(activity,HomePreviewActivity::class.java))
        }, LinearLayout.LayoutParams(LayoutParams.WRAP_CONTENT,dp(48f)).apply {
            gravity=Gravity.CENTER_HORIZONTAL; topMargin=dp(12f)
        })
    }
    private fun field(parent: LinearLayout, title: String, hintText: String, icon: String, type: Int, initial: String): EditText {
        val row = LinearLayout(activity).apply { gravity = Gravity.CENTER_VERTICAL; minimumHeight = dp(40f) }
        val label = text(title, 17f).apply { gravity = Gravity.START or Gravity.CENTER_VERTICAL }
        row.addView(AuthIcon(activity, icon, ink, paper), LinearLayout.LayoutParams(dp(30f), dp(30f)))
        row.addView(label, LinearLayout.LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f).apply { leftMargin = dp(14f) })
        parent.addView(row, LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))
        val input = EditText(activity).apply {
            id = View.generateViewId()
            inputType = type
            setSingleLine(true); setText(initial); hint = hintText; textSize = 14f
            Manrope.apply(this); gravity = Gravity.START or Gravity.CENTER_VERTICAL; minHeight = dp(48f)
            setTextColor(ink); setHintTextColor(if (dark) 0xFFAAAAAA.toInt() else 0xFF666666.toInt())
            background = rounded(if (dark) 0xFF333333.toInt() else 0xFFD9D9D9.toInt(), 14f)
            setPadding(dp(12f), dp(8f), dp(12f), dp(8f))
            isEnabled = !busy; isSaveEnabled = false
            setAutofillHints(when (icon) { "email" -> AUTOFILL_HINT_EMAIL_ADDRESS; "lock" -> AUTOFILL_HINT_PASSWORD; else -> AUTOFILL_HINT_USERNAME })
            imeOptions = if (icon == "lock") EditorInfo.IME_ACTION_GO else EditorInfo.IME_ACTION_NEXT
            if (icon == "lock") setOnEditorActionListener { _, actionId, _ ->
                if (actionId == EditorInfo.IME_ACTION_GO) { submit(); true } else false
            }
            contentDescription = title
        }
        label.labelFor = input.id
        parent.addView(input, LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(6f); bottomMargin = dp(10f)
        })
        return input
    }
    private fun action(title: String, run: () -> Unit) = Button(activity).apply {
        text = title; isAllCaps = false; textSize = 18f
        Manrope.apply(this, 700); gravity = Gravity.CENTER
        setTextColor(paper); background = rounded(ink, 13f)
        setPadding(dp(16f), 0, dp(16f), 0); minHeight = dp(48f); minWidth = dp(94f)
        isEnabled = !busy
        setOnClickListener { run() }
    }
    private fun showError(value: String) {
        notice = value; message.text = value; message.visibility = VISIBLE
        message.announceForAccessibility(value)
        smoothScrollTo(0, 0)
    }
    private fun submit() {
        if (busy) return
        capture()
        val user = usernameValue.trim()
        val count = passwordValue.codePointCount(0, passwordValue.length)
        if (!login && !Patterns.EMAIL_ADDRESS.matcher(emailValue.trim()).matches()) { showError("Укажите корректный email."); return }
        if ((!login && !Regex("[A-Za-z0-9_]{3,32}").matches(user)) || (login && user.isEmpty())) {
            showError(if (login) "Укажите email или логин." else "Логин: 3–32 латинские буквы, цифры или подчёркивание."); return
        }
        if (passwordValue.toByteArray(Charsets.UTF_8).size > 256 || count < (if (login) 1 else 8)) { showError("Пароль: от 8 символов, максимум 256 байт."); return }
        if(login && otpRequired && !Regex("[0-9]{6}").matches(otpValue)) { showError("Введите код аутентификатора из 6 цифр.");return }
        (activity.getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager)
            .hideSoftInputFromWindow(windowToken, 0)
        val values = if (login) mapOf("identifier" to user, "password" to passwordValue)+(if(otpRequired)mapOf("otp" to otpValue) else emptyMap())
            else mapOf("email" to emailValue.trim(), "username" to user, "password" to passwordValue)
        val wasLogin = login
        busy = true; notice = ""; render()
        worker.execute {
            val result = runCatching {
                val base=context.getString(R.string.api_base_url)
                if(wasLogin)Pair<AuthReply?,RegistrationChallenge?>(AuthApi.request(base,true,values),null)
                else Pair<AuthReply?,RegistrationChallenge?>(null,AuthApi.register(base,values))
            }
            activity.runOnUiThread {
                if (!isAttachedToWindow || activity.isDestroyed) return@runOnUiThread
                busy = false
                result.onSuccess {
                    passwordValue = "";otpValue=""
                    if (wasLogin) { session = it.first; notice = ""; authenticated(requireNotNull(it.first)) }
                    else {
                        notice = "";render()
                        verification=EmailVerificationDialog(activity,this,worker,dark,requireNotNull(it.second),
                            { reply -> verification=null; authenticated(reply) },
                            { verification=null;notice="Регистрация отменена.";render() })
                        verification?.show()
                    }
                }.onFailure {
                    if(it is AuthApiException && (it.error=="otp_required" || it.error=="invalid_otp")) { otpRequired=true;otpValue="" }
                    notice = if (it is IllegalStateException || it is IllegalArgumentException) it.message.orEmpty()
                        else "Не удалось связаться с сервером. Попробуйте позже."
                }
                if(verification==null && isAttachedToWindow)render()
            }
        }
    }
    override fun onDetachedFromWindow() {
        verification?.dismiss();verification=null
        super.onDetachedFromWindow()
    }
    private fun logout() {
        if (busy) return
        val token = session?.token ?: return
        busy = true; render()
        worker.execute {
            val result = runCatching { AuthApi.logout(context.getString(R.string.api_base_url), token) }
            activity.runOnUiThread {
                if (!isAttachedToWindow || activity.isDestroyed) return@runOnUiThread
                busy = false
                if (result.isSuccess) { session = null; notice = ""; passwordValue = ""; render() }
                else { render(); showError("Не удалось выйти. Попробуйте позже.") }
            }
        }
    }
}

private class AuthIcon(context: Context, private val kind: String, private val ink: Int, private val paper: Int) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    override fun onDraw(canvas: Canvas) {
        val save = canvas.save(); canvas.scale(width / 32f, height / 32f)
        paint.color = ink; paint.style = Paint.Style.FILL
        if (kind == "sun") {
            canvas.drawCircle(16f, 16f, 8f, paint); paint.strokeWidth = 2.5f; paint.strokeCap = Paint.Cap.ROUND
            for (i in 0..7) {
                canvas.save(); canvas.rotate(i * 45f, 16f, 16f)
                canvas.drawLine(16f, 2f, 16f, 4f, paint); canvas.restore()
            }
        } else if (kind == "moon") {
            canvas.drawCircle(15f, 17f, 12f, paint)
            paint.color = paper; canvas.drawCircle(21f, 10f, 12f, paint)
        } else {
            canvas.drawRoundRect(RectF(1f, 1f, 31f, 31f), 8f, 8f, paint)
            paint.color = paper
            when (kind) {
                "email" -> {
                    canvas.drawRoundRect(RectF(7f, 9f, 25f, 23f), 2f, 2f, paint)
                    paint.color = ink
                    val path = Path().apply { moveTo(7f, 9f); lineTo(16f, 16f); lineTo(25f, 9f); close() }
                    canvas.drawPath(path, paint)
                }
                "user" -> { canvas.drawCircle(16f, 12f, 4f, paint); canvas.drawOval(RectF(8f, 18f, 24f, 25f), paint) }
                else -> {
                    paint.style = Paint.Style.STROKE; paint.strokeWidth = 2.5f
                    canvas.drawArc(RectF(11f, 7f, 21f, 19f), 180f, 180f, false, paint)
                    paint.style = Paint.Style.FILL; canvas.drawRoundRect(RectF(8f, 13f, 24f, 26f), 2f, 2f, paint)
                    paint.color = ink; canvas.drawCircle(16f, 19f, 2f, paint)
                    canvas.drawRect(15f, 19f, 17f, 23f, paint)
                }
            }
        }
        canvas.restoreToCount(save)
    }
}
