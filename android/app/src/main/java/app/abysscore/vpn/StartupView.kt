package app.abysscore.vpn

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Typeface
import android.view.View
import kotlin.math.min

/**
 * Статичный экран по макету 1152 × 2048.
 * Масштаб равномерный; графика не растягивается на вытянутых экранах.
 */
class StartupView(context: Context) : View(context) {
    private val foreground = context.getColor(R.color.startup_foreground)
    private val background = context.getColor(R.color.startup_background)
    private val logo = requireNotNull(context.getDrawable(R.drawable.startup_logo))
    @Suppress("DEPRECATION")
    private val version = context.packageManager
        .getPackageInfo(context.packageName, 0).versionName.orEmpty()
    private val versionLabel = context.getString(R.string.startup_version, version)
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = foreground
        textAlign = Paint.Align.CENTER
    }

    init {
        contentDescription = context.getString(R.string.startup_accessibility, version)
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_YES
        isFocusable = true
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        canvas.drawColor(background)
        val scale = min(width / 1152f, height / 2048f)
        if (scale <= 0f) return

        val checkpoint = canvas.save()
        canvas.translate((width - 1152f * scale) / 2f, (height - 2048f * scale) / 2f)
        canvas.scale(scale, scale)
        logo.setBounds(0, 0, 1152, 2048)
        logo.draw(canvas)

        paint.typeface = Typeface.create("sans-serif", Typeface.BOLD)
        paint.textSize = 100f
        paint.textScaleX = 600f / paint.measureText(context.getString(R.string.app_name))
        drawCentered(canvas, context.getString(R.string.app_name), 576f, 1216f)
        paint.textScaleX = 1f
        paint.typeface = Typeface.create("sans-serif", Typeface.NORMAL)
        paint.textSize = 38f
        drawCentered(canvas, context.getString(R.string.startup_tagline_first), 576f, 1380f)
        drawCentered(canvas, context.getString(R.string.startup_tagline_second), 576f, 1432f)
        canvas.restoreToCount(checkpoint)

        paint.typeface = Typeface.create("sans-serif-light", Typeface.NORMAL)
        paint.textSize = 48f * scale
        drawCentered(canvas, versionLabel, width / 2f, height * 0.921f)
    }

    private fun drawCentered(canvas: Canvas, text: String, x: Float, y: Float) {
        val baseline = y - (paint.ascent() + paint.descent()) / 2f
        canvas.drawText(text, x, baseline, paint)
    }
}
