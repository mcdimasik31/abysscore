package app.abysscore.vpn

import android.content.Context
import android.graphics.Paint
import android.graphics.Typeface
import android.view.Gravity
import android.widget.TextView

/** Bundled Manrope; no download, no synthesized weights. */
internal object Manrope {
    private val files = mapOf(200 to "Variable", 300 to "Light", 400 to "Regular",
        500 to "Medium", 600 to "SemiBold", 700 to "Bold", 800 to "ExtraBold")
    private val cache = mutableMapOf<Int, Typeface>()
    @Synchronized fun font(context: Context, weight: Int = 400): Typeface =
        cache.getOrPut(weight) {
            val file = "manrope/Manrope-${files.getValue(weight)}.ttf"
            if (weight == 200) Typeface.Builder(context.assets, file)
                .setFontVariationSettings("'wght' 200").setWeight(200).build()
            else Typeface.createFromAsset(context.assets, file)
        }
    fun apply(view: TextView, weight: Int = 400) {
        view.typeface = font(view.context, weight)
        view.includeFontPadding = false
    }
    /** The input is a centre, not a baseline; stable across glyphs and weights. */
    fun baseline(paint: Paint, centre: Float): Float =
        centre - (paint.ascent() + paint.descent()) / 2f
}
