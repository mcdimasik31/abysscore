package app.abysscore.vpn

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.TextView

/** Технический стартовый экран. VPN-движок подключается отдельным этапом. */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val padding = (24 * resources.displayMetrics.density).toInt()
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(padding, padding, padding, padding)
            fitsSystemWindows = true
        }
        content.addView(TextView(this).apply {
            setText(R.string.app_name)
            textSize = 32f
            gravity = Gravity.CENTER
            if (android.os.Build.VERSION.SDK_INT >= 28) {
                isAccessibilityHeading = true
            }
        })
        content.addView(TextView(this).apply {
            setText(R.string.foundation_status)
            textSize = 16f
            gravity = Gravity.CENTER
            setPadding(0, padding, 0, 0)
        })
        setContentView(content)
    }
}
