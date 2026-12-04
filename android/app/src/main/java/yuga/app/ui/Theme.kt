package yuga.app.ui

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** Colours for one verdict badge. High contrast uses pure black/white with saturated, WCAG AAA-contrast fills. */
data class VerdictStyle(val label: String, val sub: String, val bg: Color, val fg: Color)

fun verdictStyle(verdict: String, highContrast: Boolean): VerdictStyle = when (verdict) {
    "HIGH_RISK" -> VerdictStyle("High Risk", "Very likely a scam",
        if (highContrast) Color(0xFF8B0000) else Color(0xFFB3261E), Color.White)
    "SUSPICIOUS" -> VerdictStyle("Suspicious", "Warning signs found",
        if (highContrast) Color(0xFFFFD500) else Color(0xFFFFE08A), if (highContrast) Color.Black else Color(0xFF3D2A00))
    "INCONCLUSIVE" -> VerdictStyle("Inconclusive", "A check could not finish",
        if (highContrast) Color(0xFF003C8F) else Color(0xFFDDE3EA), if (highContrast) Color.White else Color(0xFF1A2733))
    "SAFE_UNVERIFIED" -> VerdictStyle("Safe-looking", "No threats found (not verified safe)",
        if (highContrast) Color(0xFF004D1A) else Color(0xFFCDEFD6), if (highContrast) Color.White else Color(0xFF0B3D1C))
    else -> VerdictStyle("Can't check this", "Paste one message or one link (up to 4 KB of text)",
        if (highContrast) Color.White else Color(0xFFE6E6E6), Color.Black)
}

private val Normal: ColorScheme = lightColorScheme(
    primary = Color(0xFF1F4E8C), onPrimary = Color.White,
    secondary = Color(0xFF4A5C70), background = Color(0xFFFAFBFD), surface = Color.White,
    surfaceVariant = Color(0xFFEEF1F5), onSurfaceVariant = Color(0xFF3B4550),
)

private val HighContrast: ColorScheme = darkColorScheme(
    primary = Color(0xFFFFEB3B), onPrimary = Color.Black,
    secondary = Color.White, onSecondary = Color.Black,
    background = Color.Black, onBackground = Color.White,
    surface = Color.Black, onSurface = Color.White,
    surfaceVariant = Color(0xFF1A1A1A), onSurfaceVariant = Color.White,
    outline = Color.White,
)

@Composable
fun YugaTheme(highContrast: Boolean, content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (highContrast) HighContrast else Normal, content = content)
}
