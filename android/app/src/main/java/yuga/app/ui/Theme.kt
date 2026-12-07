package yuga.app.ui

import android.provider.Settings
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp

/**
 * Expose design system (UI redesign, palette approved 2026-12-07). Contrast ratios were measured (WCAG 2.x):
 * every text/background pair below is >= 4.5:1. Brand colours are fixed (no dynamic colour) so the app looks the
 * same on every phone. The system font is used (user decision).
 */
enum class ThemeMode { System, Light, Dark }

object Palette {
    // dark
    val DarkBg = Color(0xFF0B1020); val DarkSurface = Color(0xFF121831); val DarkSurfaceVar = Color(0xFF1C2342)
    val DarkOn = Color(0xFFE8EAF6); val DarkOnVar = Color(0xFFAEB4D0); val DarkOutline = Color(0xFF3A4266)
    val DarkPrimary = Color(0xFF8B93FF); val DarkOnPrimary = Color(0xFF0B1020); val DarkTeal = Color(0xFF2DD4BF)
    // light
    val LightBg = Color(0xFFF7F8FC); val LightSurface = Color(0xFFFFFFFF); val LightSurfaceVar = Color(0xFFEEF0F8)
    val LightOn = Color(0xFF141833); val LightOnVar = Color(0xFF4A5070); val LightOutline = Color(0xFFC9CDE0)
    val LightPrimary = Color(0xFF4338CA); val LightOnPrimary = Color(0xFFFFFFFF); val LightTeal = Color(0xFF0F766E)
    // brand gradient (white text on both ends: 9.9:1 and 5.5:1)
    val GradStart = Color(0xFF3730A3); val GradEnd = Color(0xFF0F766E)
}

@Immutable data class VerdictColors(val fg: Color, val container: Color, val onSolid: Color)

@Immutable
data class ExposeColors(
    val safe: VerdictColors, val suspicious: VerdictColors, val high: VerdictColors, val inconclusive: VerdictColors,
    val isDark: Boolean, val highContrast: Boolean,
) {
    val gradient: Brush get() = Brush.linearGradient(listOf(Palette.GradStart, Palette.GradEnd))
}

private val DarkExpose = ExposeColors(
    safe = VerdictColors(Color(0xFF4ADE80), Color(0xFF0F2A1C), Color(0xFF052E16)),
    suspicious = VerdictColors(Color(0xFFFBBF24), Color(0xFF2E2307), Color(0xFF2E1A00)),
    high = VerdictColors(Color(0xFFF87171), Color(0xFF3A1414), Color(0xFF2A0707)),
    inconclusive = VerdictColors(Color(0xFFA1A7BB), Color(0xFF1F2433), Color(0xFF11131A)),
    isDark = true, highContrast = false)

private val LightExpose = ExposeColors(
    safe = VerdictColors(Color(0xFF166534), Color(0xFFDCFCE7), Color.White),
    suspicious = VerdictColors(Color(0xFF92400E), Color(0xFFFEF3C7), Color.White),
    high = VerdictColors(Color(0xFFB91C1C), Color(0xFFFEE2E2), Color.White),
    inconclusive = VerdictColors(Color(0xFF52525B), Color(0xFFF1F1F4), Color.White),
    isDark = false, highContrast = false)

/** High contrast: black surfaces, white text, saturated verdict fills with white/black text (>= 7:1). */
private val HcExpose = ExposeColors(
    safe = VerdictColors(Color(0xFF6EE7A0), Color(0xFF004D1A), Color.Black),
    suspicious = VerdictColors(Color(0xFFFFD500), Color(0xFF3D2E00), Color.Black),
    high = VerdictColors(Color(0xFFFF8A8A), Color(0xFF6B0000), Color.Black),
    inconclusive = VerdictColors(Color.White, Color(0xFF1A1A1A), Color.Black),
    isDark = true, highContrast = true)

private val DarkScheme: ColorScheme = darkColorScheme(
    primary = Palette.DarkPrimary, onPrimary = Palette.DarkOnPrimary,
    primaryContainer = Color(0xFF232857), onPrimaryContainer = Palette.DarkOn,
    secondary = Palette.DarkTeal, onSecondary = Palette.DarkBg,
    secondaryContainer = Color(0xFF12383A), onSecondaryContainer = Palette.DarkOn,
    background = Palette.DarkBg, onBackground = Palette.DarkOn,
    surface = Palette.DarkSurface, onSurface = Palette.DarkOn,
    surfaceVariant = Palette.DarkSurfaceVar, onSurfaceVariant = Palette.DarkOnVar,
    surfaceContainer = Palette.DarkSurface, surfaceContainerHigh = Palette.DarkSurfaceVar,
    surfaceContainerLow = Color(0xFF0F142A), surfaceContainerHighest = Color(0xFF242C52),
    outline = Palette.DarkOutline, outlineVariant = Color(0xFF2A3154),
)

private val LightScheme: ColorScheme = lightColorScheme(
    primary = Palette.LightPrimary, onPrimary = Palette.LightOnPrimary,
    primaryContainer = Color(0xFFE0E0FF), onPrimaryContainer = Color(0xFF1E1B4B),
    secondary = Palette.LightTeal, onSecondary = Color.White,
    secondaryContainer = Color(0xFFCCFBF1), onSecondaryContainer = Color(0xFF134E4A),
    background = Palette.LightBg, onBackground = Palette.LightOn,
    surface = Palette.LightSurface, onSurface = Palette.LightOn,
    surfaceVariant = Palette.LightSurfaceVar, onSurfaceVariant = Palette.LightOnVar,
    surfaceContainer = Palette.LightSurface, surfaceContainerHigh = Palette.LightSurfaceVar,
    surfaceContainerLow = Palette.LightBg, surfaceContainerHighest = Color(0xFFE3E6F3),
    outline = Palette.LightOutline, outlineVariant = Color(0xFFE1E4F0),
)

private val HcScheme: ColorScheme = darkColorScheme(
    primary = Color(0xFFFFEB3B), onPrimary = Color.Black,
    primaryContainer = Color(0xFF333000), onPrimaryContainer = Color.White,
    secondary = Color.White, onSecondary = Color.Black,
    secondaryContainer = Color(0xFF1A1A1A), onSecondaryContainer = Color.White,
    background = Color.Black, onBackground = Color.White,
    surface = Color.Black, onSurface = Color.White,
    surfaceVariant = Color(0xFF1A1A1A), onSurfaceVariant = Color.White,
    surfaceContainer = Color.Black, surfaceContainerHigh = Color(0xFF1A1A1A),
    surfaceContainerLow = Color.Black, surfaceContainerHighest = Color(0xFF262626),
    outline = Color.White, outlineVariant = Color(0xFF8C8C8C),
)

val LocalExpose = staticCompositionLocalOf { DarkExpose }

/** True when the phone's "Remove animations" (animator duration scale 0) is on: every animation then snaps. */
val LocalReduceMotion = staticCompositionLocalOf { false }

/** App-wide copy of the "Remove animations" setting, for animation specs built outside composition. */
object Motion { @Volatile var reduce = false }

/** Animation spec that respects "Remove animations" (snaps instead of animating). */
fun <T> motion(ms: Int, delayMs: Int = 0): FiniteAnimationSpec<T> = if (Motion.reduce) snap() else tween(ms, delayMs)

val ExposeShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp), small = RoundedCornerShape(12.dp), medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(24.dp), extraLarge = RoundedCornerShape(32.dp),
)

@Composable
fun YugaTheme(
    highContrast: Boolean,
    mode: ThemeMode = ThemeMode.System,
    textScale: Float = 1f,
    reduceMotion: Boolean? = null,               // null: read the phone setting (previews pass a value)
    content: @Composable () -> Unit,
) {
    val dark = when (mode) { ThemeMode.System -> isSystemInDarkTheme(); ThemeMode.Dark -> true; ThemeMode.Light -> false }
    val ctx = LocalContext.current
    val reduce = reduceMotion ?: remember {
        runCatching { Settings.Global.getFloat(ctx.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f }
            .getOrDefault(false)
    }
    Motion.reduce = reduce
    val scheme = when { highContrast -> HcScheme; dark -> DarkScheme; else -> LightScheme }
    val expose = when { highContrast -> HcExpose; dark -> DarkExpose; else -> LightExpose }
    val d = LocalDensity.current
    CompositionLocalProvider(
        LocalExpose provides expose,
        LocalReduceMotion provides reduce,
        LocalDensity provides Density(d.density, d.fontScale * textScale),
    ) {
        MaterialTheme(colorScheme = scheme, shapes = ExposeShapes, content = content)
    }
}
