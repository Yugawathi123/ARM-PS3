package yuga.app.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.cos
import kotlin.math.sin

// ------------------------------------------------------------------------------------------------ verdict look

@Composable
fun Verdict.colors(): VerdictColors {
    val x = LocalExpose.current
    return when (this) { Verdict.Safe -> x.safe; Verdict.Suspicious -> x.suspicious; Verdict.High -> x.high; else -> x.inconclusive }
}

val Verdict.icon: ImageVector get() = when (this) {
    Verdict.Safe -> ExposeIcons.ShieldCheck; Verdict.Suspicious -> ExposeIcons.Warning
    Verdict.High -> ExposeIcons.Octagon; else -> ExposeIcons.Question
}

/** Icon + word + colour, never colour alone. */
@Composable
fun VerdictBadge(v: Verdict, modifier: Modifier = Modifier, large: Boolean = false) {
    val c = v.colors()
    val hc = LocalExpose.current.highContrast
    Surface(
        color = if (hc) c.fg else c.container, shape = RoundedCornerShape(50),
        border = if (hc) BorderStroke(2.dp, Color.White) else BorderStroke(1.dp, c.fg.copy(alpha = 0.4f)),
        modifier = modifier.semantics(mergeDescendants = true) { contentDescription = "Verdict: ${v.label}" },
    ) {
        Row(verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = if (large) 16.dp else 10.dp, vertical = if (large) 8.dp else 4.dp)) {
            Icon(v.icon, null, tint = if (hc) c.onSolid else c.fg, modifier = Modifier.size(if (large) 24.dp else 16.dp))
            Spacer(Modifier.width(6.dp))
            Text(v.label, color = if (hc) c.onSolid else c.fg, fontWeight = FontWeight.Bold,
                style = if (large) MaterialTheme.typography.titleMedium else MaterialTheme.typography.labelLarge)
        }
    }
}

/** A small dot plus icon used in lists (the icon keeps it readable without colour). */
@Composable
fun VerdictDot(v: Verdict, size: Dp = 36.dp) {
    val c = v.colors()
    Box(Modifier.size(size).clip(CircleShape).background(c.container), contentAlignment = Alignment.Center) {
        Icon(v.icon, v.label, tint = c.fg, modifier = Modifier.size(size * 0.55f))
    }
}

// ------------------------------------------------------------------------------------------------ containers

@Composable
fun GradientHeader(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    val x = LocalExpose.current
    Column(
        modifier.fillMaxWidth()
            .clip(RoundedCornerShape(bottomStart = 32.dp, bottomEnd = 32.dp))
            .background(if (x.highContrast) Brush.linearGradient(listOf(Color.Black, Color.Black)) else x.gradient)
            .padding(horizontal = 20.dp, vertical = 20.dp),
        content = content,
    )
}

@Composable
fun ExposeCard(modifier: Modifier = Modifier, container: Color = MaterialTheme.colorScheme.surface,
               content: @Composable ColumnScope.() -> Unit) {
    val hc = LocalExpose.current.highContrast
    Card(
        modifier = modifier.fillMaxWidth(), shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = container),
        elevation = CardDefaults.cardElevation(defaultElevation = if (hc) 0.dp else 2.dp),
        border = if (hc) BorderStroke(2.dp, Color.White) else BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) { Column(Modifier.padding(16.dp), content = content) }
}

@Composable
fun SectionTitle(t: String, modifier: Modifier = Modifier) =
    Text(t, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
        modifier = modifier.padding(top = 4.dp, bottom = 8.dp).semantics { heading() })

// ------------------------------------------------------------------------------------------------ animations

/** Shield with a gentle pulse (still when "Remove animations" is on). */
@Composable
fun ShieldHero(modifier: Modifier = Modifier, size: Dp = 120.dp) {
    val reduce = LocalReduceMotion.current
    val pulse = if (reduce) 1f else rememberInfiniteTransition(label = "pulse").animateFloat(
        1f, 1.08f, infiniteRepeatable(tween(1400), RepeatMode.Reverse), label = "s").value
    val ring = if (reduce) 0f else rememberInfiniteTransition(label = "ring").animateFloat(
        0f, 1f, infiniteRepeatable(tween(2400, easing = LinearEasing)), label = "r").value
    Box(modifier.size(size).clearAndSetSemantics {}, contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(size)) {
            val r = this.size.minDimension / 2
            drawCircle(Color.White.copy(alpha = 0.10f), r * 0.80f)
            if (!reduce) drawCircle(Color.White.copy(alpha = 0.35f * (1 - ring)), r * (0.6f + 0.4f * ring), style = Stroke(2.dp.toPx()))
        }
        Icon(ExposeIcons.ShieldCheck, null, tint = Color.White, modifier = Modifier.size(size * 0.5f).scale(pulse))
    }
}

/** Radar sweep shown only while a real check runs (no artificial delay). */
@Composable
fun RadarScan(modifier: Modifier = Modifier, size: Dp = 160.dp) {
    val reduce = LocalReduceMotion.current
    val angle = if (reduce) 45f else rememberInfiniteTransition(label = "radar").animateFloat(
        0f, 360f, infiniteRepeatable(tween(1100, easing = LinearEasing)), label = "a").value
    val primary = MaterialTheme.colorScheme.primary
    val teal = MaterialTheme.colorScheme.secondary
    Box(modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(Modifier.size(size)) {
            val r = this.size.minDimension / 2
            for (k in 1..3) drawCircle(primary.copy(alpha = 0.25f), r * k / 3f, style = Stroke(1.5.dp.toPx()))
            rotate(angle) {
                drawArc(Brush.sweepGradient(listOf(Color.Transparent, teal.copy(alpha = 0.55f))), -60f, 60f, true)
                drawLine(teal, center, Offset(center.x + r, center.y), 3.dp.toPx(), StrokeCap.Round)
            }
        }
        Icon(ExposeIcons.Shield, null, tint = primary, modifier = Modifier.size(size * 0.28f))
    }
}

/**
 * Half-circle risk gauge: three bands (safe, suspicious, high) and a needle that swings to the verdict's band.
 * It shows a risk LEVEL, not a percentage: the engine's verdict is a decision, not a probability.
 */
@Composable
fun RiskGauge(v: Verdict, modifier: Modifier = Modifier) {
    val x = LocalExpose.current
    val track = MaterialTheme.colorScheme.surfaceVariant
    val needleColor = MaterialTheme.colorScheme.onSurface
    val band = v.band
    val target = when (band) { 0 -> 30f; 1 -> 90f; 2 -> 150f; else -> 90f }       // degrees from the left end
    val anim = remember { Animatable(0f) }
    val spec = motion<Float>(700)
    LaunchedEffect(v) { anim.snapTo(0f); anim.animateTo(target, spec) }
    val needleAlpha by animateFloatAsState(if (band == null) 0f else 1f, motion(300), label = "na")
    val desc = if (band == null) "Risk level: not available (${v.label})" else "Risk level: ${v.label}, band ${band + 1} of 3"
    Box(modifier.fillMaxWidth().aspectRatio(2f).clearAndSetSemantics { contentDescription = desc },
        contentAlignment = Alignment.BottomCenter) {
        Canvas(Modifier.fillMaxWidth().aspectRatio(2f).padding(8.dp)) {
            val w = 22.dp.toPx()
            val d = minOf(size.width, size.height * 2) - w
            val tl = Offset((size.width - d) / 2, size.height - d / 2 - w / 2)
            val arcSize = Size(d, d)
            val colors = listOf(x.safe.fg, x.suspicious.fg, x.high.fg)
            for (i in 0..2) {
                val active = band == null || band >= i
                drawArc(if (active && band != null) colors[i] else track, 180f + i * 60f + 1.5f, 57f, false,
                    tl, arcSize, style = Stroke(w, cap = StrokeCap.Butt))
            }
            val c = Offset(size.width / 2, tl.y + d / 2)
            val a = Math.toRadians((180.0 + anim.value))
            val len = d / 2 - w * 1.4f
            drawLine(needleColor.copy(alpha = needleAlpha), c, Offset(c.x + (len * cos(a)).toFloat(), c.y + (len * sin(a)).toFloat()),
                5.dp.toPx(), StrokeCap.Round)
            drawCircle(needleColor, 8.dp.toPx(), c)
        }
        Text("RISK LEVEL", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(bottom = 0.dp))
    }
}

@Composable
fun Pill(text: String, icon: ImageVector? = null, container: Color = MaterialTheme.colorScheme.secondaryContainer,
         content: Color = MaterialTheme.colorScheme.onSecondaryContainer) {
    Row(Modifier.clip(RoundedCornerShape(50)).background(container).padding(horizontal = 10.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        icon?.let { Icon(it, null, tint = content, modifier = Modifier.size(14.dp)) }
        Text(text, style = MaterialTheme.typography.labelMedium, color = content)
    }
}

// ------------------------------------------------------------------------------------------------ previews

@Preview(name = "Components dark", backgroundColor = 0xFF0B1020, showBackground = true)
@Composable
private fun ComponentsDark() = YugaTheme(false, ThemeMode.Dark, reduceMotion = true) {
    Column(Modifier.background(MaterialTheme.colorScheme.background).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Verdict.entries.forEach { VerdictBadge(it) }
        RiskGauge(Verdict.High)
        GradientHeader { ShieldHero() }
    }
}

@Preview(name = "Components light", showBackground = true)
@Composable
private fun ComponentsLight() = YugaTheme(false, ThemeMode.Light, reduceMotion = true) {
    Column(Modifier.background(MaterialTheme.colorScheme.background).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Verdict.entries.forEach { VerdictBadge(it, large = true) }
        RiskGauge(Verdict.Suspicious)
        RadarScan()
    }
}
