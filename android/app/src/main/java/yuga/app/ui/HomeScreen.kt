package yuga.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import java.text.DateFormat
import java.util.Date

/** Counts for the stats strip, from local History only (kept 30 days). */
data class HomeStats(val checked30d: Int, val threatsWeek: Int, val historyOn: Boolean)

fun homeStats(h: List<HistoryEntry>, historyOn: Boolean, now: Long = System.currentTimeMillis()) =
    HomeStats(h.size, h.count { it.verdict.isThreat && now - it.atMs <= 7L * 24 * 3600 * 1000 }, historyOn)

@Composable
fun HomeScreen(
    stats: HomeStats, recent: List<HistoryEntry>, tip: String, clipboardHasText: Boolean,
    onCheck: () -> Unit, onPasteClipboard: () -> Unit, onSeeHistory: () -> Unit, onLearn: () -> Unit,
) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        GradientHeader {
            Spacer(Modifier.statusBarsPadding())
            Text("Expose", color = Color.White, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold,
                modifier = Modifier.semantics { heading() })
            Text("Scam and fake-link check, on your phone", color = Color.White, style = MaterialTheme.typography.bodyMedium)
            Box(Modifier.fillMaxWidth().padding(vertical = 12.dp), contentAlignment = Alignment.Center) { ShieldHero() }
            Button(onClick = onCheck, colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Palette.GradStart),
                modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
                Icon(ExposeIcons.Search, null, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text("Check a message or link", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
            }
            AnimatedVisibility(clipboardHasText, enter = fadeIn(motion(250)) + expandVertically(motion(250)),
                exit = fadeOut(motion(200)) + shrinkVertically(motion(200))) {
                Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.Center) {
                    AssistChip(onClick = onPasteClipboard, label = { Text("Paste from clipboard and check") },
                        leadingIcon = { Icon(ExposeIcons.Clipboard, null, Modifier.size(18.dp)) },
                        colors = AssistChipDefaults.assistChipColors(containerColor = Color.Black.copy(alpha = 0.22f),
                            labelColor = Color.White, leadingIconContentColor = Color.White),
                        border = AssistChipDefaults.assistChipBorder(true, borderColor = Color.White.copy(alpha = 0.6f)),
                        modifier = Modifier.heightIn(min = 48.dp))
                }
            }
        }

        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Stat("${stats.checked30d}", "checked (last 30 days)", ExposeIcons.ShieldCheck, Modifier.weight(1f))
                Stat("${stats.threatsWeek}", "warnings this week", ExposeIcons.Warning, Modifier.weight(1f))
            }
            if (!stats.historyOn) Text("History is off, so these counts are not updated (Settings).",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

            ExposeCard(Modifier.clickable(onClick = onLearn), container = MaterialTheme.colorScheme.primaryContainer) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(ExposeIcons.Sparkle, null, tint = MaterialTheme.colorScheme.onPrimaryContainer, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Spot the scam: today's tip", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onPrimaryContainer)
                }
                Spacer(Modifier.height(6.dp))
                Text(tip, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onPrimaryContainer)
                Text("Play the quiz in Learn →", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(top = 8.dp))
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                SectionTitle("Recent checks", Modifier.weight(1f))
                if (recent.isNotEmpty()) TextButton(onClick = onSeeHistory, modifier = Modifier.heightIn(min = 48.dp)) { Text("See all") }
            }
            if (recent.isEmpty()) Text("Nothing checked yet. Your checks appear here (kept on this phone only).",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            recent.take(3).forEach { RecentCard(it, onSeeHistory) }
        }
    }
}

@Composable
private fun Stat(value: String, label: String, icon: androidx.compose.ui.graphics.vector.ImageVector, modifier: Modifier) {
    ExposeCard(modifier.semantics(mergeDescendants = true) {}) {
        Icon(icon, null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(20.dp))
        Text(value, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun RecentCard(h: HistoryEntry, onClick: () -> Unit) {
    val c = h.verdict.colors()
    ExposeCard(Modifier.clickable(onClick = onClick).semantics(mergeDescendants = true) {}) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            VerdictDot(h.verdict)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(h.verdict.label, color = c.fg, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                Text(h.headline, style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(h.atMs)),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ input

@Composable
fun ComposeCheckScreen(text: String, onText: (String) -> Unit, onPaste: () -> Unit, onCheck: () -> Unit, onBack: () -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).statusBarsPadding().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack, modifier = Modifier.size(48.dp)) { Icon(ExposeIcons.Back, "Back") }
            Text("Check a message or link", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold,
                modifier = Modifier.semantics { heading() })
        }
        Spacer(Modifier.height(12.dp))
        OutlinedTextField(text, onText, label = { Text("Paste the message or link") },
            shape = MaterialTheme.shapes.large, modifier = Modifier.fillMaxWidth().heightIn(min = 180.dp))
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = onPaste, modifier = Modifier.heightIn(min = 52.dp)) {
                Icon(ExposeIcons.Clipboard, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Paste")
            }
            Button(onClick = onCheck, enabled = text.isNotBlank(), modifier = Modifier.weight(1f).heightIn(min = 52.dp)) {
                Icon(ExposeIcons.Shield, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp))
                Text("Check", fontWeight = FontWeight.Bold)
            }
        }
        Spacer(Modifier.height(20.dp))
        Row(verticalAlignment = Alignment.Top) {
            Icon(ExposeIcons.Lock, null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Checked on this phone. Expose has no internet permission: nothing you paste is sent anywhere.",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** Shown only while the real check runs: no artificial delay. */
@Composable
fun ScanningScreen() {
    Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center) {
        RadarScan(size = 200.dp)
        Spacer(Modifier.height(24.dp))
        Text("Checking on your phone…", style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite; contentDescription = "Checking on your phone" })
    }
}

// ------------------------------------------------------------------------------------------------ previews

@Preview(name = "Home dark", heightDp = 900)
@Composable
private fun HomeDark() = YugaTheme(false, ThemeMode.Dark, reduceMotion = true) {
    androidx.compose.material3.Surface(color = MaterialTheme.colorScheme.background) {
        HomeScreen(homeStats(Samples.history, true, 1_765_100_000_000L), Samples.history, "You never need a UPI PIN to receive money.",
            true, {}, {}, {}, {})
    }
}

@Preview(name = "Home light, empty", heightDp = 900)
@Composable
private fun HomeLight() = YugaTheme(false, ThemeMode.Light, reduceMotion = true) {
    androidx.compose.material3.Surface(color = MaterialTheme.colorScheme.background) {
        HomeScreen(HomeStats(0, 0, false), emptyList(), "Banks never ask for your OTP, PIN or CVV.", false, {}, {}, {}, {})
    }
}

@Preview(name = "Input + scanning")
@Composable
private fun InputPreview() = YugaTheme(false, ThemeMode.Dark, reduceMotion = true) {
    androidx.compose.material3.Surface(color = MaterialTheme.colorScheme.background) {
        Column { ComposeCheckScreen("Your parcel is on hold…", {}, {}, {}, {}); }
    }
}

@Preview(name = "Scanning")
@Composable
private fun ScanPreview() = YugaTheme(false, ThemeMode.Dark, reduceMotion = true) {
    androidx.compose.material3.Surface(color = MaterialTheme.colorScheme.background) { ScanningScreen() }
}
