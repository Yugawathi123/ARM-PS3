package yuga.app.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import yuga.app.BuildConfigInfo
import yuga.app.HistoryItem
import yuga.app.MainViewModel
import yuga.app.ResultState
import java.text.DateFormat
import java.util.Date

@Composable
private fun SectionTitle(t: String) =
    Text(t, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(top = 16.dp, bottom = 6.dp).semantics { heading() })

// ------------------------------------------------------------------------------------------------ Check
@Composable
fun CheckScreen(vm: MainViewModel) {
    val clip = LocalClipboardManager.current
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("Is this message or link a scam?", style = MaterialTheme.typography.headlineSmall,
            modifier = Modifier.semantics { heading() })
        Spacer(Modifier.size(12.dp))
        OutlinedTextField(
            value = vm.input, onValueChange = { vm.input = it },
            label = { Text("Paste the message or link") },
            modifier = Modifier.fillMaxWidth().heightIn(min = 160.dp),
        )
        Spacer(Modifier.size(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = { clip.getText()?.text?.let { vm.input = it } },
                modifier = Modifier.heightIn(min = 48.dp)) { Text("Paste") }
            Button(onClick = { vm.check(vm.input, "paste") }, enabled = vm.input.isNotBlank() && !vm.checking,
                modifier = Modifier.weight(1f).heightIn(min = 48.dp)) {
                if (vm.checking) CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp) else Text("Check")
            }
        }
        Spacer(Modifier.size(20.dp))
        Text("Checked on this phone. Expose has no internet permission: nothing you paste is sent anywhere.",
            style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.size(8.dp))
        Text("Tip: in your messages app, select the text and choose \"Check with Expose\", or use Share → Expose.",
            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

// ------------------------------------------------------------------------------------------------ Result
@Composable
fun ResultScreen(vm: MainViewModel, r: ResultState) {
    val ctx = LocalContext.current
    val ev = r.ev
    val st = verdictStyle(ev.verdict, vm.highContrast)
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        // badge
        Card(colors = CardDefaults.cardColors(containerColor = st.bg),
            border = if (vm.highContrast) BorderStroke(3.dp, Color.White) else null,
            modifier = Modifier.fillMaxWidth().semantics(mergeDescendants = true) {
                contentDescription = "Result: ${st.label}. ${r.shown.headline}"
            }) {
            Column(Modifier.padding(16.dp)) {
                Text(st.label, color = st.fg, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                Text(st.sub, color = st.fg, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.size(10.dp))
                Text(r.shown.headline, color = st.fg, style = MaterialTheme.typography.titleMedium)
            }
        }
        // explanation provenance
        Spacer(Modifier.size(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (r.llmRunning) {
                CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                Spacer(Modifier.width(8.dp))
            }
            Text(provenance(r), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        // why
        val reasons = r.shown.reasons.map { it.text }.ifEmpty { ev.signals.map { it.fact } }
        if (reasons.isNotEmpty()) {
            SectionTitle("Why")
            reasons.forEach { Text("•  $it", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(vertical = 3.dp)) }
        }

        // message with evidence highlighted
        if (ev.inputType == "message") {
            SectionTitle("The message")
            Highlighted(ev, vm.highContrast)
        }
        if (ev.links.isNotEmpty()) {
            SectionTitle(if (ev.links.size == 1) "The link" else "Links")
            ev.links.forEach { l ->
                val tag = when { l.official -> "official / well-known site"; l.allowlisted -> "well-known site"; else -> "not a known site" }
                Text("${l.etld1.ifEmpty { l.url }}  ($tag)", style = MaterialTheme.typography.bodyLarge)
                Text(l.url, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(bottom = 6.dp))
            }
        }

        // what to do
        val actions = r.shown.actionIds.mapNotNull { vm.container.explain.actions[it] }
        if (actions.isNotEmpty()) {
            SectionTitle("What to do")
            actions.forEach { a ->
                if (a.link != null) {
                    OutlinedButton(onClick = { open(ctx, a.link) }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                        .padding(vertical = 3.dp)) { Text(a.text) }
                } else Text("•  ${a.text}", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(vertical = 3.dp))
            }
        }

        // details
        var open by remember { mutableStateOf(false) }
        TextButton(onClick = { open = !open }, modifier = Modifier.padding(top = 12.dp)) {
            Text(if (open) "Hide technical details" else "Show technical details")
        }
        if (open) Details(r)

        Spacer(Modifier.size(12.dp))
        Button(onClick = { vm.newCheck() }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Check another") }
    }
}

private fun provenance(r: ResultState): String = when {
    r.llmRunning -> "The warning above is final. The on-device AI is now writing a plainer headline; on slower " +
            "phones this takes about a minute. You can leave this screen open or check another message."
    r.status == "timeout" -> "Explanation from Expose's fixed wording (the on-device AI took longer than 2 minutes)"
    r.status == "validated" -> "Headline written by the on-device AI (Llama 3.2 1B) and checked against the evidence" +
            (r.llmMs?.let { " · %.1f s".format(it / 1000.0) } ?: "")
    r.status == "template" -> "Explanation from Expose's fixed wording"
    else -> "Explanation from Expose's fixed wording (the on-device AI's text did not pass the checks: ${r.status})"
}

@Composable
private fun Highlighted(ev: threat.v2.EvidenceV2, hc: Boolean) {
    val t = ev.text
    val cpLen = t.codePointCount(0, t.length)
    fun u(cp: Int) = t.offsetByCodePoints(0, cp.coerceIn(0, cpLen))
    val ruleSpans = ev.signals.mapNotNull { it.span }.map { u(it[0]) until u(it[1]) }
    val mlSpans = ev.signals.flatMap { it.highlights ?: emptyList() }.map { u(it.span[0]) until u(it.span[1]) }
    val ruleStyle = if (hc) SpanStyle(background = Color(0xFFFFEB3B), color = Color.Black, fontWeight = FontWeight.Bold)
        else SpanStyle(background = Color(0xFFFFE08A))
    val mlStyle = SpanStyle(textDecoration = TextDecoration.Underline, fontWeight = FontWeight.SemiBold)
    val s = buildAnnotatedString {
        append(t)
        ruleSpans.forEach { if (!it.isEmpty()) addStyle(ruleStyle, it.first, it.last + 1) }
        mlSpans.forEach { if (!it.isEmpty()) addStyle(mlStyle, it.first, it.last + 1) }
    }
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Text(s, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(12.dp))
    }
    if (ruleSpans.isNotEmpty() || mlSpans.isNotEmpty())
        Text("Marked: the part a warning rule matched" + (if (mlSpans.isNotEmpty()) "; underlined: the words the scam-wording model reacted to most" else ""),
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
}

@Composable
private fun Details(r: ResultState) {
    val ev = r.ev
    val lines = ArrayList<String>()
    lines += "Verdict ${ev.verdict}: policy row ${ev.policy.row} (${ev.policy.ruleId}), policy ${ev.policyVersion}"
    lines += ev.policy.reason
    ev.signals.forEach { s ->
        lines += "• ${s.id}: " + (s.severity ?: "ML ${s.band}, score ${s.calibratedScore}") + (s.url?.let { " [$it]" } ?: "")
    }
    ev.detectors.forEach { d -> lines += "detector ${d.id}: ${d.status}" + (d.error?.let { " ($it)" } ?: "") + ", ${d.latencyMs} ms" }
    lines += "Total check time ${ev.latencyMs} ms" + (r.llmMs?.let { "; explanation $it ms" } ?: "")
    lines += "Explanation status: ${r.status}"
    Column(Modifier.background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(8.dp)).padding(12.dp)) {
        lines.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
    }
}

private fun open(ctx: Context, link: String) {
    val i = if (link.startsWith("tel:")) Intent(Intent.ACTION_DIAL, Uri.parse(link)) else Intent(Intent.ACTION_VIEW, Uri.parse(link))
    try { ctx.startActivity(i) } catch (_: ActivityNotFoundException) {}
}

// ------------------------------------------------------------------------------------------------ History
@Composable
fun HistoryScreen(vm: MainViewModel) {
    LaunchedEffect(Unit) { vm.loadHistory() }
    var confirm by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 12.dp)) {
            Text("History", style = MaterialTheme.typography.headlineSmall, modifier = Modifier.weight(1f).semantics { heading() })
            if (vm.history.isNotEmpty()) TextButton(onClick = { confirm = true }) { Text("Delete all") }
        }
        Text("Kept on this phone for 30 days, encrypted. Codes and account numbers are hidden (••••).",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (!vm.saveHistory) Text("Saving is off (Settings).", style = MaterialTheme.typography.bodySmall)
        if (vm.history.isEmpty()) Text("No checks yet.", modifier = Modifier.padding(top = 24.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 8.dp)) {
            items(vm.history, key = { it.id }) { HistoryRow(vm, it) }
        }
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text("Delete all history?") }, text = { Text("This cannot be undone.") },
        confirmButton = { TextButton(onClick = { vm.clearHistory(); confirm = false }) { Text("Delete") } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } })
}

@Composable
private fun HistoryRow(vm: MainViewModel, h: HistoryItem) {
    var open by remember { mutableStateOf(false) }
    val st = verdictStyle(h.verdict, vm.highContrast)
    Card(Modifier.fillMaxWidth().clickable { open = !open }) {
        Column(Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(st.label, color = st.fg, fontWeight = FontWeight.Bold,
                    modifier = Modifier.background(st.bg, RoundedCornerShape(6.dp)).padding(horizontal = 8.dp, vertical = 2.dp))
                Spacer(Modifier.width(8.dp))
                Text(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(h.createdAtMs)),
                    style = MaterialTheme.typography.bodySmall)
            }
            Text(h.headline, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(top = 6.dp))
            Text(h.maskedText, maxLines = if (open) Int.MAX_VALUE else 2, style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
            if (open) {
                HorizontalDivider(Modifier.padding(vertical = 6.dp))
                h.signals.forEach { (_, fact) -> Text("•  $fact", style = MaterialTheme.typography.bodyMedium) }
                TextButton(onClick = { vm.deleteHistory(h.id) }) { Text("Delete this check") }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ Settings
@Composable
fun SettingsScreen(vm: MainViewModel, info: BuildConfigInfo) {
    LaunchedEffect(Unit) { vm.refreshLlamaStatus() }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Text("Settings", style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() })
        Toggle("High-contrast mode", "Black background, larger contrast for badges and highlights", vm.highContrast, vm::toggleHighContrast)
        Toggle("On-device AI explanation", "Llama 3.2 1B writes the headline for warnings; Expose checks it and falls back to fixed wording", vm.llamaEnabled, vm::toggleLlama)
        Toggle("Save checks in History", "Encrypted, masked, deleted after 30 days", vm.saveHistory, vm::toggleSaveHistory)

        SectionTitle("On-device AI model")
        Text(vm.llamaStatus, style = MaterialTheme.typography.bodyMedium)

        SectionTitle("Privacy")
        Text("Expose runs only when you paste, share or select text. It has no internet, SMS or notification access, " +
                "and does not scan your apps. Links are never opened to check them.", style = MaterialTheme.typography.bodyMedium)

        SectionTitle("About and versions")
        info.lines.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
        vm.lastCheckMs?.let { Text("Last check took $it ms", style = MaterialTheme.typography.bodySmall) }
    }
}

@Composable
private fun Toggle(title: String, sub: String, on: Boolean, set: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp).clickable { set(!on) }.padding(vertical = 6.dp)) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = on, onCheckedChange = set)
    }
}
