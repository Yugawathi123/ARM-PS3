package yuga.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

@Composable
fun ResultScreen(r: UiResult, onAction: (UiAction) -> Unit, onNew: () -> Unit) {
    val haptic = LocalHapticFeedback.current
    LaunchedEffect(r.eventId) { if (r.verdict == Verdict.High) haptic.performHapticFeedback(HapticFeedbackType.LongPress) }
    val c = r.verdict.colors()

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        // verdict header: gauge + badge on a verdict-tinted panel
        Column(Modifier.fillMaxWidth().background(c.container, RoundedCornerShape(bottomStart = 32.dp, bottomEnd = 32.dp))
            .statusBarsPadding().padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onNew, modifier = Modifier.size(48.dp)) { Icon(ExposeIcons.Back, "Back to Home", tint = c.fg) }
                Text("Result", style = MaterialTheme.typography.titleMedium, color = c.fg, modifier = Modifier.semantics { heading() })
            }
            RiskGauge(r.verdict, Modifier.padding(horizontal = 32.dp))
            Spacer(Modifier.height(8.dp))
            VerdictBadge(r.verdict, large = true)
            Text(r.verdict.sub, color = c.fg, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 6.dp))
        }

        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            WhyCard(r)
            r.message?.let { MessageCard(it, r.marks, r.verdict) }
            r.links.forEach { UrlCard(it) }
            if (r.actions.isNotEmpty()) {
                SectionTitle("What to do")
            }
        }
        if (r.actions.isNotEmpty()) ActionsRow(r.actions, onAction)
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            DetailsCard(r.details)
            Button(onClick = onNew, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                Text("Check another", fontWeight = FontWeight.Bold)
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ why

@Composable
private fun WhyCard(r: UiResult) {
    ExposeCard {
        SectionTitle("Why this verdict")
        TypingHeadline(r.headline)
        AnimatedVisibility(r.phase == ExplainPhase.Validated, enter = fadeIn(motion(400))) {
            Row(Modifier.padding(top = 8.dp)) { Pill("Explained on-device by Llama 3.2", ExposeIcons.Sparkle) }
        }
        if (r.reasons.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            r.reasons.forEach { t ->
                Row(Modifier.padding(vertical = 3.dp)) {
                    Icon(ExposeIcons.Arrow, null, tint = r.verdict.colors().fg, modifier = Modifier.size(16.dp).padding(top = 2.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(t, style = MaterialTheme.typography.bodyLarge)
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        if (r.phase == ExplainPhase.Running) {
            LinearProgressIndicator(Modifier.fillMaxWidth().padding(bottom = 6.dp))
        }
        Text(r.provenance, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    }
}

/**
 * The first headline (Expose's template) shows at once. When the on-device AI's headline replaces it (only after
 * the validator accepted it), it types in. With "Remove animations" on, it appears at once.
 */
@Composable
private fun TypingHeadline(text: String) {
    val first = remember { text }
    val reduce = LocalReduceMotion.current
    var shown by remember { mutableIntStateOf(text.length) }
    LaunchedEffect(text) {
        if (text == first || reduce) { shown = text.length; return@LaunchedEffect }
        shown = 0
        while (shown < text.length) { delay(18); shown++ }
    }
    Text(text.take(shown), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold,
        modifier = Modifier.semantics { contentDescription = text })
}

// ------------------------------------------------------------------------------------------------ message

/** Rule marks win over overlapping model marks; each mark is tappable and says which signal it is. */
@Composable
private fun MessageCard(text: String, marks: List<Mark>, v: Verdict) {
    val c = v.colors()
    val kept = ArrayList<Mark>()
    (marks.filter { it.fromRule } + marks.filter { !it.fromRule }).sortedBy { !it.fromRule }.forEach { m ->
        if (m.start < m.end && m.end <= text.length && kept.none { it.start < m.end && m.start < it.end }) kept += m
    }
    var selected by remember(text) { mutableStateOf<Mark?>(null) }
    val ruleStyle = SpanStyle(background = c.fg.copy(alpha = 0.22f), color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.Bold)
    val modelStyle = SpanStyle(textDecoration = TextDecoration.Underline, fontWeight = FontWeight.SemiBold, color = c.fg)
    val s: AnnotatedString = buildAnnotatedString {
        var at = 0
        kept.sortedBy { it.start }.forEach { m ->
            append(text.substring(at, m.start))
            pushLink(LinkAnnotation.Clickable("mark${m.start}", TextLinkStyles(if (m.fromRule) ruleStyle else modelStyle)) { selected = m })
            append(text.substring(m.start, m.end))
            pop()
            at = m.end
        }
        append(text.substring(at))
    }
    ExposeCard {
        SectionTitle("The message")
        Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = RoundedCornerShape(16.dp)) {
            Text(s, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(12.dp))
        }
        AnimatedVisibility(selected != null, enter = fadeIn(motion(200)) + expandVertically(motion(200)),
            exit = fadeOut(motion(150)) + shrinkVertically(motion(150))) {
            val m = selected
            if (m != null) Surface(color = c.container, shape = RoundedCornerShape(12.dp), modifier = Modifier.padding(top = 8.dp)
                .clickable { selected = null }.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }) {
                Row(Modifier.padding(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(v.icon, null, tint = c.fg, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Column(Modifier.weight(1f)) {
                        Text("\"${text.substring(m.start, m.end)}\"", fontWeight = FontWeight.Bold, color = c.fg,
                            style = MaterialTheme.typography.labelLarge)
                        Text(m.label, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                    }
                    Icon(ExposeIcons.Close, "Close", Modifier.size(16.dp))
                }
            }
        }
        if (kept.isNotEmpty()) Text(
            "Tap a marked part to see why. Shaded: a warning rule matched. " +
                    (if (kept.any { !it.fromRule }) "Underlined: words the scam-wording model reacted to." else ""),
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp))
    }
}

// ------------------------------------------------------------------------------------------------ link

@Composable
private fun UrlCard(u: UrlParts) {
    val cs = MaterialTheme.colorScheme
    val x = LocalExpose.current
    val ring = x.high.fg
    val domainStart = u.scheme.length + u.sub.length
    val s = buildAnnotatedString {
        withStyle(SpanStyle(color = cs.onSurfaceVariant)) { append(u.scheme) }
        withStyle(SpanStyle(color = cs.onSurfaceVariant, background = cs.surfaceVariant)) { append(u.sub) }
        withStyle(SpanStyle(color = cs.primary, fontWeight = FontWeight.Bold, background = cs.primary.copy(alpha = 0.12f))) { append(u.domain) }
        withStyle(SpanStyle(color = cs.secondary, fontWeight = FontWeight.Bold, background = cs.secondary.copy(alpha = 0.12f))) { append(u.tld) }
        withStyle(SpanStyle(color = cs.onSurfaceVariant, fontStyle = FontStyle.Italic)) { append(u.rest) }
    }
    var layout by remember { mutableStateOf<TextLayoutResult?>(null) }
    val desc = buildString {
        append("Link. ")
        if (u.sub.isNotEmpty()) append("Subdomain ${u.sub.trimEnd('.')}. ")
        append("Registered name ${u.domain}, ending ${u.tld}. ")
        if (u.rest.isNotEmpty()) append("Path ${u.rest}. ")
        if (u.swapped.isNotEmpty()) append("Swapped letters: ${u.swapped.sorted().joinToString { "'${u.domain[it]}'" }}. ")
        u.looksLike?.let { append("It imitates $it. ") }
        append(u.tag)
    }
    ExposeCard(Modifier.semantics(mergeDescendants = true) { contentDescription = desc }) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            SectionTitle("The link", Modifier.weight(1f))
            Pill(u.tag, if (u.tag.startsWith("Official")) ExposeIcons.Check else ExposeIcons.Warning,
                container = cs.surfaceVariant, content = cs.onSurface)
        }
        Text(s, style = MaterialTheme.typography.titleMedium.copy(fontFamily = FontFamily.Monospace), onTextLayout = { layout = it },
            modifier = Modifier.drawBehind {
                val l = layout ?: return@drawBehind
                u.swapped.forEach { i ->
                    val o = domainStart + i
                    if (o < l.layoutInput.text.length) {
                        val b = l.getBoundingBox(o)
                        val pad = 5.dp.toPx()
                        drawOval(ring, Offset(b.left - pad, b.top - pad / 2), Size(b.width + 2 * pad, b.height + pad), style = Stroke(2.5.dp.toPx()))
                    }
                }
            }.padding(vertical = 6.dp))
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            if (u.sub.isNotEmpty()) Legend("subdomain", cs.onSurfaceVariant)
            Legend("name", cs.primary)
            if (u.tld.isNotEmpty()) Legend("ending", cs.secondary)
            if (u.rest.isNotEmpty()) Legend("path", cs.onSurfaceVariant)
        }
        if (u.swapped.isNotEmpty() || u.looksLike != null) {
            Spacer(Modifier.height(10.dp))
            Surface(color = x.high.container, shape = RoundedCornerShape(12.dp)) {
                Text(buildString {
                    if (u.swapped.isNotEmpty()) append("Circled: ${u.swapped.sorted().joinToString { "\"${u.domain[it]}\"" }} " +
                            "${if (u.swapped.size == 1) "is a swapped look-alike letter" else "are swapped look-alike letters"}. ")
                    u.looksLike?.let { append("The real site is $it.") }
                }, color = x.high.fg, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(10.dp))
            }
        }
        Text("The site that really owns a link is the name + ending, read from the right. Expose never opens links.",
            style = MaterialTheme.typography.bodySmall, color = cs.onSurfaceVariant, modifier = Modifier.padding(top = 8.dp))
    }
}

@Composable
private fun Legend(t: String, c: Color) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Surface(color = c, shape = RoundedCornerShape(3.dp), modifier = Modifier.size(10.dp)) {}
        Spacer(Modifier.width(4.dp))
        Text(t, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

// ------------------------------------------------------------------------------------------------ actions

private fun UiAction.icon(): ImageVector = when (id) {
    "dont_click" -> ExposeIcons.Block; "never_share_otp" -> ExposeIcons.Lock; "delete_message" -> ExposeIcons.Trash
    "block_sender" -> ExposeIcons.Block; "open_official_app" -> ExposeIcons.Globe; "call_1930" -> ExposeIcons.Phone
    "report_cybercrime", "report_chakshu" -> ExposeIcons.Globe; "check_with_sender" -> ExposeIcons.Message
    else -> ExposeIcons.Info
}

@Composable
private fun ActionsRow(actions: List<UiAction>, onAction: (UiAction) -> Unit) {
    LazyRow(contentPadding = PaddingValues(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        items(actions, key = { it.id }) { a ->
            val tappable = a.kind != ActionKind.Info
            val hint = when (a.kind) { ActionKind.Dial -> "Opens the dialler"; ActionKind.Web -> "Opens in your browser"
                ActionKind.BlockedNumbers -> "Opens your phone's blocked numbers"; ActionKind.Info -> null }
            Card(
                onClick = { onAction(a) }, enabled = tappable,
                shape = MaterialTheme.shapes.large,
                colors = CardDefaults.cardColors(
                    containerColor = if (tappable) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
                    disabledContainerColor = MaterialTheme.colorScheme.surfaceVariant,
                    disabledContentColor = MaterialTheme.colorScheme.onSurface),
                modifier = Modifier.width(220.dp).heightIn(min = 150.dp)
                    .semantics(mergeDescendants = true) { contentDescription = "${a.title}. ${a.text}" + (hint?.let { ". $it" } ?: "") },
            ) {
                Column(Modifier.padding(14.dp)) {
                    Icon(a.icon(), null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(26.dp))
                    Spacer(Modifier.height(8.dp))
                    Text(a.title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(a.text, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 4.dp))
                    hint?.let {
                        Text("$it →", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(top = 8.dp))
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ details

@Composable
private fun DetailsCard(lines: List<String>) {
    var open by rememberSaveable { mutableStateOf(false) }
    val rot by animateFloatAsState(if (open) 180f else 0f, motion(250), label = "rot")
    ExposeCard {
        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable { open = !open }
            .semantics { contentDescription = if (open) "Hide technical details" else "Show technical details" },
            verticalAlignment = Alignment.CenterVertically) {
            Text("Technical details", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
            Icon(ExposeIcons.ChevronDown, null, modifier = Modifier.rotate(rot))
        }
        AnimatedVisibility(open, enter = expandVertically(motion(250)) + fadeIn(motion(250)),
            exit = shrinkVertically(motion(200)) + fadeOut(motion(200))) {
            Column {
                HorizontalDivider(Modifier.padding(vertical = 8.dp))
                lines.forEach { Text(it, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)) }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ previews

@Preview(name = "Result high risk, dark", heightDp = 1500)
@Composable
private fun ResultHigh() = YugaTheme(false, ThemeMode.Dark, reduceMotion = true) {
    Surface(color = MaterialTheme.colorScheme.background) { ResultScreen(Samples.high, {}, {}) }
}

@Preview(name = "Result look-alike link, light", heightDp = 1100)
@Composable
private fun ResultLookalike() = YugaTheme(false, ThemeMode.Light, reduceMotion = true) {
    Surface(color = MaterialTheme.colorScheme.background) { ResultScreen(Samples.lookalike, {}, {}) }
}

@Preview(name = "Result safe, high contrast", heightDp = 900)
@Composable
private fun ResultSafeHc() = YugaTheme(true, reduceMotion = true) {
    Surface(color = MaterialTheme.colorScheme.background) { ResultScreen(Samples.safe, {}, {}) }
}
