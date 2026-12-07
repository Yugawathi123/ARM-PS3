package yuga.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import java.text.DateFormat
import java.util.Calendar
import java.util.Date

/** "Today", "Yesterday" or the date, for grouping. */
fun dayLabel(ms: Long, now: Long = System.currentTimeMillis()): String {
    fun day(t: Long) = Calendar.getInstance().apply { timeInMillis = t }.let { it.get(Calendar.YEAR) * 1000 + it.get(Calendar.DAY_OF_YEAR) }
    val d = day(ms); val n = day(now); val y = day(now - 86_400_000L)
    return when (d) { n -> "Today"; y -> "Yesterday"; else -> DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(ms)) }
}

@Composable
fun HistoryScreen(entries: List<HistoryEntry>, historyOn: Boolean, onDelete: (HistoryEntry) -> Unit, onClearAll: () -> Unit,
                  now: Long = System.currentTimeMillis()) {
    var query by rememberSaveable { mutableStateOf("") }
    var filter by rememberSaveable { mutableStateOf<Verdict?>(null) }
    var confirm by rememberSaveable { mutableStateOf(false) }
    val shown = entries.filter { (filter == null || it.verdict == filter) &&
            (query.isBlank() || it.headline.contains(query, true) || it.text.contains(query, true)) }
    val groups = shown.groupBy { dayLabel(it.atMs, now) }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 24.dp)) {
        item {
            GradientHeader {
                Spacer(Modifier.statusBarsPadding())
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("History", color = Color.White, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f).semantics { heading() })
                    if (entries.isNotEmpty()) TextButton(onClick = { confirm = true }, modifier = Modifier.heightIn(min = 48.dp)) {
                        Text("Delete all", color = Color.White)
                    }
                }
                Text("Kept on this phone for 30 days, encrypted. Codes and account numbers are hidden (••••).",
                    color = Color.White, style = MaterialTheme.typography.bodySmall)
            }
        }
        item {
            Column(Modifier.padding(16.dp)) {
                OutlinedTextField(query, { query = it }, singleLine = true, placeholder = { Text("Search your checks") },
                    leadingIcon = { Icon(ExposeIcons.Search, null) }, shape = RoundedCornerShape(50),
                    trailingIcon = { if (query.isNotEmpty()) IconButton(onClick = { query = "" }, modifier = Modifier.size(48.dp)) { Icon(ExposeIcons.Close, "Clear search") } },
                    modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(8.dp))
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    item { FilterChip(filter == null, { filter = null }, { Text("All") }, Modifier.heightIn(min = 48.dp)) }
                    items(listOf(Verdict.High, Verdict.Suspicious, Verdict.Safe, Verdict.Inconclusive)) { v ->
                        val c = v.colors()
                        FilterChip(filter == v, { filter = if (filter == v) null else v }, { Text(v.label) }, Modifier.heightIn(min = 48.dp),
                            leadingIcon = { Icon(v.icon, null, tint = c.fg, modifier = Modifier.size(18.dp)) },
                            colors = FilterChipDefaults.filterChipColors(selectedContainerColor = c.container, selectedLabelColor = c.fg))
                    }
                }
                if (!historyOn) Text("Saving is off (Settings): new checks are not added.", style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 8.dp))
                if (shown.isEmpty()) Text(if (entries.isEmpty()) "No checks yet." else "Nothing matches.",
                    style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 24.dp))
            }
        }
        groups.forEach { (day, list) ->
            item(key = "h-$day") {
                Text(day, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(start = 16.dp, top = 8.dp, bottom = 4.dp).semantics { heading() })
            }
            items(list, key = { it.id }) { h ->
                Box(Modifier.padding(horizontal = 16.dp, vertical = 5.dp).animateItem()) { SwipeRow(h, onDelete) }
            }
        }
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text("Delete all history?") }, text = { Text("This cannot be undone.") },
        confirmButton = { TextButton(onClick = { onClearAll(); confirm = false }) { Text("Delete") } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } })
}

@Composable
private fun SwipeRow(h: HistoryEntry, onDelete: (HistoryEntry) -> Unit) {
    val state = rememberSwipeToDismissBoxState()
    LaunchedEffect(state.currentValue) { if (state.currentValue != SwipeToDismissBoxValue.Settled) onDelete(h) }
    SwipeToDismissBox(state, backgroundContent = {
        val x = LocalExpose.current
        Row(Modifier.fillMaxSize().background(x.high.container, MaterialTheme.shapes.large).padding(horizontal = 20.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Icon(ExposeIcons.Trash, null, tint = x.high.fg)
            Spacer(Modifier.weight(1f))
            Text("Delete", color = x.high.fg, fontWeight = FontWeight.Bold)
            Spacer(Modifier.width(8.dp))
            Icon(ExposeIcons.Trash, null, tint = x.high.fg)
        }
    }) { HistoryCard(h, onDelete) }
}

@Composable
private fun HistoryCard(h: HistoryEntry, onDelete: (HistoryEntry) -> Unit) {
    var open by rememberSaveable(h.id) { mutableStateOf(false) }
    val c = h.verdict.colors()
    ExposeCard(Modifier.animateContentSize().clickable { open = !open }
        .semantics(mergeDescendants = true) { customActions = listOf(CustomAccessibilityAction("Delete this check") { onDelete(h); true }) }) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            VerdictDot(h.verdict)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(h.verdict.label, color = c.fg, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                Text(h.headline, style = MaterialTheme.typography.bodyLarge, maxLines = if (open) 10 else 2, overflow = TextOverflow.Ellipsis)
            }
            Text(DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(h.atMs)), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(h.text, maxLines = if (open) Int.MAX_VALUE else 2, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 6.dp))
        AnimatedVisibility(open) {
            Column {
                if (h.facts.isNotEmpty()) HorizontalDivider(Modifier.padding(vertical = 8.dp))
                h.facts.forEach { Text("•  $it", style = MaterialTheme.typography.bodyMedium) }
                TextButton(onClick = { onDelete(h) }, modifier = Modifier.heightIn(min = 48.dp)) {
                    Icon(ExposeIcons.Trash, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Delete this check")
                }
            }
        }
    }
}

@Preview(name = "History dark", heightDp = 900)
@Composable
private fun HistoryDark() = YugaTheme(false, ThemeMode.Dark, reduceMotion = true) {
    Surface(color = MaterialTheme.colorScheme.background) { HistoryScreen(Samples.history, true, {}, {}, 1_765_100_000_000L) }
}

@Preview(name = "History light, empty", heightDp = 600)
@Composable
private fun HistoryLight() = YugaTheme(false, ThemeMode.Light, reduceMotion = true) {
    Surface(color = MaterialTheme.colorScheme.background) { HistoryScreen(emptyList(), false, {}, {}) }
}
