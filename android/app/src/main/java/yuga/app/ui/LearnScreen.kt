package yuga.app.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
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
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.json.JSONObject
import kotlin.math.abs
import kotlin.math.roundToInt

// ------------------------------------------------------------------------------------------------ content

data class ScamType(val id: String, val icon: String, val title: String, val how: String, val flags: List<String>, val todo: String)
data class QuizItem(val id: String, val text: String, val scam: Boolean, val why: String)
data class LearnContent(val types: List<ScamType>, val tips: List<String>, val quiz: List<QuizItem>) {
    /** Same tip all day, a new one each day. */
    fun tipOfTheDay(dayIndex: Long = System.currentTimeMillis() / 86_400_000L) =
        if (tips.isEmpty()) "" else tips[(dayIndex % tips.size).toInt()]

    companion object {
        fun parse(json: String): LearnContent {
            val o = JSONObject(json)
            val t = o.getJSONArray("scam_types").let { a -> (0 until a.length()).map { a.getJSONObject(it) }.map {
                ScamType(it.getString("id"), it.getString("icon"), it.getString("title"), it.getString("how"),
                    it.getJSONArray("flags").let { f -> (0 until f.length()).map { i -> f.getString(i) } }, it.getString("do"))
            } }
            val tips = o.getJSONArray("tips").let { a -> (0 until a.length()).map { a.getString(it) } }
            val q = o.getJSONArray("quiz").let { a -> (0 until a.length()).map { a.getJSONObject(it) }.map {
                QuizItem(it.getString("id"), it.getString("text"), it.getBoolean("scam"), it.getString("why"))
            } }
            return LearnContent(t, tips, q)
        }
    }
}

private fun iconFor(key: String): ImageVector = when (key) {
    "upi" -> ExposeIcons.Rupee; "kyc" -> ExposeIcons.IdCard; "parcel" -> ExposeIcons.Parcel
    "police" -> ExposeIcons.Badge; "job" -> ExposeIcons.Briefcase; else -> ExposeIcons.Shield
}

// ------------------------------------------------------------------------------------------------ screen

@Composable
fun LearnScreen(content: LearnContent, best: Int, onScore: (Int) -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        GradientHeader {
            Spacer(Modifier.statusBarsPadding())
            Text("Learn", color = Color.White, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold,
                modifier = Modifier.semantics { heading() })
            Text("Know the tricks before they reach you. Works offline.", color = Color.White, style = MaterialTheme.typography.bodyMedium)
        }
        SectionTitle("Common scams", Modifier.padding(start = 16.dp, top = 16.dp))
        LazyRow(contentPadding = PaddingValues(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            items(content.types, key = { it.id }) { ScamTypeCard(it) }
        }
        Column(Modifier.padding(16.dp)) {
            SectionTitle("Spot the scam")
            Quiz(content.quiz, best, onScore)
        }
    }
}

@Composable
private fun ScamTypeCard(t: ScamType) {
    var flipped by rememberSaveable(t.id) { mutableStateOf(false) }
    Card(onClick = { flipped = !flipped }, shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(2.dp),
        modifier = Modifier.width(260.dp).heightIn(min = 250.dp)) {
        AnimatedContent(flipped, transitionSpec = { fadeIn(motion(250)) togetherWith fadeOut(motion(200)) }, label = "flip") { back ->
            Column(Modifier.padding(16.dp)) {
                Box(Modifier.size(56.dp).graphicsLayer { shape = CircleShape; clip = true }
                    .then(Modifier), contentAlignment = Alignment.Center) {
                    Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = CircleShape, modifier = Modifier.size(56.dp)) {}
                    Icon(iconFor(t.icon), null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(30.dp))
                }
                Spacer(Modifier.height(10.dp))
                Text(t.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                if (!back) {
                    Text(t.how, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 6.dp))
                    Text("Tap for red flags →", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(top = 10.dp))
                } else {
                    t.flags.forEach { f ->
                        Row(Modifier.padding(top = 6.dp)) {
                            Icon(ExposeIcons.Warning, null, tint = LocalExpose.current.suspicious.fg, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(f, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                    Text(t.todo, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 10.dp))
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ quiz

/**
 * Swipe left = scam, right = safe (buttons do the same, and TalkBack gets both as actions). Questions are the
 * hand-written test examples from the evaluation, not real messages.
 */
@Composable
fun Quiz(items: List<QuizItem>, best: Int, onScore: (Int) -> Unit) {
    if (items.isEmpty()) return
    val order = remember(items) { items.shuffled() }
    var i by rememberSaveable { mutableIntStateOf(0) }
    var score by rememberSaveable { mutableIntStateOf(0) }
    var streak by rememberSaveable { mutableIntStateOf(0) }
    var answered by rememberSaveable { mutableStateOf<Boolean?>(null) }       // what the user said: true = scam
    val q = order[i % order.size]
    val x = LocalExpose.current

    fun answer(saidScam: Boolean) {
        if (answered != null) return
        answered = saidScam
        if (saidScam == q.scam) { score++; streak++; onScore(score) } else streak = 0
    }

    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        Pill("Score $score", ExposeIcons.Check)
        Pill("Streak $streak", ExposeIcons.Flame, container = x.suspicious.container, content = x.suspicious.fg)
        Pill("Best $best", ExposeIcons.Sparkle, container = MaterialTheme.colorScheme.primaryContainer,
            content = MaterialTheme.colorScheme.onPrimaryContainer)
    }
    Spacer(Modifier.height(12.dp))

    AnimatedContent(i, transitionSpec = { fadeIn(motion(300)) togetherWith fadeOut(motion(150)) }, label = "q") { _ ->
        Column {
            SwipeCard(q, answered, onSwipe = ::answer)
            Spacer(Modifier.height(12.dp))
            val a = answered
            if (a == null) {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button(onClick = { answer(true) }, colors = ButtonDefaults.buttonColors(containerColor = x.high.fg, contentColor = x.high.onSolid),
                        modifier = Modifier.weight(1f).heightIn(min = 52.dp)) {
                        Icon(ExposeIcons.Back, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Scam", fontWeight = FontWeight.Bold)
                    }
                    Button(onClick = { answer(false) }, colors = ButtonDefaults.buttonColors(containerColor = x.safe.fg, contentColor = x.safe.onSolid),
                        modifier = Modifier.weight(1f).heightIn(min = 52.dp)) {
                        Text("Safe", fontWeight = FontWeight.Bold); Spacer(Modifier.width(6.dp)); Icon(ExposeIcons.Arrow, null, Modifier.size(18.dp))
                    }
                }
                Text("Swipe the card left for scam, right for safe.", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 6.dp))
            } else {
                val right = a == q.scam
                val v = if (q.scam) Verdict.High else Verdict.Safe
                ExposeCard(container = (if (right) x.safe else x.high).container) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(if (right) ExposeIcons.Check else ExposeIcons.Close, null, tint = (if (right) x.safe else x.high).fg)
                        Spacer(Modifier.width(8.dp))
                        Text(if (right) "Correct!" else "Not quite.", fontWeight = FontWeight.Bold, color = (if (right) x.safe else x.high).fg,
                            style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.weight(1f))
                        VerdictBadge(v)
                    }
                    Text(q.why, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(top = 8.dp),
                        color = MaterialTheme.colorScheme.onSurface)
                }
                Spacer(Modifier.height(10.dp))
                OutlinedButton(onClick = { answered = null; i++ }, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                    Text("Next question")
                }
            }
        }
    }
    Text("Questions are example messages written for Expose's tests, not real messages.",
        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 10.dp))
}

@Composable
private fun SwipeCard(q: QuizItem, answered: Boolean?, onSwipe: (Boolean) -> Unit) {
    val dx = remember(q.id) { Animatable(0f) }
    val scope = rememberCoroutineScope()
    val x = LocalExpose.current
    val tint = when { dx.value < -40 -> x.high.container; dx.value > 40 -> x.safe.container; else -> MaterialTheme.colorScheme.surface }
    Card(
        shape = MaterialTheme.shapes.large, colors = CardDefaults.cardColors(containerColor = tint),
        elevation = CardDefaults.cardElevation(4.dp),
        modifier = Modifier.fillMaxWidth().heightIn(min = 180.dp)
            .offset { IntOffset(dx.value.roundToInt(), 0) }
            .graphicsLayer { rotationZ = dx.value / 40f }
            .semantics(mergeDescendants = true) {
                contentDescription = "Message: ${q.text}"
                if (answered == null) customActions = listOf(
                    CustomAccessibilityAction("Answer: scam") { onSwipe(true); true },
                    CustomAccessibilityAction("Answer: safe") { onSwipe(false); true })
            }
            .pointerInput(q.id, answered) {
                if (answered != null) return@pointerInput
                detectHorizontalDragGestures(
                    onDragEnd = {
                        scope.launch {
                            val v = dx.value
                            if (abs(v) > size.width * 0.28f) { onSwipe(v < 0) }
                            dx.animateTo(0f)
                        }
                    },
                    onHorizontalDrag = { ch, d -> ch.consume(); scope.launch { dx.snapTo(dx.value + d) } },
                )
            },
    ) {
        Column(Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(ExposeIcons.Message, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Scam or safe?", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
            }
            Spacer(Modifier.height(10.dp))
            Text(q.text, style = MaterialTheme.typography.bodyLarge)
        }
    }
}

// ------------------------------------------------------------------------------------------------ previews

private val previewContent = LearnContent(
    listOf(ScamType("upi_collect", "upi", "UPI collect request", "A stranger sends a collect request and says you will receive money if you enter your PIN.",
        listOf("PIN to receive money", "Hurry"), "Decline. A PIN is only for paying."),
        ScamType("digital_arrest", "police", "Digital arrest", "Someone posing as CBI keeps you on a video call.",
            listOf("'Digital arrest'", "Safe account"), "Hang up. Call 1930.")),
    listOf("You never need a UPI PIN to receive money."),
    listOf(QuizItem("q1", "Dear customer, your SBI KYC has expired. Update at http://sbi-kyc-update.top or your account will be blocked today.",
        true, "Banks never block your account through an SMS link.")),
)

@Preview(name = "Learn dark", heightDp = 1100)
@Composable
private fun LearnDark() = YugaTheme(false, ThemeMode.Dark, reduceMotion = true) {
    Surface(color = MaterialTheme.colorScheme.background) { LearnScreen(previewContent, 7) {} }
}

@Preview(name = "Learn light", heightDp = 1100)
@Composable
private fun LearnLight() = YugaTheme(false, ThemeMode.Light, reduceMotion = true) {
    Surface(color = MaterialTheme.colorScheme.background) { LearnScreen(previewContent, 0) {} }
}
