package yuga.app.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.PagerState
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import kotlin.math.absoluteValue

private data class Page(val title: String, val body: String, val art: @Composable () -> Unit)

private val pages = listOf(
    Page("Checks scams and fake links",
        "Paste a message or a link. Expose tells you if it looks like a scam, and shows you exactly why.") {
        Box(contentAlignment = Alignment.Center) { ShieldHero(size = 180.dp) }
    },
    Page("100% on your phone. Works offline.",
        "Expose has no internet permission. Nothing you check ever leaves your phone, not even to us.") {
        Art(ExposeIcons.Lock)
    },
    Page("How to use it",
        "In your messages app, select the text and tap \"Check with Expose\", or use Share → Expose. " +
                "You can also paste it here.") {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Step(1, ExposeIcons.Message, "Select or share the text")
            Step(2, ExposeIcons.Shield, "Tap \"Check with Expose\"")
            Step(3, ExposeIcons.ShieldCheck, "Read the verdict and what to do")
        }
    },
)

@Composable
private fun Art(icon: ImageVector) {
    Box(Modifier.size(180.dp).clip(CircleShape).background(Color.White.copy(alpha = 0.12f)), contentAlignment = Alignment.Center) {
        Icon(icon, null, tint = Color.White, modifier = Modifier.size(88.dp))
    }
}

@Composable
private fun Step(n: Int, icon: ImageVector, text: String) {
    Row(verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.clip(RoundedCornerShape(16.dp)).background(Color.White.copy(alpha = 0.14f)).padding(12.dp).width(260.dp)) {
        Box(Modifier.size(32.dp).clip(CircleShape).background(Color.White), contentAlignment = Alignment.Center) {
            Text("$n", color = Palette.GradStart, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.width(12.dp))
        Icon(icon, null, tint = Color.White, modifier = Modifier.size(22.dp))
        Spacer(Modifier.width(8.dp))
        Text(text, color = Color.White, style = MaterialTheme.typography.bodyLarge)
    }
}

@Composable
fun OnboardingScreen(onDone: () -> Unit, startPage: Int = 0) {
    val state = rememberPagerState(startPage) { pages.size }
    val scope = rememberCoroutineScope()
    val x = LocalExpose.current
    Column(Modifier.fillMaxSize().background(if (x.highContrast) androidx.compose.ui.graphics.SolidColor(Color.Black) else x.gradient)
        .statusBarsPadding().navigationBarsPadding()) {
        Row(Modifier.fillMaxWidth().padding(8.dp), horizontalArrangement = Arrangement.End) {
            TextButton(onClick = onDone, modifier = Modifier.heightIn(min = 48.dp)) { Text("Skip", color = Color.White) }
        }
        HorizontalPager(state, Modifier.weight(1f)) { i ->
            val p = pages[i]
            val off = ((state.currentPage - i) + state.currentPageOffsetFraction).absoluteValue.coerceIn(0f, 1f)
            Column(Modifier.fillMaxSize().padding(horizontal = 28.dp)
                .graphicsLayer { alpha = 1f - off * 0.6f; translationY = off * 60f },
                horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                p.art()
                Spacer(Modifier.height(36.dp))
                Text(p.title, color = Color.White, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold,
                    textAlign = TextAlign.Center, modifier = Modifier.semantics { heading() })
                Spacer(Modifier.height(12.dp))
                Text(p.body, color = Color.White, style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center)
            }
        }
        Dots(state)
        Button(
            onClick = { if (state.currentPage < pages.lastIndex) scope.launch { state.animateScrollToPage(state.currentPage + 1) } else onDone() },
            colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Palette.GradStart),
            modifier = Modifier.fillMaxWidth().padding(20.dp).heightIn(min = 56.dp),
        ) { Text(if (state.currentPage < pages.lastIndex) "Next" else "Get started", fontWeight = FontWeight.Bold) }
    }
}

@Composable
private fun Dots(state: PagerState) {
    Row(Modifier.fillMaxWidth().clearAndSetSemantics { contentDescription = "Page ${state.currentPage + 1} of ${pages.size}" },
        horizontalArrangement = Arrangement.Center) {
        repeat(pages.size) { i ->
            val on = state.currentPage == i
            val w by animateDpAsState(if (on) 24.dp else 8.dp, motion(250), label = "w")
            val c by animateColorAsState(if (on) Color.White else Color.White.copy(alpha = 0.4f), motion(250), label = "c")
            Box(Modifier.padding(4.dp).height(8.dp).width(w).clip(CircleShape).background(c))
        }
    }
}

@Preview(name = "Onboarding 1", heightDp = 760)
@Composable
private fun OnboardingPreview1() = YugaTheme(false, ThemeMode.Dark, reduceMotion = true) { OnboardingScreen({}) }

@Preview(name = "Onboarding 3", heightDp = 760)
@Composable
private fun OnboardingPreview3() = YugaTheme(false, ThemeMode.Light, reduceMotion = true) { OnboardingScreen({}, startPage = 2) }
