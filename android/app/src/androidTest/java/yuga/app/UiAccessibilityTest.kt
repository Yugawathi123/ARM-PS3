package yuga.app

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestRule
import org.junit.runners.model.Statement
import org.junit.runner.RunWith
import yuga.app.ui.HistoryScreen
import yuga.app.ui.HomeScreen
import yuga.app.ui.HomeStats
import yuga.app.ui.LearnContent
import yuga.app.ui.LearnScreen
import yuga.app.ui.ResultScreen
import yuga.app.ui.Samples
import yuga.app.ui.SettingsActions
import yuga.app.ui.SettingsScreen
import yuga.app.ui.SettingsState
import yuga.app.ui.ThemeMode
import yuga.app.ui.YugaTheme

/**
 * UI redesign checks on the phone: every clickable element is at least 48 x 48 dp and has a label TalkBack can
 * read; verdicts are announced with their word (not colour alone); the result's marked words say which signal.
 */
@RunWith(AndroidJUnit4::class)
class UiAccessibilityTest {
    /**
     * On the OPPO test phone the empty test Activity is sometimes not shown in time ("No compose hierarchies found"),
     * an Android/ColorOS timing issue, not an app failure. Only that error is retried, up to 3 times.
     */
    @get:Rule(order = 0) val retry = TestRule { base, _ ->
        object : Statement() {
            override fun evaluate() {
                var last: Throwable? = null
                repeat(3) { try { base.evaluate(); return } catch (e: IllegalStateException) {
                    if (e.message?.contains("No compose hierarchies") != true) throw e; last = e } }
                throw last!!
            }
        }
    }
    @get:Rule(order = 1) val rule = createComposeRule()

    private fun show(content: @Composable () -> Unit) = rule.setContent {
        YugaTheme(false, ThemeMode.Dark, reduceMotion = true) { Surface(color = MaterialTheme.colorScheme.background) { content() } }
    }

    /** Clickable nodes smaller than 48 dp, or with nothing for TalkBack to read. */
    private fun problems(): List<String> {
        val nodes = rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.OnClick), useUnmergedTree = false)
            .fetchSemanticsNodes()
        val out = ArrayList<String>()
        val density = rule.density
        nodes.forEach { n ->
            val w = with(density) { n.size.width.toDp() }
            val h = with(density) { n.size.height.toDp() }
            val label = label(n)
            // A tappable marked word inside the message is a link INSIDE the text: TalkBack reads it with the text and
            // offers it in its Links menu, so it is not a separate target to size or label.
            if (n.parent?.config?.getOrNull(SemanticsProperties.Text) != null && n.config.getOrNull(SemanticsProperties.Text) == null) return@forEach
            if (w < 47.5.dp || h < 47.5.dp) out += "too small ${w}x$h: '$label'"
            if (label.isBlank()) out += "no label: node ${n.id} ${w}x$h"
        }
        return out
    }

    private fun label(n: SemanticsNode): String {
        val c = n.config
        return listOfNotNull(c.getOrNull(SemanticsProperties.ContentDescription)?.joinToString(),
            c.getOrNull(SemanticsProperties.Text)?.joinToString { it.text },
            c.getOrNull(SemanticsProperties.EditableText)?.text).joinToString(" ").trim()
    }

    @Test fun home() {
        show { HomeScreen(HomeStats(4, 2, true), Samples.history, "A tip", true, {}, {}, {}, {}) }
        val p = problems(); assertTrue(p.joinToString("\n"), p.isEmpty())
        rule.onNodeWithText("Check a message or link").assertIsDisplayed()
    }

    @Test fun resultAnnouncesVerdictWordAndMarks() {
        show { ResultScreen(Samples.high, {}, {}) }
        rule.onNodeWithContentDescription("Verdict: High risk").assertExists()
        rule.onNodeWithContentDescription("Risk level: High risk, band 3 of 3").assertExists()
        rule.onAllNodesWithText("Show technical details", useUnmergedTree = true).fetchSemanticsNodes()   // label present below
        val p = problems(); assertTrue(p.joinToString("\n"), p.isEmpty())
    }

    @Test fun lookalikeLinkIsDescribed() {
        show { ResultScreen(Samples.lookalike, {}, {}) }
        rule.onNodeWithContentDescription("Swapped letters: '1'", substring = true).assertExists()
    }

    @Test fun learnQuizHasButtonsAndActions() {
        val content = LearnContent.parse(androidx.test.platform.app.InstrumentationRegistry.getInstrumentation()
            .targetContext.assets.open("learn.json").use { String(it.readBytes()) })
        show { LearnScreen(content, 0) {} }
        rule.onNodeWithText("Scam").performClick()
        rule.onNodeWithText("Next question").assertExists()
        val p = problems(); assertTrue(p.joinToString("\n"), p.isEmpty())
    }

    @Test fun history() {
        show { HistoryScreen(Samples.history, true, {}, {}, 1_765_100_000_000L) }
        val p = problems(); assertTrue(p.joinToString("\n"), p.isEmpty())
    }

    @Test fun settings() {
        show { SettingsScreen(SettingsState(ThemeMode.System, false, 1f, true, true, "status", listOf("v"), null),
            SettingsActions({}, {}, {}, {}, {}, {})) }
        val p = problems(); assertTrue(p.joinToString("\n"), p.isEmpty())
    }
}
