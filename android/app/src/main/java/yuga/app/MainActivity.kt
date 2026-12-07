package yuga.app

import android.content.ActivityNotFoundException
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.telecom.TelecomManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.windowInsetsTopHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.launch
import yuga.app.ui.ActionKind
import yuga.app.ui.ComposeCheckScreen
import yuga.app.ui.ExposeIcons
import yuga.app.ui.HistoryScreen
import yuga.app.ui.HomeScreen
import yuga.app.ui.LearnScreen
import yuga.app.ui.LocalReduceMotion
import yuga.app.ui.OnboardingScreen
import yuga.app.ui.ResultScreen
import yuga.app.ui.ScanningScreen
import yuga.app.ui.SettingsActions
import yuga.app.ui.SettingsScreen
import yuga.app.ui.SettingsState
import yuga.app.ui.UiAction
import yuga.app.ui.YugaTheme
import yuga.app.ui.homeStats
import yuga.app.ui.motion
import yuga.app.ui.toEntry
import yuga.app.ui.toUi

/** Versions shown in Settings, so a screenshot says exactly which models and rules produced a result. */
class BuildConfigInfo(val lines: List<String>)

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val info = buildInfo()
        if (savedInstanceState == null) handle(intent)
        setContent {
            YugaTheme(vm.highContrast, vm.themeMode, vm.textScale) {
                if (!vm.onboarded) OnboardingScreen(vm::finishOnboarding) else App(info)
            }
        }
    }

    @Composable
    private fun App(info: BuildConfigInfo) {
        val snack = remember { SnackbarHostState() }
        val scope = rememberCoroutineScope()
        LaunchedEffect(vm.message) { vm.message?.let { snack.showSnackbar(it); vm.message = null } }
        val clipHasText = clipboardHasText()
        val entries = vm.history.map { it.toEntry() }

        Scaffold(
            snackbarHost = { SnackbarHost(snack) },
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                NavigationBar {
                    listOf(Tab.Home to ExposeIcons.Home, Tab.Learn to ExposeIcons.Learn, Tab.History to ExposeIcons.Clock,
                        Tab.Settings to ExposeIcons.Sliders).forEach { (t, icon) ->
                        NavigationBarItem(selected = vm.tab == t, onClick = { vm.tab = t },
                            icon = { Icon(icon, null) }, label = { Text(t.name) })
                    }
                }
            },
        ) { pad ->
            Box(Modifier.fillMaxSize().padding(bottom = pad.calculateBottomPadding())) {
                val reduce = LocalReduceMotion.current
                AnimatedContent(vm.tab, label = "tab", transitionSpec = {
                    if (reduce) fadeIn(motion(0)) togetherWith fadeOut(motion(0))
                    else {
                        val dir = if (targetState.ordinal > initialState.ordinal) 1 else -1
                        (slideInHorizontally(motion(300)) { it / 6 * dir } + fadeIn(motion(300))) togetherWith
                                (slideOutHorizontally(motion(250)) { -it / 6 * dir } + fadeOut(motion(200)))
                    }
                }) { tab ->
                    when (tab) {
                        Tab.Home -> HomeTab(clipHasText, entries)
                        Tab.Learn -> LearnScreen(vm.learn, vm.quizBest, vm::recordQuiz)
                        Tab.History -> HistoryScreen(entries, vm.saveHistory, onDelete = { h ->
                            vm.hideHistory(h.id)
                            scope.launch {
                                val r = snack.showSnackbar("Check deleted", "Undo", duration = SnackbarDuration.Short)
                                if (r == SnackbarResult.ActionPerformed) vm.loadHistory() else vm.deleteHistory(h.id)
                            }
                        }, onClearAll = { vm.clearHistory() })
                        Tab.Settings -> {
                            LaunchedEffect(Unit) { vm.refreshLlamaStatus() }
                            SettingsScreen(
                                SettingsState(vm.themeMode, vm.highContrast, vm.textScale, vm.llamaEnabled, vm.saveHistory,
                                    vm.llamaStatus, info.lines, vm.lastCheckMs),
                                SettingsActions(vm::setTheme, vm::toggleHighContrast, vm::setTextSize, vm::toggleLlama,
                                    vm::toggleSaveHistory, replayOnboarding = { vm.replayOnboarding() }),
                            )
                        }
                    }
                }
                // Status-bar strip: scrolled content must not run under the clock and battery icons
                Box(Modifier.fillMaxWidth().windowInsetsTopHeight(WindowInsets.statusBars)
                    .background(MaterialTheme.colorScheme.background.copy(alpha = 0.92f)))
            }
        }
    }

    private enum class HomeStage { Home, Input, Scanning, Result }

    @Composable
    private fun HomeTab(clipHasText: Boolean, entries: List<yuga.app.ui.HistoryEntry>) {
        val r = vm.result
        val stage = when { vm.checking -> HomeStage.Scanning; r != null -> HomeStage.Result; vm.composing -> HomeStage.Input; else -> HomeStage.Home }
        if (stage != HomeStage.Home) BackHandler { vm.newCheck() }
        // The scan animation runs only while the real check runs; the result is revealed over 350 ms.
        AnimatedContent(stage, label = "home", transitionSpec = {
            (fadeIn(motion(350)) + scaleIn(motion(350), initialScale = 0.96f)) togetherWith fadeOut(motion(200))
        }) { s ->
            when (s) {
                HomeStage.Home -> HomeScreen(homeStats(entries, vm.saveHistory), entries, vm.learn.tipOfTheDay(), clipHasText,
                    onCheck = { vm.composing = true }, onPasteClipboard = { readClipboard()?.let { vm.check(it, "paste") } },
                    onSeeHistory = { vm.tab = Tab.History }, onLearn = { vm.tab = Tab.Learn })
                HomeStage.Input -> ComposeCheckScreen(vm.input, { vm.input = it }, { readClipboard()?.let { vm.input = it } },
                    { vm.check(vm.input, "paste") }, { vm.newCheck() })
                HomeStage.Scanning -> ScanningScreen()
                HomeStage.Result -> vm.result?.let { res ->
                    val ui = remember(res) { res.toUi(vm.container) }
                    ResultScreen(ui, ::act) { vm.newCheck() }
                }
            }
        }
    }

    /**
     * Whether the clipboard holds text, checked each time the app comes to the front. Only the description is read
     * (no "pasted from clipboard" notice); the text itself is read only when the user taps the chip.
     */
    @Composable
    private fun clipboardHasText(): Boolean {
        var has by remember { mutableStateOf(false) }
        val owner = LocalLifecycleOwner.current
        val cm = remember { getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager }
        DisposableEffect(owner) {
            fun refresh() { has = runCatching { cm.hasPrimaryClip() && cm.primaryClipDescription?.hasMimeType("text/*") == true }.getOrDefault(false) }
            val obs = LifecycleEventObserver { _, e -> if (e == Lifecycle.Event.ON_RESUME) refresh() }
            val l = ClipboardManager.OnPrimaryClipChangedListener { refresh() }
            owner.lifecycle.addObserver(obs)
            cm.addPrimaryClipChangedListener(l)
            onDispose { owner.lifecycle.removeObserver(obs); cm.removePrimaryClipChangedListener(l) }
        }
        return has
    }

    private fun readClipboard(): String? {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        return runCatching { cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString() }.getOrNull()?.takeIf { it.isNotBlank() }
    }

    private fun act(a: UiAction) {
        val i = when (a.kind) {
            ActionKind.Dial -> Intent(Intent.ACTION_DIAL, Uri.parse(a.target))              // dialler, number filled in: no permission
            ActionKind.Web -> Intent(Intent.ACTION_VIEW, Uri.parse(a.target))                // the browser, not Expose, goes online
            ActionKind.BlockedNumbers -> runCatching {
                (getSystemService(Context.TELECOM_SERVICE) as TelecomManager).createManageBlockedNumbersIntent()
            }.getOrNull() ?: Intent(Intent.ACTION_DIAL)
            ActionKind.Info -> return
        }
        try { startActivity(i) } catch (_: ActivityNotFoundException) {
            vm.message = if (a.kind == ActionKind.BlockedNumbers) "Open your messages app, tap the sender, and choose Block."
                else "No app on this phone can open this."
        } catch (_: SecurityException) {
            vm.message = "Open your messages app, tap the sender, and choose Block."
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    /** Tier-0 ingestion only: text the user explicitly shares to Expose or selects and sends with "Check with Expose". */
    private fun handle(i: Intent?) {
        val (text, source) = when (i?.action) {
            Intent.ACTION_SEND -> i.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString() to "share"
            Intent.ACTION_PROCESS_TEXT -> i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString() to "selection"
            else -> null to ""
        }
        if (!text.isNullOrBlank()) {
            vm.tab = Tab.Home
            vm.newCheck()
            vm.check(text, source)
        }
    }

    private fun buildInfo(): BuildConfigInfo {
        val c = vm.container
        val pi = packageManager.getPackageInfo(packageName, 0)
        val code = if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode else @Suppress("DEPRECATION") pi.versionCode.toLong()
        val lines = ArrayList<String>()
        lines += "App $packageName ${pi.versionName} ($code)"
        lines += "Assets from commit ${c.manifest.optString("git_commit", "?")}, copied ${c.manifest.optString("copied_at", "?")}"
        runCatching {
            val bv = c.engine.bundleVersions
            bv.keys().forEach { k -> lines += "$k: ${bv.get(k)}" }
        }
        c.manifest.optJSONObject("files")?.let { f -> f.keys().forEach { k -> lines += "$k sha256 ${f.getString(k).take(16)}" } }
        lines += "Explanation prompt ${c.explain.promptVersion}, action catalog ${c.explain.catalogVersion}"
        return BuildConfigInfo(lines)
    }
}
