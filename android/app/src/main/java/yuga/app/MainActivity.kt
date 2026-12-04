package yuga.app

import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import yuga.app.ui.CheckScreen
import yuga.app.ui.HistoryScreen
import yuga.app.ui.ResultScreen
import yuga.app.ui.SettingsScreen
import yuga.app.ui.YugaTheme

/** Versions shown in Settings, so a screenshot says exactly which models and rules produced a result. */
class BuildConfigInfo(val lines: List<String>)

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val info = buildInfo()
        if (savedInstanceState == null) handle(intent)
        setContent {
            YugaTheme(vm.highContrast) {
                val snack = remember { SnackbarHostState() }
                LaunchedEffect(vm.message) { vm.message?.let { snack.showSnackbar(it); vm.message = null } }
                Scaffold(snackbarHost = { SnackbarHost(snack) }) { pad ->
                    Column(Modifier.fillMaxSize().padding(pad)) {
                        PrimaryTabRow(selectedTabIndex = vm.tab.ordinal) {
                            Tab.entries.forEach { t ->
                                Tab(selected = vm.tab == t, onClick = { vm.tab = t }, text = { Text(t.name) })
                            }
                        }
                        val r = vm.result
                        when (vm.tab) {
                            Tab.Check -> if (r != null) {
                                BackHandler { vm.newCheck() }
                                ResultScreen(vm, r)
                            } else CheckScreen(vm)
                            Tab.History -> HistoryScreen(vm)
                            Tab.Settings -> SettingsScreen(vm, info)
                        }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    /** Tier-0 ingestion only: text the user explicitly shares to YUGA or selects and sends with "Check with YUGA". */
    private fun handle(i: Intent?) {
        val (text, source) = when (i?.action) {
            Intent.ACTION_SEND -> i.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString() to "share"
            Intent.ACTION_PROCESS_TEXT -> i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString() to "selection"
            else -> null to ""
        }
        if (!text.isNullOrBlank()) {
            vm.tab = Tab.Check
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
