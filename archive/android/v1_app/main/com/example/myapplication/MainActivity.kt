package com.example.myapplication

import android.content.Context
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicInteger
import threat.Analyzer
import threat.Engine
import threat.Explainer
import threat.ExplainerLlm
import threat.LlmEngine
import threat.LlmFiles

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                Surface(Modifier.fillMaxSize()) { ThreatScreen() }
            }
        }
    }
}

private data class UiResult(
    val analysis: Analyzer.Analysis,
    val explanation: String,
    val reasons: List<String>,
    val caption: String
)

private fun colorFor(verdict: String) = when (verdict) {
    "high_risk" -> Color(0xFFB3261E)
    "suspicious" -> Color(0xFFB26A00)
    "safe_unverified" -> Color(0xFF1E6B3A)
    else -> Color(0xFF5F6368)          // inconclusive, unsupported
}

/** Loads Llama if its files are on the phone. Slow: run off the main thread. */
private fun loadLlama(context: Context): Pair<LlmEngine?, String> {
    val files = LlmFiles.find(context)
    if (files == null) {
        val where = LlmFiles.folders(context).first().path
        return null to "Llama model not found, using standard explanations. Copy the .pte and tokenizer files to: $where"
    }
    val e = LlmEngine(files.model.path, files.tokenizer.path)
    e.load()
    return if (e.ready) e to "Llama ready (loaded in ${"%.1f".format(e.loadMillis / 1000.0)} s)"
    else null to "Llama could not load: ${e.loadError}"
}

@Composable
fun ThreatScreen() {
    val context = LocalContext.current
    var engine by remember { mutableStateOf<Engine?>(null) }
    var llm by remember { mutableStateOf<LlmEngine?>(null) }
    var llmStatus by remember { mutableStateOf("Checking for the Llama model...") }
    var loadError by remember { mutableStateOf<String?>(null) }
    var input by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<UiResult?>(null) }
    var busy by remember { mutableStateOf(false) }
    var explaining by remember { mutableStateOf(false) }
    val requestId = remember { AtomicInteger(0) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        try {
            engine = withContext(Dispatchers.Default) { Engine(context) }
        } catch (e: Throwable) {
            loadError = (e.cause ?: e).toString()
        }


         val loaded = withContext(Dispatchers.Default) { loadLlama(context) }
         llm = loaded.first
         llmStatus = loaded.second

    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Threat Check", fontSize = 26.sp, fontWeight = FontWeight.Bold)
        Text(
            "Checks SMS messages and links on this phone. Nothing is sent anywhere.",
            style = MaterialTheme.typography.bodyMedium
        )
        Text(llmStatus, style = MaterialTheme.typography.bodySmall)

        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            modifier = Modifier.fillMaxWidth(),
            minLines = 4,
            label = { Text("Paste an SMS or a link") }
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                enabled = engine != null && input.isNotBlank() && !busy,
                onClick = {
                    val e = engine
                    if (e != null) {
                        val id = requestId.incrementAndGet()
                        scope.launch {
                            busy = true
                            explaining = false
                            val r = withContext(Dispatchers.Default) {
                                val a = e.analyzer.analyze(input)
                                val ev = a.evidence()
                                UiResult(a, Explainer.templateExplanation(ev), Explainer.reasons(ev),
                                    "Standard explanation.")
                            }
                            if (id != requestId.get()) { busy = false; return@launch }
                            result = r
                            busy = false

                            val l = llm
                            if (l != null && r.analysis.verdict != "unsupported_input") {
                                explaining = true
                                val ex = ExplainerLlm.explain(r.analysis.evidence(), l)
                                if (id == requestId.get()) {
                                    val caption = when {
                                        ex.status == "llama" ->
                                            "Written on this phone by Llama 3.2 in ${"%.1f".format(ex.millis / 1000.0)} s. No internet used."
                                        ex.status == "template_only" -> "Standard explanation."
                                        else -> "Standard explanation (Llama: ${ex.status})."
                                    }
                                    result = r.copy(explanation = ex.text, caption = caption)
                                    explaining = false
                                }
                            }
                        }
                    }
                }
            ) { Text("Check") }
            OutlinedButton(onClick = {
                requestId.incrementAndGet()
                input = ""; result = null; busy = false; explaining = false
            }) { Text("Clear") }
        }

        if (loadError != null) {
            Text("Could not load the detection engine: $loadError", color = Color(0xFFB3261E))
        } else if (engine == null) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                CircularProgressIndicator(Modifier.padding(2.dp))
                Text("Loading detection engine...")
            }
        } else if (busy) {
            CircularProgressIndicator()
        }

        result?.let { ResultView(it, explaining) }
    }
}

@Composable
private fun ResultView(r: UiResult, explaining: Boolean) {
    val a = r.analysis
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Card(colors = CardDefaults.cardColors(containerColor = colorFor(a.verdict))) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    Explainer.LABELS[a.verdict] ?: a.verdict,
                    color = Color.White, fontSize = 22.sp, fontWeight = FontWeight.Bold
                )
                Text(r.explanation, color = Color.White)
                Text(
                    if (explaining) "Writing a clearer explanation with Llama on this phone..." else r.caption,
                    color = Color.White, style = MaterialTheme.typography.bodySmall
                )
            }
        }
        if (r.reasons.isNotEmpty()) {
            Text("Why", fontWeight = FontWeight.Bold)
            r.reasons.forEach { Text("• This message $it.") }
        }
        if (a.urls.isNotEmpty()) {
            Text("Links found", fontWeight = FontWeight.Bold)
            a.urls.forEach { Text(it) }
        }
        Text(a.reason, style = MaterialTheme.typography.bodySmall)
    }
}