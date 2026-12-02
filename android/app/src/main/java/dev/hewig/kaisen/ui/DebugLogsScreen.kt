package dev.hewig.kaisen.ui

import android.content.Intent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import uniffi.kaisen_ffi.clearRecentLogs
import uniffi.kaisen_ffi.getRecentLogs

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DebugLogsScreen(onBack: () -> Unit) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    var logs by remember { mutableStateOf(runCatching { getRecentLogs() }.getOrDefault(emptyList())) }
    val scrollState = rememberScrollState()

    LaunchedEffect(logs.size) {
        scrollState.scrollTo(scrollState.maxValue)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Debug Logs") },
                navigationIcon = {
                    TextButton(onClick = onBack) { Text("Back") }
                },
                actions = {
                    TextButton(onClick = { logs = runCatching { getRecentLogs() }.getOrDefault(emptyList()) }) {
                        Text("Refresh")
                    }
                    TextButton(
                        onClick = { clipboard.setText(AnnotatedString(logs.joinToString("\n"))) },
                        enabled = logs.isNotEmpty(),
                    ) { Text("Copy") }
                    TextButton(
                        onClick = {
                            val intent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, logs.joinToString("\n"))
                            }
                            context.startActivity(Intent.createChooser(intent, "Share Debug Logs"))
                        },
                        enabled = logs.isNotEmpty(),
                    ) { Text("Share") }
                    TextButton(
                        onClick = {
                            runCatching { clearRecentLogs() }
                            logs = emptyList()
                        },
                        enabled = logs.isNotEmpty(),
                    ) { Text("Clear") }
                },
            )
        },
    ) { padding ->
        Box(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(scrollState)
                .padding(16.dp),
        ) {
            if (logs.isEmpty()) {
                Text(
                    "No logs yet. Connect the tunnel and try a request, then tap Refresh.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                SelectionContainer {
                    Text(
                        logs.joinToString("\n"),
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    )
                }
            }
        }
    }
}
