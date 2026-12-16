package dev.hewig.kaisen.ui

import android.text.format.Formatter
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.update.UpdateState
import dev.hewig.kaisen.update.Updater

/** Shown on the Tunnel tab only while there is an update to act on. */
@Composable
internal fun UpdateBanner() {
    val state by Updater.state.collectAsState()
    if (state.release != null) Section("Update available") { UpdateStatus(state) }
}

@Composable
internal fun UpdateSection() {
    val context = LocalContext.current
    val state by Updater.state.collectAsState()
    var autoCheck by remember { mutableStateOf(Updater.autoCheck(context)) }

    Section("Updates") {
        SwitchRow("Check automatically", autoCheck, {
            autoCheck = it
            Updater.setAutoCheck(context, it)
        }, description = "Check for updates automatically")
        UpdateStatus(state)
        if (state is UpdateState.Available) CheckButton()
    }
}

@Composable
private fun UpdateStatus(state: UpdateState) {
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current

    state.release?.let {
        Text("Kaisen ${it.label} · ${Formatter.formatShortFileSize(context, it.size)}")
    }
    when (state) {
        UpdateState.Idle -> CheckButton()
        UpdateState.Checking -> Text("Checking for updates…")
        UpdateState.UpToDate -> {
            Text("Kaisen is up to date.")
            CheckButton()
        }
        is UpdateState.CheckFailed -> {
            Text(state.message, color = MaterialTheme.colorScheme.error)
            CheckButton()
        }
        is UpdateState.Available -> {
            state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Text(
                "Kaisen closes to install the update. A connected tunnel reconnects afterwards.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { Updater.install(context, state.release) }) { Text("Update") }
                TextButton(onClick = { uriHandler.openUri(state.release.pageUrl) }) { Text("What's new") }
            }
        }
        is UpdateState.Downloading -> {
            LinearProgressIndicator(progress = { state.progress }, modifier = Modifier.fillMaxWidth())
            TextButton(onClick = { Updater.cancel(context) }) { Text("Cancel") }
        }
        is UpdateState.Installing -> {
            if (state.dialog == null) {
                Text("Installing…")
            } else {
                Text("Waiting for your approval…")
                Button(onClick = { Updater.showDialog(context) }) { Text("Continue") }
            }
        }
    }
}

@Composable
private fun CheckButton() {
    val context = LocalContext.current
    TextButton(onClick = { Updater.check(context) }) { Text("Check for updates") }
}
