package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import dev.hewig.kaisen.BuildConfig
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.update.Updater

@Composable
fun SettingsTab(
    settings: Settings,
    connected: Boolean,
    onOpenLogs: () -> Unit,
    update: (Settings) -> Unit,
) {
    if (connected) Text("Settings take effect on the next connection.")

    TailnetSection(settings, update)
    ProxySection(settings, update)
    DevelopmentSection(settings, update)
    RoutingSection(settings, update)
    Section("Diagnostics") {
        TextButton(onClick = onOpenLogs) { Text("Debug logs") }
    }
    if (Updater.enabled) UpdateSection()
    AboutSection()
}

@Composable
private fun AboutSection() {
    Section("About") {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Version")
            Text("${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Virtual DNS")
            Text("198.18.0.2", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
