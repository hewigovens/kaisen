package dev.hewig.kaisen.ui

import android.os.Build
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import dev.hewig.kaisen.data.Settings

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
    RoutingSection(settings, update)
    Section("Diagnostics") {
        TextButton(onClick = onOpenLogs) { Text("Debug logs") }
    }
    if (settings.developer) DevelopmentSection(settings, update)
    AboutSection(settings.developer) { update(settings.copy(developer = !settings.developer)) }
}

@Composable
private fun AboutSection(developer: Boolean, onToggleDeveloper: () -> Unit) {
    val context = LocalContext.current
    val haptics = LocalHapticFeedback.current
    var developerMenu by remember { mutableStateOf(false) }
    val versionLabel = remember(context) {
        runCatching {
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            val name = info.versionName ?: "0.1.0"
            val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                info.versionCode.toLong()
            }
            "$name ($code)"
        }.getOrDefault("0.1.0")
    }
    Section("About") {
        Box {
            Row(
                Modifier.fillMaxWidth().pointerInput(Unit) {
                    detectTapGestures(onLongPress = {
                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                        developerMenu = true
                    })
                },
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text("Version")
                Text(versionLabel, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            DropdownMenu(developerMenu, onDismissRequest = { developerMenu = false }) {
                DropdownMenuItem(
                    text = { Text("Developer mode") },
                    trailingIcon = { Checkbox(developer, onCheckedChange = null) },
                    onClick = {
                        developerMenu = false
                        onToggleDeveloper()
                    },
                )
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Virtual DNS")
            Text("198.18.0.2", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
