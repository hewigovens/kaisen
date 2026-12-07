package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.data.StoredProxy

private const val TAILSCALE_KEYS_URL = "https://login.tailscale.com/admin/settings/keys"

@Composable
internal fun TailnetSection(settings: Settings, update: (Settings) -> Unit) {
    val uriHandler = LocalUriHandler.current
    var editingAuthKey by remember { mutableStateOf(false) }
    var pickingTransport by remember { mutableStateOf(false) }

    Section("Tailnet") {
        SwitchRow("Enable Tailscale", settings.tailscale, { update(settings.copy(tailscale = it)) })
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { editingAuthKey = true }) {
                Text(if (settings.authKey.isEmpty()) "Set auth key" else "Change auth key")
            }
            TextButton(onClick = { uriHandler.openUri(TAILSCALE_KEYS_URL) }) {
                Text("Get auth key")
            }
        }
        val transport = settings.profiles.firstOrNull { it.id == settings.tailscaleProxyId }?.displayName ?: "Direct"
        TextButton(onClick = { pickingTransport = true }) {
            Text("Connect via Proxy · $transport")
        }
    }

    if (editingAuthKey) {
        AuthKeyEditor(settings.authKey, dismiss = { editingAuthKey = false }) { key ->
            update(settings.copy(authKey = key, encryptedAuthKeyFallback = null))
            editingAuthKey = false
        }
    }
    if (pickingTransport) {
        TransportPicker(settings.profiles, settings.tailscaleProxyId, dismiss = { pickingTransport = false }) { proxyId ->
            update(settings.copy(tailscaleProxyId = proxyId))
            pickingTransport = false
        }
    }
}

@Composable
private fun AuthKeyEditor(current: String, dismiss: () -> Unit, save: (String) -> Unit) {
    val uriHandler = LocalUriHandler.current
    var key by remember { mutableStateOf(current) }

    Editor(
        "Tailscale auth key",
        dismiss,
        key.isBlank() || key.trim().startsWith("tskey-auth-"),
        { save(key.trim()) },
    ) {
        Field("tskey-auth-…", key, { key = it }, secret = true)
        TextButton(onClick = { uriHandler.openUri(TAILSCALE_KEYS_URL) }) {
            Text("Create key in Tailscale Admin Console")
        }
    }
}

@Composable
private fun TransportPicker(
    profiles: List<StoredProxy>,
    current: String?,
    dismiss: () -> Unit,
    save: (String?) -> Unit,
) {
    var chosen by remember { mutableStateOf(current) }

    Editor("Tailscale transport", dismiss, true, { save(chosen) }) {
        Text(
            "Route Tailscale controlplane and DERP relay through an HTTP proxy when direct DERP is unreachable.",
            style = MaterialTheme.typography.bodySmall,
        )
        ProxyChoice("Direct", chosen == null, { chosen = null })
        profiles.forEach { profile ->
            ProxyChoice(profile.displayName, chosen == profile.id, { chosen = profile.id })
        }
    }
}
