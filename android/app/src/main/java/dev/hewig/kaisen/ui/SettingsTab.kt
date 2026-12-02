package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.Forward
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.data.StoredProxy

private const val TAILSCALE_KEYS_URL = "https://login.tailscale.com/admin/settings/keys"

@Composable
fun SettingsTab(settings: Settings, connected: Boolean, update: (Settings) -> Unit) {
    val uriHandler = LocalUriHandler.current
    var editing by remember { mutableStateOf<StoredProxy?>(null) }
    var dialog by remember { mutableStateOf<String?>(null) }

    if (connected) Text("Settings take effect on the next connection.")

    Section("Tailscale") {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Enable Tailscale", Modifier.weight(1f))
            Switch(
                settings.tailscale,
                { update(settings.copy(tailscale = it)) },
                modifier = Modifier.semantics { contentDescription = "Enable Tailscale" },
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { dialog = "auth" }) {
                Text(if (settings.authKey.isEmpty()) "Set auth key" else "Change auth key")
            }
            TextButton(onClick = { uriHandler.openUri(TAILSCALE_KEYS_URL) }) {
                Text("Get auth key")
            }
        }
    }

    Section("HTTP/2 Proxy") {
        ProxyChoice("Off", settings.selected == null, { update(settings.copy(selected = null)) })
        settings.profiles.forEach { profile ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    ProxyChoice(
                        profile.displayName,
                        settings.selected == profile.id,
                        { update(settings.copy(selected = profile.id)) },
                        "${profile.host}:${profile.port}",
                    )
                }
                TextButton(onClick = { editing = profile }) { Text("Edit") }
            }
        }
        TextButton(onClick = { editing = StoredProxy() }) { Text("Add profile") }
    }

    Section("Localhost") {
        TextButton(onClick = { dialog = "cidr" }) { Text("Virtual CIDR · ${settings.cidr}") }
        Text("Port forwards", style = MaterialTheme.typography.labelLarge)
        settings.forwards.forEach { forward ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("${forward.virtual} → 127.0.0.1:${forward.local}", Modifier.weight(1f))
                TextButton(onClick = { update(settings.copy(forwards = settings.forwards - forward)) }) {
                    Text("Remove")
                }
            }
        }
        TextButton(onClick = { dialog = "forward" }) { Text("Add port forward") }
    }

    Section("Bypass Domains") {
        Text(settings.bypass.joinToString("\n").ifBlank { "None" })
        TextButton(onClick = { dialog = "domains" }) { Text("Edit domains") }
    }

    val dismiss = { dialog = null }
    when (dialog) {
        "auth" -> {
            var key by remember { mutableStateOf(settings.authKey) }
            Editor(
                "Tailscale auth key",
                dismiss,
                key.isBlank() || key.trim().startsWith("tskey-auth-"),
                { update(settings.copy(authKey = key.trim())); dismiss() },
            ) {
                Field("tskey-auth-…", key, { key = it }, secret = true)
                TextButton(onClick = { uriHandler.openUri(TAILSCALE_KEYS_URL) }) {
                    Text("Create key in Tailscale Admin Console")
                }
            }
        }
        "cidr" -> {
            var cidr by remember { mutableStateOf(settings.cidr) }
            val address = cidr.substringBefore('/')
            val prefix = cidr.substringAfter('/', "").toIntOrNull()
            val valid = isValidIpv4(address) && prefix != null && prefix in 0..32
            Editor("Localhost network", dismiss, valid, {
                update(settings.copy(cidr = cidr))
                dismiss()
            }) { Field("Virtual IPv4 CIDR", cidr, { cidr = it.trim() }) }
        }
        "domains" -> {
            var domains by remember { mutableStateOf(settings.bypass.joinToString("\n")) }
            Editor("Bypass domains", dismiss, true, {
                update(settings.copy(bypass = domains.lines().map { it.trim() }.filter { it.isNotEmpty() }.distinct()))
                dismiss()
            }) {
                OutlinedTextField(domains, { domains = it }, label = { Text("One domain per line") })
            }
        }
        "forward" -> {
            var virtual by remember { mutableStateOf("") }
            var local by remember { mutableStateOf("") }
            val source = portNumber(virtual)
            val target = portNumber(local)
            val duplicate = settings.forwards.any { it.virtual == source }
            Editor("Port forward", dismiss, source != null && target != null && !duplicate, {
                update(settings.copy(forwards = settings.forwards + Forward(requireNotNull(source), requireNotNull(target))))
                dismiss()
            }) {
                Field("Virtual port", virtual, { virtual = it })
                Field("Local port", local, { local = it })
                if (duplicate) Text("This virtual port already has a forward.")
            }
        }
    }

    editing?.let { profile ->
        val exists = settings.profiles.any { it.id == profile.id }
        ProxyEditor(
            profile,
            { editing = null },
            { saved ->
                val profiles = if (exists) settings.profiles.map { if (it.id == saved.id) saved else it }
                else settings.profiles + saved
                update(settings.copy(profiles = profiles, selected = if (settings.profiles.isEmpty()) saved.id else settings.selected))
                editing = null
            },
            if (exists) ({
                update(
                    settings.copy(
                        profiles = settings.profiles.filterNot { it.id == profile.id },
                        selected = settings.selected.takeUnless { it == profile.id },
                    ),
                )
                editing = null
            }) else null,
        )
    }
}
