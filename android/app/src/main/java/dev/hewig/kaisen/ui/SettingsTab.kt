package dev.hewig.kaisen.ui

import android.content.Intent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.Forward
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.data.StoredProxy
import dev.hewig.kaisen.data.StoredRule
import dev.hewig.kaisen.data.StoredRuleAction
import dev.hewig.kaisen.data.StoredRuleKind
import uniffi.kaisen_ffi.clearRecentLogs
import uniffi.kaisen_ffi.getRecentLogs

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
            val relay = profile.dialerProxyId?.let { id -> settings.profiles.firstOrNull { it.id == id } }
            val address = if (relay != null) "${profile.host}:${profile.port} · via ${relay.displayName}" else "${profile.host}:${profile.port}"
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    ProxyChoice(
                        profile.displayName,
                        settings.selected == profile.id,
                        { update(settings.copy(selected = profile.id)) },
                        address,
                    )
                }
                TextButton(onClick = { editing = profile }) { Text("Edit") }
            }
        }
        TextButton(onClick = { editing = StoredProxy() }) { Text("Add profile") }
    }

    Section("Routing Rules") {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Bypass China (CN)", Modifier.weight(1f))
            Switch(
                settings.bypassCN,
                { update(settings.copy(bypassCN = it)) },
                modifier = Modifier.semantics { contentDescription = "Bypass China" },
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Bypass Japan (JP)", Modifier.weight(1f))
            Switch(
                settings.bypassJP,
                { update(settings.copy(bypassJP = it)) },
                modifier = Modifier.semantics { contentDescription = "Bypass Japan" },
            )
        }
        settings.rules.forEach { rule ->
            val target = when (rule.action) {
                StoredRuleAction.DIRECT -> "Direct"
                StoredRuleAction.REJECT -> "Reject"
                StoredRuleAction.PROXY -> rule.targetProxyId
                    ?.let { id -> settings.profiles.firstOrNull { it.id == id }?.displayName }
                    ?: "Default Proxy"
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(rule.value)
                    Text("${rule.kind.label} → $target", style = MaterialTheme.typography.bodySmall)
                }
                TextButton(onClick = { update(settings.copy(rules = settings.rules - rule)) }) {
                    Text("Remove")
                }
            }
        }
        TextButton(onClick = { dialog = "rule" }) { Text("Add rule") }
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

    Section("Diagnostics") {
        TextButton(onClick = { dialog = "logs" }) { Text("View debug logs") }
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
                Field("Virtual port", virtual, { virtual = it }, imeAction = ImeAction.Next, keyboardType = KeyboardType.Number)
                Field("Local port", local, { local = it }, imeAction = ImeAction.Done, keyboardType = KeyboardType.Number)
                if (duplicate) Text("This virtual port already has a forward.")
            }
        }
        "rule" -> {
            RuleEditor(
                profiles = settings.profiles,
                dismiss = dismiss,
                save = { newRule ->
                    update(settings.copy(rules = settings.rules + newRule))
                    dismiss()
                },
            )
        }
        "logs" -> {
            val clipboard = LocalClipboardManager.current
            val context = LocalContext.current
            var logs by remember { mutableStateOf(runCatching { getRecentLogs() }.getOrDefault(emptyList())) }
            AlertDialog(
                onDismissRequest = dismiss,
                title = { Text("Debug Logs") },
                text = {
                    val content = if (logs.isEmpty()) "No logs yet." else logs.joinToString("\n")
                    Text(
                        content,
                        modifier = Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    )
                },
                confirmButton = {
                    Row(horizontalArrangement = Arrangement.spacedBy(2.dp)) {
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
                    }
                },
                dismissButton = { TextButton(onClick = dismiss) { Text("Close") } },
            )
        }
    }

    editing?.let { profile ->
        val exists = settings.profiles.any { it.id == profile.id }
        ProxyEditor(
            profile,
            settings.profiles.filterNot { it.id == profile.id },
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
                        profiles = settings.profiles
                            .filterNot { it.id == profile.id }
                            .map { if (it.dialerProxyId == profile.id) it.copy(dialerProxyId = null) else it },
                        selected = settings.selected.takeUnless { it == profile.id },
                    ),
                )
                editing = null
            }) else null,
        )
    }
}
