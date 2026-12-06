package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.Forward
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.data.StoredProxy
import dev.hewig.kaisen.data.StoredRuleAction
import dev.hewig.kaisen.data.shortLabel
import dev.hewig.kaisen.data.uniqueFfiNames
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.kaisen_ffi.ProxyProtocol
import uniffi.kaisen_ffi.ProxyValidationResult
import uniffi.kaisen_ffi.validateProxy

private const val TAILSCALE_KEYS_URL = "https://login.tailscale.com/admin/settings/keys"

@Composable
fun SettingsTab(
    settings: Settings,
    connected: Boolean,
    onOpenLogs: () -> Unit,
    update: (Settings) -> Unit,
) {
    val uriHandler = LocalUriHandler.current
    val scope = rememberCoroutineScope()
    val latestSettings by rememberUpdatedState(settings)
    var editing by remember { mutableStateOf<StoredProxy?>(null) }
    var dialog by remember { mutableStateOf<String?>(null) }
    var probingAll by remember { mutableStateOf(false) }
    var probeResults by remember { mutableStateOf<Map<String, ProxyValidationResult>>(emptyMap()) }

    if (connected) Text("Settings take effect on the next connection.")

    Section("Tailnet") {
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
        val tsProxyName = settings.profiles.firstOrNull { it.id == settings.tailscaleProxyId }?.displayName ?: "Direct"
        TextButton(onClick = { dialog = "ts_proxy" }) {
            Text("Connect via Proxy · $tsProxyName")
        }
    }

    Section("Proxy") {
        ProxyChoice("Off (Direct)", settings.selected == null, { update(settings.copy(selected = null)) })
        settings.profiles.forEach { profile ->
            val relay = if (profile.protocol == ProxyProtocol.HTTP2) {
                profile.dialerProxyId?.let { id -> settings.profiles.firstOrNull { it.id == id } }
            } else null
            val base = "${profile.protocol.shortLabel} · ${profile.host}:${profile.port}"
            val address = if (relay != null) "$base · via ${relay.displayName}" else base
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    ProxyChoice(
                        profile.displayName,
                        settings.selected == profile.id,
                        { update(settings.copy(selected = profile.id)) },
                        address,
                    )
                }
                probeResults[profile.id]?.let { res ->
                    Text(
                        if (res.ok) "${res.latencyMs} ms" else "Failed",
                        style = MaterialTheme.typography.labelMedium,
                        color = when {
                            !res.ok -> MaterialTheme.colorScheme.error
                            res.latencyMs < 200u -> MaterialTheme.colorScheme.primary
                            else -> MaterialTheme.colorScheme.tertiary
                        },
                        modifier = Modifier.padding(end = 4.dp),
                    )
                }
                TextButton(onClick = { editing = profile }) { Text("Edit") }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { editing = StoredProxy() }) { Text("Add profile") }
            if (settings.profiles.isNotEmpty()) {
                TextButton(
                    enabled = !probingAll,
                    onClick = {
                        val valid = settings.profiles.filter { it.host.isNotBlank() }
                        if (valid.isEmpty()) return@TextButton
                        probingAll = true
                        probeResults = emptyMap()
                        scope.launch {
                            try {
                                val nameById = valid.uniqueFfiNames()
                                val ffiAll = valid.map { it.profile(nameById) }
                                val results = withContext(Dispatchers.IO) {
                                    valid.map { p ->
                                        async { p.id to validateProxy(p.profile(nameById), ffiAll) }
                                    }.awaitAll().toMap()
                                }
                                probeResults = results
                                val current = latestSettings
                                val updatedProfiles = current.profiles.map { p ->
                                    val res = results[p.id]
                                    if (res != null && res.ok && res.resolvedProtocol != p.protocol) {
                                        p.copy(protocol = res.resolvedProtocol)
                                    } else p
                                }
                                if (updatedProfiles != current.profiles) {
                                    update(current.copy(profiles = updatedProfiles))
                                }
                            } finally {
                                probingAll = false
                            }
                        }
                    },
                ) { Text(if (probingAll) "Testing…" else "Test all") }
            }
        }
    }

    Section("Development") {
        TextButton(onClick = { dialog = "cidr" }) { Text("Localhost CIDR · ${settings.cidr}") }
        if (settings.forwards.isNotEmpty()) {
            Text("Port forwards", style = MaterialTheme.typography.labelLarge)
            settings.forwards.forEach { forward ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("${forward.virtual} → 127.0.0.1:${forward.local}", Modifier.weight(1f))
                    TextButton(onClick = { update(settings.copy(forwards = settings.forwards - forward)) }) {
                        Text("Remove")
                    }
                }
            }
        }
        TextButton(onClick = { dialog = "forward" }) { Text("Add port forward") }
    }

    Section("Routing") {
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
                StoredRuleAction.TAILNET -> "Tailnet"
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
        TextButton(onClick = { dialog = "rule" }) { Text("Add routing rule") }
        HorizontalDivider(Modifier.padding(vertical = 4.dp))
        Text("Bypass domains", style = MaterialTheme.typography.labelLarge)
        Text(settings.bypass.joinToString(", ").ifBlank { "None" }, style = MaterialTheme.typography.bodySmall)
        TextButton(onClick = { dialog = "domains" }) { Text("Edit bypass domains") }
    }

    Section("Diagnostics") {
        TextButton(onClick = onOpenLogs) { Text("Debug logs") }
    }

    Section("About") {
        val context = LocalContext.current
        val versionLabel = remember(context) {
            runCatching {
                val info = context.packageManager.getPackageInfo(context.packageName, 0)
                val name = info.versionName ?: "0.1.0"
                val code = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                    info.longVersionCode
                } else {
                    @Suppress("DEPRECATION")
                    info.versionCode.toLong()
                }
                "$name ($code)"
            }.getOrDefault("0.1.0")
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Version")
            Text(versionLabel, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Virtual DNS")
            Text("198.18.0.2", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }

    val dismiss = { dialog = null }
    when (dialog) {
        "auth" -> {
            var key by remember { mutableStateOf(settings.authKey) }
            Editor(
                "Tailscale auth key",
                dismiss,
                key.isBlank() || key.trim().startsWith("tskey-auth-"),
                { update(settings.copy(authKey = key.trim(), encryptedAuthKeyFallback = null)); dismiss() },
            ) {
                Field("tskey-auth-…", key, { key = it }, secret = true)
                TextButton(onClick = { uriHandler.openUri(TAILSCALE_KEYS_URL) }) {
                    Text("Create key in Tailscale Admin Console")
                }
            }
        }
        "ts_proxy" -> {
            var chosen by remember { mutableStateOf(settings.tailscaleProxyId) }
            Editor("Tailscale transport", dismiss, true, {
                update(settings.copy(tailscaleProxyId = chosen))
                dismiss()
            }) {
                Text(
                    "Route Tailscale controlplane and DERP relay through an HTTP proxy when direct DERP is unreachable.",
                    style = MaterialTheme.typography.bodySmall,
                )
                ProxyChoice("Direct", chosen == null, { chosen = null })
                settings.profiles.forEach { profile ->
                    ProxyChoice(profile.displayName, chosen == profile.id, { chosen = profile.id })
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
