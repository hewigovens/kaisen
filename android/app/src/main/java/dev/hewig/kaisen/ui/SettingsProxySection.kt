package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.data.StoredProxy
import dev.hewig.kaisen.data.profile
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

@Composable
internal fun ProxySection(settings: Settings, update: (Settings) -> Unit) {
    val scope = rememberCoroutineScope()
    // Settings can change while a probe is in flight; its result is merged into the latest ones.
    val latestSettings by rememberUpdatedState(settings)
    var editing by remember { mutableStateOf<StoredProxy?>(null) }
    var probingAll by remember { mutableStateOf(false) }
    var probeResults by remember { mutableStateOf<Map<String, ProxyValidationResult>>(emptyMap()) }

    fun testAll() {
        val valid = settings.profiles.filter { it.host.isNotBlank() }
        if (valid.isEmpty()) return
        probingAll = true
        probeResults = emptyMap()
        scope.launch {
            try {
                val results = probeAll(valid)
                probeResults = results
                val current = latestSettings
                val resolved = current.profiles.map { p ->
                    val res = results[p.id]
                    if (res != null && res.ok && res.resolvedProtocol != p.protocol) {
                        p.copy(protocol = res.resolvedProtocol)
                    } else p
                }
                if (resolved != current.profiles) {
                    update(current.copy(profiles = resolved))
                }
            } finally {
                probingAll = false
            }
        }
    }

    Section("Proxy") {
        ProxyChoice("Off (Direct)", settings.selected == null, { update(settings.copy(selected = null)) })
        settings.profiles.forEach { profile ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    ProxyChoice(
                        profile.displayName,
                        settings.selected == profile.id,
                        { update(settings.copy(selected = profile.id)) },
                        profile.address(settings.profiles),
                    )
                }
                probeResults[profile.id]?.let { ProbeLatency(it) }
                TextButton(onClick = { editing = profile }) { Text("Edit") }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { editing = StoredProxy() }) { Text("Add profile") }
            if (settings.profiles.isNotEmpty()) {
                TextButton(enabled = !probingAll, onClick = { testAll() }) {
                    Text(if (probingAll) "Testing…" else "Test all")
                }
            }
        }
    }

    editing?.let { profile ->
        val exists = settings.profiles.any { it.id == profile.id }
        ProxyEditor(
            profile,
            settings.profiles.filterNot { it.id == profile.id },
            { editing = null },
            { saved ->
                update(settings.withProfile(saved))
                editing = null
            },
            if (exists) ({
                update(settings.withoutProfile(profile.id))
                editing = null
            }) else null,
        )
    }
}

@Composable
private fun ProbeLatency(result: ProxyValidationResult) {
    Text(
        if (result.ok) "${result.latencyMs} ms" else "Failed",
        style = MaterialTheme.typography.labelMedium,
        color = when {
            !result.ok -> MaterialTheme.colorScheme.error
            result.latencyMs < 200u -> MaterialTheme.colorScheme.primary
            else -> MaterialTheme.colorScheme.tertiary
        },
        modifier = Modifier.padding(end = 4.dp),
    )
}

private fun StoredProxy.address(profiles: List<StoredProxy>): String {
    val relay = if (protocol == ProxyProtocol.HTTP2) {
        dialerProxyId?.let { id -> profiles.firstOrNull { it.id == id } }
    } else null
    val base = "${protocol.shortLabel} · $host:$port"
    return if (relay != null) "$base · via ${relay.displayName}" else base
}

private suspend fun probeAll(profiles: List<StoredProxy>): Map<String, ProxyValidationResult> {
    val nameById = profiles.uniqueFfiNames()
    val ffiProfiles = profiles.map { it.profile(nameById) }
    return withContext(Dispatchers.IO) {
        profiles.map { p ->
            async { p.id to validateProxy(p.profile(nameById), ffiProfiles) }
        }.awaitAll().toMap()
    }
}
