package dev.hewig.kaisen.ui

import android.text.format.Formatter
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.vpn.TunnelState

@Composable
fun TunnelTab(
    state: TunnelState,
    settings: Settings,
    message: String?,
    onOpenTraffic: (Int) -> Unit,
    toggle: (Boolean) -> Unit,
) {
    val connected = state.active != null
    val routes = state.active ?: settings
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current

    Section("Connection") {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Spacer(
                Modifier
                    .size(10.dp)
                    .background(
                        if (connected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                        CircleShape,
                    ),
            )
            Text(
                if (connected) "Connected" else "Disconnected",
                Modifier.weight(1f).padding(start = 10.dp),
            )
            Switch(
                checked = connected,
                onCheckedChange = toggle,
                enabled = !state.alwaysOn,
                modifier = Modifier.semantics { contentDescription = "VPN tunnel" },
            )
        }
        if (state.alwaysOn) {
            Text(
                "Always-on VPN is enabled in Android system settings.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        (message ?: state.error)?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }

    state.tailnetLockCommand?.let { lockCmd ->
        Section("Tailnet Lock") {
            Text(
                "This device needs to be signed on a trusted Tailscale node:",
                color = MaterialTheme.colorScheme.error,
            )
            Text(
                lockCmd,
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            )
            TextButton(onClick = { clipboard.setText(AnnotatedString(lockCmd)) }) {
                Text("Copy sign command")
            }
        }
    }

    Section("Live tunnel stats") {
        val stats = state.stats
        DetailRow("Transmit", Formatter.formatShortFileSize(context, stats?.bytesTx?.toLong() ?: 0L))
        DetailRow("Receive", Formatter.formatShortFileSize(context, stats?.bytesRx?.toLong() ?: 0L))
        DetailRow(
            "TCP · active / total",
            "${stats?.activeTcpSessions ?: 0uL} / ${stats?.totalTcpSessions ?: 0uL}",
            onClick = if (connected) ({ onOpenTraffic(0) }) else null,
        )
        DetailRow(
            "DNS queries",
            (stats?.dnsQueries ?: 0uL).toString(),
            onClick = if (connected) ({ onOpenTraffic(2) }) else null,
        )
        if (connected) {
            TextButton(onClick = { onOpenTraffic(0) }) { Text("View traffic details") }
        }
    }

    Section("Active routing") {
        DetailRow("Localhost", routes.cidr)
        DetailRow(
            "Tailscale",
            when {
                !routes.tailscale -> "Off"
                routes.authKey.isBlank() -> "Needs Key"
                else -> "Enabled"
            },
        )
        DetailRow("HTTP/2 Proxy", routes.proxy?.displayName ?: "Off")
    }
}

@Composable
private fun DetailRow(label: String, value: String, onClick: (() -> Unit)? = null) {
    val mod = if (onClick != null) Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 2.dp) else Modifier.fillMaxWidth()
    Row(mod, horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, Modifier.weight(1f))
        Text(value)
    }
}
