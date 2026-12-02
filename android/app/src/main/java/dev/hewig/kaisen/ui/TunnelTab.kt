package dev.hewig.kaisen.ui

import android.text.format.Formatter
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.vpn.TunnelState

@Composable
fun TunnelTab(state: TunnelState, settings: Settings, message: String?, toggle: (Boolean) -> Unit) {
    val connected = state.active != null
    val routes = state.active ?: settings
    val context = LocalContext.current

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
                modifier = Modifier.semantics { contentDescription = "VPN tunnel" },
            )
        }
        (message ?: state.error)?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }

    Section("Tunnel stats") {
        val stats = state.stats
        DetailRow("Transmit", Formatter.formatShortFileSize(context, stats?.bytesTx?.toLong() ?: 0L))
        DetailRow("Receive", Formatter.formatShortFileSize(context, stats?.bytesRx?.toLong() ?: 0L))
        DetailRow("TCP · active / total", "${stats?.activeTcpSessions ?: 0uL} / ${stats?.totalTcpSessions ?: 0uL}")
        DetailRow("DNS queries", (stats?.dnsQueries ?: 0uL).toString())
    }

    Section("Active routing") {
        DetailRow("Localhost", routes.cidr)
        DetailRow(
            "Tailscale",
            if (routes.tailscale && routes.authKey.isNotBlank()) "Enabled"
            else routes.proxy?.displayName ?: "Direct",
        )
        DetailRow("HTTP/2 Proxy", routes.proxy?.displayName ?: "Off")
    }
}

@Composable
private fun DetailRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, Modifier.weight(1f))
        Text(value)
    }
}
