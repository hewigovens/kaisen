package dev.hewig.kaisen.ui

import android.text.format.Formatter
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.vpn.KaisenVpnService
import dev.hewig.kaisen.vpn.TunnelState
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.delay

@Composable
fun TunnelTab(state: TunnelState, settings: Settings, message: String?, toggle: (Boolean) -> Unit) {
    val connected = state.active != null
    val routes = state.active ?: settings
    val context = LocalContext.current
    var trafficTab by remember { mutableStateOf<Int?>(null) }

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
        DetailRow(
            "TCP · active / total",
            "${stats?.activeTcpSessions ?: 0uL} / ${stats?.totalTcpSessions ?: 0uL}",
            onClick = if (connected) ({ trafficTab = 0 }) else null,
        )
        DetailRow(
            "DNS queries",
            (stats?.dnsQueries ?: 0uL).toString(),
            onClick = if (connected) ({ trafficTab = 2 }) else null,
        )
        if (connected) {
            TextButton(onClick = { trafficTab = 0 }) { Text("View traffic details") }
        }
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

    trafficTab?.let { initial ->
        TrafficDetailsDialog(initialTab = initial, dismiss = { trafficTab = null })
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

@Composable
private fun TrafficDetailsDialog(initialTab: Int, dismiss: () -> Unit) {
    var tab by remember { mutableIntStateOf(initialTab) }
    var details by remember { mutableStateOf(KaisenVpnService.trafficDetails()) }
    val timeFormat = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    LaunchedEffect(Unit) {
        while (true) {
            details = KaisenVpnService.trafficDetails()
            delay(2000)
        }
    }

    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text("Traffic Details") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(selected = tab == 0, onClick = { tab = 0 }, label = { Text("Active (${details?.activeConnections?.size ?: 0})") })
                    FilterChip(selected = tab == 1, onClick = { tab = 1 }, label = { Text("Recent (${details?.recentConnections?.size ?: 0})") })
                    FilterChip(selected = tab == 2, onClick = { tab = 2 }, label = { Text("DNS (${details?.recentDns?.size ?: 0})") })
                }
                Column(
                    Modifier.heightIn(max = 320.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    when (tab) {
                        0 -> {
                            val list = details?.activeConnections.orEmpty()
                            if (list.isEmpty()) Text("No active TCP connections")
                            else list.forEach { c ->
                                Text(
                                    "${c.target}\n${c.route} · ${c.outbound} · ${timeFormat.format(Date(c.timestamp.toLong() * 1000))}",
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                )
                            }
                        }
                        1 -> {
                            val list = details?.recentConnections.orEmpty()
                            if (list.isEmpty()) Text("No recent TCP connections")
                            else list.forEach { c ->
                                Text(
                                    "${c.target}\n${c.route} · ${c.outbound} · ${timeFormat.format(Date(c.timestamp.toLong() * 1000))}",
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                )
                            }
                        }
                        2 -> {
                            val list = details?.recentDns.orEmpty()
                            if (list.isEmpty()) Text("No recent DNS queries")
                            else list.forEach { q ->
                                Text(
                                    "${timeFormat.format(Date(q.timestamp.toLong() * 1000))}  ${q.domain}",
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = { details = KaisenVpnService.trafficDetails() }) { Text("Refresh") } },
        dismissButton = { TextButton(onClick = dismiss) { Text("Close") } },
    )
}
