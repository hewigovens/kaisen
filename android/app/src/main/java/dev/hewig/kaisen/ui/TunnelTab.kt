package dev.hewig.kaisen.ui

import android.text.format.Formatter
import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.R
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.data.shortLabel
import dev.hewig.kaisen.vpn.TunnelState

@Composable
fun TunnelTab(
    state: TunnelState,
    settings: Settings,
    message: String?,
    onOpenTraffic: (Int) -> Unit,
    onSelectProxy: (String?) -> Unit,
    toggle: (Boolean) -> Unit,
) {
    val connected = state.active != null
    val routes = state.active ?: settings
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    var pickingProxy by remember { mutableStateOf(false) }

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
        DetailRow(
            iconRes = R.drawable.ic_stat_tx,
            badgeColor = Color(0xFF2563EB),
            label = "Transmit",
            value = Formatter.formatShortFileSize(context, stats?.bytesTx?.toLong() ?: 0L),
        )
        DetailRow(
            iconRes = R.drawable.ic_stat_rx,
            badgeColor = Color(0xFF16A34A),
            label = "Receive",
            value = Formatter.formatShortFileSize(context, stats?.bytesRx?.toLong() ?: 0L),
        )
        DetailRow(
            iconRes = R.drawable.ic_stat_tcp,
            badgeColor = Color(0xFF0D9488),
            label = "TCP · active / total",
            value = "${stats?.activeTcpSessions ?: 0uL} / ${stats?.totalTcpSessions ?: 0uL}",
            onClick = if (connected) ({ onOpenTraffic(0) }) else null,
        )
        DetailRow(
            iconRes = R.drawable.ic_stat_dns,
            badgeColor = Color(0xFFEA580C),
            label = "DNS queries",
            value = (stats?.dnsQueries ?: 0uL).toString(),
            onClick = if (connected) ({ onOpenTraffic(2) }) else null,
        )
        if (connected) {
            TextButton(onClick = { onOpenTraffic(0) }) { Text("View traffic details") }
        }
    }

    Section("Active routing") {
        routes.localhostCidr?.let { cidr ->
            DetailRow(
                iconRes = R.drawable.ic_route_localhost,
                badgeColor = Color(0xFFEA580C),
                label = "Localhost",
                value = cidr,
            )
        }
        DetailRow(
            iconRes = R.drawable.ic_route_tailscale,
            badgeColor = Color(0xFF4F46E5),
            label = "Tailscale",
            value = when {
                !routes.tailscale -> "Off"
                routes.authKey.isBlank() -> "Needs Key"
                else -> "Enabled"
            },
        )
        DetailRow(
            iconRes = R.drawable.ic_route_proxy,
            badgeColor = Color(0xFF2563EB),
            label = "HTTP Proxy",
            value = routes.proxy?.displayName ?: "Off",
            onClick = if (settings.profiles.isNotEmpty()) ({ pickingProxy = true }) else null,
        )
    }

    if (pickingProxy) {
        var chosen by remember(settings.selected) { mutableStateOf(settings.selected) }
        Editor(
            "Switch HTTP Proxy",
            { pickingProxy = false },
            true,
            {
                pickingProxy = false
                onSelectProxy(chosen)
            },
        ) {
            ProxyChoice("Off (Direct)", chosen == null, { chosen = null })
            settings.profiles.forEach { profile ->
                ProxyChoice(
                    profile.displayName,
                    chosen == profile.id,
                    { chosen = profile.id },
                    "${profile.protocol.shortLabel} · ${profile.host}:${profile.port}",
                )
            }
        }
    }
}

@Composable
private fun DetailRow(
    @DrawableRes iconRes: Int,
    badgeColor: Color,
    label: String,
    value: String,
    onClick: (() -> Unit)? = null,
) {
    val mod = if (onClick != null) {
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 3.dp)
    } else {
        Modifier.fillMaxWidth().padding(vertical = 2.dp)
    }
    Row(
        mod,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            Modifier
                .size(28.dp)
                .background(badgeColor, RoundedCornerShape(7.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = null,
                tint = Color.White,
                modifier = Modifier.size(16.dp),
            )
        }
        Text(label, Modifier.weight(1f))
        Text(value, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
