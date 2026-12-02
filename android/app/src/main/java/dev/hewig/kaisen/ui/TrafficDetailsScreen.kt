package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.vpn.KaisenVpnService
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.delay
import uniffi.kaisen_ffi.ConnectionEvent

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TrafficDetailsScreen(initialTab: Int, onBack: () -> Unit) {
    var tab by remember { mutableIntStateOf(initialTab) }
    var details by remember { mutableStateOf(KaisenVpnService.trafficDetails()) }
    val timeFormat = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    LaunchedEffect(Unit) {
        while (true) {
            details = KaisenVpnService.trafficDetails()
            delay(2000)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Traffic Details") },
                navigationIcon = {
                    TextButton(onClick = onBack) { Text("Back") }
                },
                actions = {
                    TextButton(onClick = { details = KaisenVpnService.trafficDetails() }) {
                        Text("Refresh")
                    }
                },
            )
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            PrimaryTabRow(selectedTabIndex = tab) {
                Tab(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    text = { Text("Active (${details?.activeConnections?.size ?: 0})") },
                )
                Tab(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    text = { Text("Recent (${details?.recentConnections?.size ?: 0})") },
                )
                Tab(
                    selected = tab == 2,
                    onClick = { tab = 2 },
                    text = { Text("DNS (${details?.recentDns?.size ?: 0})") },
                )
            }

            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                when (tab) {
                    0 -> {
                        val list = details?.activeConnections.orEmpty()
                        if (list.isEmpty()) {
                            item { Text("No active TCP connections", color = MaterialTheme.colorScheme.onSurfaceVariant) }
                        } else {
                            items(list) { conn -> ConnectionRow(conn, timeFormat) }
                        }
                    }
                    1 -> {
                        val list = details?.recentConnections.orEmpty()
                        if (list.isEmpty()) {
                            item { Text("No recent TCP connections", color = MaterialTheme.colorScheme.onSurfaceVariant) }
                        } else {
                            items(list) { conn -> ConnectionRow(conn, timeFormat) }
                        }
                    }
                    2 -> {
                        val list = details?.recentDns.orEmpty()
                        if (list.isEmpty()) {
                            item { Text("No recent DNS queries", color = MaterialTheme.colorScheme.onSurfaceVariant) }
                        } else {
                            items(list) { q ->
                                Row(
                                    Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        q.domain,
                                        modifier = Modifier.weight(1f).padding(end = 8.dp),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                    )
                                    Text(
                                        timeFormat.format(Date(q.timestamp.toLong() * 1000)),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ConnectionRow(conn: ConnectionEvent, timeFormat: SimpleDateFormat) {
    Row(
        Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f).padding(end = 8.dp)) {
            Text(
                conn.target,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            )
            Text(
                "${conn.outbound} · ${timeFormat.format(Date(conn.timestamp.toLong() * 1000))}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.secondaryContainer,
        ) {
            Text(
                conn.route,
                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
            )
        }
    }
}
