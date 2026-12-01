package dev.hewig.kaisen

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

class MainActivity : ComponentActivity() {
    private var permissionMessage by mutableStateOf<String?>(null)
    private val serviceIntent get() = Intent(this, KaisenVpnService::class.java)

    private val consent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) startTunnel()
        else permissionMessage = "VPN permission is required to connect."
    }
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}

    private fun startTunnel() {
        startForegroundService(serviceIntent)
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val state by KaisenVpnService.state.collectAsState()
            var settings by remember { mutableStateOf(Settings.load(this)) }
            var tab by rememberSaveable { mutableIntStateOf(0) }
            val dark = isSystemInDarkTheme()
            val colorScheme = when {
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && dark -> dynamicDarkColorScheme(this)
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> dynamicLightColorScheme(this)
                dark -> darkColorScheme()
                else -> lightColorScheme()
            }
            MaterialTheme(colorScheme = colorScheme) {
                Scaffold { padding ->
                    Column(Modifier.fillMaxSize().padding(padding)) {
                        Text("回線  Kaisen", Modifier.padding(20.dp), style = MaterialTheme.typography.headlineMedium)
                        PrimaryTabRow(selectedTabIndex = tab) {
                            listOf("Tunnel", "Settings").forEachIndexed { index, label ->
                                Tab(selected = tab == index, onClick = { tab = index }, text = { Text(label) })
                            }
                        }
                        key(tab) {
                            Column(
                                Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(14.dp),
                            ) {
                                if (tab == 0) {
                                    TunnelTab(state, settings, permissionMessage) { enabled ->
                                        permissionMessage = null
                                        if (enabled) {
                                            val request = VpnService.prepare(this@MainActivity)
                                            if (request == null) startTunnel() else consent.launch(request)
                                        } else {
                                            startService(serviceIntent.setAction(KaisenVpnService.STOP))
                                        }
                                    }
                                } else {
                                    SettingsTab(settings, state.active != null) {
                                        it.save(this@MainActivity)
                                        settings = it
                                    }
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
fun Section(title: String, content: @Composable ColumnScope.() -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            content()
        }
    }
}
