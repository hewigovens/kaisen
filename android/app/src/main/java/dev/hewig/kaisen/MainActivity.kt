package dev.hewig.kaisen

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.ui.DebugLogsScreen
import dev.hewig.kaisen.ui.SettingsTab
import dev.hewig.kaisen.ui.TrafficDetailsScreen
import dev.hewig.kaisen.ui.TunnelTab
import dev.hewig.kaisen.update.UpdateState
import dev.hewig.kaisen.update.Updater
import dev.hewig.kaisen.vpn.KaisenVpnService
import dev.hewig.kaisen.widget.KaisenWidgetProvider
import java.util.UUID
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    companion object {
        private const val EXTRA_CONNECT_TOKEN = "dev.hewig.kaisen.EXTRA_CONNECT_TOKEN"

        // The activity is exported, so a connect request must carry this per-process secret
        // that only our own code (the widget) can know.
        private val CONNECT_TOKEN = UUID.randomUUID().toString()

        fun connectIntent(context: Context): Intent =
            Intent(context, MainActivity::class.java)
                .putExtra(EXTRA_CONNECT_TOKEN, CONNECT_TOKEN)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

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

    private fun requestConnect() {
        val request = VpnService.prepare(this)
        if (request == null) startTunnel() else consent.launch(request)
    }

    private fun handleConnectIntent(intent: Intent?) {
        val token = intent?.getStringExtra(EXTRA_CONNECT_TOKEN) ?: return
        intent.removeExtra(EXTRA_CONNECT_TOKEN)
        if (token == CONNECT_TOKEN && KaisenVpnService.state.value.active == null) {
            requestConnect()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleConnectIntent(intent)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        KaisenWidgetProvider.updateAll(this)
        handleConnectIntent(intent)
        setContent { KaisenTheme { Content() } }
        lifecycleScope.launch {
            // Android blocks activity starts from the background, so the dialog waits for this one.
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                Updater.state.collect {
                    if (it is UpdateState.Installing && !it.dialogShown) Updater.showDialog(this@MainActivity)
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        Updater.checkIfDue(this)
    }

    @Composable
    private fun Content() {
        val state by KaisenVpnService.state.collectAsState()
        var settings by remember { mutableStateOf(Settings.load(this)) }
        var saveError by remember { mutableStateOf<String?>(null) }
        var tab by rememberSaveable { mutableIntStateOf(0) }
        var trafficDetailsTab by rememberSaveable { mutableStateOf<Int?>(null) }
        var showingLogs by rememberSaveable { mutableStateOf(false) }

        fun persist(updated: Settings): Boolean = try {
            updated.save(this)
            settings = updated
            saveError = null
            KaisenWidgetProvider.updateAll(this)
            true
        } catch (e: Exception) {
            saveError = "Failed to save settings: ${e.localizedMessage ?: e.javaClass.simpleName}"
            false
        }

        val activeTrafficTab = trafficDetailsTab
        if (activeTrafficTab != null) {
            BackHandler { trafficDetailsTab = null }
            TrafficDetailsScreen(initialTab = activeTrafficTab, onBack = { trafficDetailsTab = null })
        } else if (showingLogs) {
            BackHandler { showingLogs = false }
            DebugLogsScreen(onBack = { showingLogs = false })
        } else {
            HomeScaffold(tab = tab, onSelectTab = { tab = it }, saveError = saveError) {
                if (tab == 0) {
                    TunnelTab(
                        state = state,
                        settings = settings,
                        message = saveError ?: permissionMessage,
                        onOpenTraffic = { trafficDetailsTab = it },
                        onSelectProxy = { proxyId ->
                            if (settings.selected != proxyId && persist(settings.copy(selected = proxyId))) {
                                if (state.active != null) {
                                    startService(serviceIntent.setAction(KaisenVpnService.RELOAD))
                                }
                            }
                        },
                    ) { enabled ->
                        permissionMessage = null
                        if (enabled) requestConnect()
                        else startService(serviceIntent.setAction(KaisenVpnService.STOP))
                    }
                } else {
                    SettingsTab(
                        settings = settings,
                        connected = state.active != null,
                        onOpenLogs = { showingLogs = true },
                    ) { persist(it) }
                }
            }
        }
    }
}

@Composable
private fun KaisenTheme(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val dark = isSystemInDarkTheme()
    val colorScheme = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && dark -> dynamicDarkColorScheme(context)
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> dynamicLightColorScheme(context)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }
    MaterialTheme(colorScheme = colorScheme, content = content)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HomeScaffold(
    tab: Int,
    onSelectTab: (Int) -> Unit,
    saveError: String?,
    content: @Composable ColumnScope.() -> Unit,
) {
    Scaffold { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            Text("回線  Kaisen", Modifier.padding(20.dp), style = MaterialTheme.typography.headlineMedium)
            PrimaryTabRow(selectedTabIndex = tab) {
                listOf("Tunnel", "Settings").forEachIndexed { index, label ->
                    Tab(selected = tab == index, onClick = { onSelectTab(index) }, text = { Text(label) })
                }
            }
            if (tab == 1 && saveError != null) {
                Text(
                    saveError,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                )
            }
            key(tab) {
                Column(
                    Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                    content = content,
                )
            }
        }
    }
}
