package dev.hewig.kaisen.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import dev.hewig.kaisen.MainActivity
import dev.hewig.kaisen.R
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.data.config
import dev.hewig.kaisen.widget.KaisenWidgetProvider
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import uniffi.kaisen_ffi.KaisenEngine
import uniffi.kaisen_ffi.SocketProtector
import uniffi.kaisen_ffi.TrafficDetails
import uniffi.kaisen_ffi.TunnelStats

data class TunnelState(
    val active: Settings? = null,
    val alwaysOn: Boolean = false,
    val stats: TunnelStats? = null,
    val tailnetLockCommand: String? = null,
    val error: String? = null,
)

class KaisenVpnService : VpnService() {
    companion object {
        private val status = MutableStateFlow(TunnelState())
        val state = status.asStateFlow()
        @Volatile private var activeEngine: KaisenEngine? = null
        fun trafficDetails(): TrafficDetails? = runCatching { activeEngine?.trafficDetails() }.getOrNull()
        const val STOP = "dev.hewig.kaisen.STOP"
        const val RELOAD = "dev.hewig.kaisen.RELOAD"
        private const val CHANNEL = "tunnel"
        private const val TAG = "KaisenVpn"
    }

    private val handler = Handler(Looper.getMainLooper())
    private var engine: KaisenEngine? = null
    private val connectivity by lazy { requireNotNull(getSystemService(ConnectivityManager::class.java)) }
    private var monitoring = false
    private var activeNetwork: Network? = null
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (activeNetwork != network) {
                activeNetwork = network
                engine?.onNetworkChanged()
            }
        }
        override fun onLost(network: Network) {
            if (activeNetwork == network) {
                activeNetwork = null
                engine?.onNetworkChanged()
            }
        }
    }
    private val poll = object : Runnable {
        override fun run() {
            val current = engine ?: return
            if (!current.isRunning()) {
                val err = current.lastError() ?: "Tunnel loop stopped unexpectedly."
                shutdown(err)
                stopSelf()
                return
            }
            val stats = current.stats()
            val lockCmd = current.tailnetLockCommand()
            val alwaysOn = isAlwaysOnActive()
            val alwaysOnChanged = status.value.alwaysOn != alwaysOn
            status.value = status.value.copy(
                alwaysOn = alwaysOn,
                stats = stats,
                tailnetLockCommand = lockCmd,
            )
            if (alwaysOnChanged) {
                KaisenWidgetProvider.updateAll(this@KaisenVpnService)
            }
            handler.postDelayed(this, 1000)
        }
    }

    private fun isAlwaysOnActive(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isAlwaysOn

    private fun stickyMode(alwaysOn: Boolean): Int =
        if (alwaysOn) START_STICKY else START_NOT_STICKY

    private fun KaisenEngine.dispose() {
        stop()
        close()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val alwaysOn = isAlwaysOnActive()
        val current = engine
        val keepRunning = when (intent?.action) {
            STOP -> {
                if (!alwaysOn) shutdown()
                alwaysOn
            }
            RELOAD -> current != null && startTunnel(alwaysOn, replacing = current)
            else -> current != null || startTunnel(alwaysOn, replacing = null)
        }
        if (keepRunning) return stickyMode(alwaysOn)
        stopSelf(startId)
        return START_NOT_STICKY
    }

    /**
     * Starts a tunnel from the saved settings and returns whether one is running afterwards:
     * a reload that fails to start keeps [replacing] alive, a failed first start shuts the
     * service down.
     */
    private fun startTunnel(alwaysOn: Boolean, replacing: KaisenEngine?): Boolean {
        val settings: Settings
        val tunnel: KaisenEngine
        try {
            startForeground(1, notification(alwaysOn))
            settings = Settings.load(this)
            tunnel = launchEngine(settings)
        } catch (error: Exception) {
            val message = error.localizedMessage ?: "Could not start the tunnel."
            if (replacing == null) {
                shutdown(message)
                return false
            }
            status.value = status.value.copy(error = message)
            KaisenWidgetProvider.updateAll(this)
            return true
        }
        // The new tunnel carries traffic from here on, so a failing follow-up step is logged
        // instead of tearing it down.
        engine = tunnel
        activeEngine = tunnel
        handler.removeCallbacks(poll)
        status.value = TunnelState(active = settings, alwaysOn = alwaysOn)
        afterStart("dispose the previous engine") { replacing?.dispose() }
        afterStart("monitor the network") { startNetworkMonitoring() }
        afterStart("update the widget") { KaisenWidgetProvider.updateAll(this) }
        handler.post(poll)
        return true
    }

    /** Builds an engine and starts it on a new TUN interface, disposing it if that fails. */
    private fun launchEngine(settings: Settings): KaisenEngine {
        val tunnel = KaisenEngine(settings.config(this), object : SocketProtector {
            override fun protectFd(fd: Int) = this@KaisenVpnService.protect(fd)
        })
        try {
            val fd = establishTun(settings.localhostCidr).detachFd()
            // Rust duplicates fd during start. Close the Android copy on either outcome.
            ParcelFileDescriptor.adoptFd(fd).use { tunnel.start(fd) }
        } catch (error: Exception) {
            tunnel.dispose()
            throw error
        }
        return tunnel
    }

    private inline fun afterStart(step: String, block: () -> Unit) {
        try {
            block()
        } catch (error: Exception) {
            Log.w(TAG, "Tunnel started, but could not $step", error)
        }
    }

    private fun startNetworkMonitoring() {
        if (monitoring) return
        activeNetwork = connectivity.activeNetwork
        connectivity.registerDefaultNetworkCallback(networkCallback, handler)
        monitoring = true
    }

    private fun stopNetworkMonitoring() {
        if (monitoring) {
            connectivity.unregisterNetworkCallback(networkCallback)
            monitoring = false
        }
        activeNetwork = null
    }

    override fun onRevoke() {
        handler.post { shutdown(); stopSelf() }
    }

    private fun shutdown(error: String? = null) {
        handler.removeCallbacks(poll)
        stopNetworkMonitoring()
        activeEngine = null
        engine?.dispose()
        engine = null
        status.value = TunnelState(error = error)
        KaisenWidgetProvider.updateAll(this)
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onDestroy() {
        shutdown(status.value.error)
        super.onDestroy()
    }

    private fun notification(alwaysOn: Boolean): Notification {
        val manager = requireNotNull(getSystemService(NotificationManager::class.java))
        manager.createNotificationChannel(NotificationChannel(CHANNEL, "VPN tunnel", NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val builder = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_tunnel).setContentTitle("Kaisen VPN")
            .setContentText(if (alwaysOn) "Always-on tunnel active" else "Tunnel active")
            .setContentIntent(open).setOngoing(true)
        if (!alwaysOn) {
            val stop = PendingIntent.getService(this, 1, Intent(this, javaClass).setAction(STOP), PendingIntent.FLAG_IMMUTABLE)
            builder.addAction(Notification.Action.Builder(null, "Disconnect", stop).build())
        }
        return builder.build()
    }
}
