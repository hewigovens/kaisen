package dev.hewig.kaisen.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import dev.hewig.kaisen.MainActivity
import dev.hewig.kaisen.R
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.widget.KaisenWidgetProvider
import java.net.InetAddress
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
    }

    private val handler = Handler(Looper.getMainLooper())
    private var engine: KaisenEngine? = null
    private val connectivity by lazy { requireNotNull(getSystemService(ConnectivityManager::class.java)) }
    private var monitoring = false
    private var activeNetwork: Network? = null
    private val network = object : ConnectivityManager.NetworkCallback() {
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

    private fun parseCidr(cidr: String): Pair<String, Int> {
        val parts = cidr.trim().split("/")
        require(parts.size == 2) { "Invalid Localhost CIDR: $cidr" }
        val prefix = parts[1].toIntOrNull()?.takeIf { it in 0..32 }
            ?: error("Invalid Localhost CIDR prefix: $cidr")
        val bytes = InetAddress.getByName(parts[0]).address
        require(bytes.size == 4) { "Localhost CIDR must be IPv4: $cidr" }
        val raw = ((bytes[0].toInt() and 0xFF) shl 24) or
            ((bytes[1].toInt() and 0xFF) shl 16) or
            ((bytes[2].toInt() and 0xFF) shl 8) or
            (bytes[3].toInt() and 0xFF)
        val mask = if (prefix == 0) 0 else -1 shl (32 - prefix)
        val masked = raw and mask
        val networkAddr = InetAddress.getByAddress(
            byteArrayOf(
                (masked ushr 24).toByte(),
                (masked ushr 16).toByte(),
                (masked ushr 8).toByte(),
                masked.toByte(),
            ),
        ).hostAddress ?: error("Invalid Localhost CIDR: $cidr")
        return networkAddr to prefix
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val alwaysOn = isAlwaysOnActive()
        if (intent?.action == STOP) {
            if (alwaysOn) return START_STICKY
            shutdown()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val isReload = intent?.action == RELOAD
        if (isReload) {
            if (engine == null) {
                stopSelf(startId)
                return START_NOT_STICKY
            }
        } else if (engine != null) {
            return stickyMode(alwaysOn)
        }
        val previousEngine = if (isReload) engine else null
        var newTunnel: KaisenEngine? = null
        try {
            startForeground(1, notification(alwaysOn))
            val settings = Settings.load(this)
            val tunnel = KaisenEngine(settings.config(this), object : SocketProtector {
                override fun protectFd(fd: Int) = this@KaisenVpnService.protect(fd)
            })
            newTunnel = tunnel
            val (localDevAddr, localDevPrefix) = parseCidr(settings.cidr)
            val builder = Builder().setSession("Kaisen")
                .addAddress("198.18.0.1", 15)
                .addRoute("0.0.0.0", 0)
                .addRoute(localDevAddr, localDevPrefix)
                .addRoute("100.64.0.0", 10)
                .addDnsServer("198.18.0.2")
                .setMtu(1500)
                .addDisallowedApplication(packageName)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                // Exclude LAN and multicast (LocalSend / mDNS / AirPlay) so local discovery works.
                listOf(
                    "192.168.0.0" to 16,
                    "172.16.0.0" to 12,
                    "224.0.0.0" to 4,
                    "255.255.255.255" to 32,
                ).forEach { (addr, prefix) ->
                    builder.excludeRoute(IpPrefix(InetAddress.getByName(addr), prefix))
                }
            }
            val descriptor = builder.establish() ?: error("VPN permission was revoked.")
            val fd = descriptor.detachFd()
            // Rust duplicates fd during start. Close the Android copy on either outcome.
            ParcelFileDescriptor.adoptFd(fd).use { tunnel.start(fd) }
            engine = tunnel
            activeEngine = tunnel
            previousEngine?.dispose()
            if (!monitoring) {
                activeNetwork = connectivity.activeNetwork
                connectivity.registerDefaultNetworkCallback(network, handler)
                monitoring = true
            }
            handler.removeCallbacks(poll)
            status.value = TunnelState(active = settings, alwaysOn = alwaysOn)
            KaisenWidgetProvider.updateAll(this)
            poll.run()
            return stickyMode(alwaysOn)
        } catch (error: Exception) {
            newTunnel?.dispose()
            val message = error.localizedMessage ?: "Could not start the tunnel."
            if (previousEngine != null) {
                // Keep the previous tunnel alive when a hot-reload fails.
                status.value = status.value.copy(error = message)
                KaisenWidgetProvider.updateAll(this)
                return stickyMode(alwaysOn)
            }
            shutdown(message)
            stopSelf(startId)
            return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        handler.post { shutdown(); stopSelf() }
    }

    private fun shutdown(error: String? = null) {
        handler.removeCallbacks(poll)
        if (monitoring) {
            connectivity.unregisterNetworkCallback(network)
            monitoring = false
        }
        activeNetwork = null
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
