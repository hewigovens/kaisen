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
    private val network = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { engine?.onNetworkChanged() }
        override fun onLost(network: Network) { engine?.onNetworkChanged() }
    }
    private val poll = object : Runnable {
        override fun run() {
            val current = engine ?: return
            val stats = current.stats()
            val lockCmd = current.tailnetLockCommand()
            status.value = status.value.copy(stats = stats, tailnetLockCommand = lockCmd)
            handler.postDelayed(this, 1000)
        }
    }

    private fun isAlwaysOnActive(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isAlwaysOn

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val alwaysOn = isAlwaysOnActive()
        if (intent?.action == STOP) {
            if (alwaysOn) return START_STICKY
            shutdown()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == RELOAD) {
            if (engine == null) {
                stopSelf(startId)
                return START_NOT_STICKY
            }
            shutdown(keepForeground = true)
        } else if (engine != null) {
            if (status.value.alwaysOn != alwaysOn) {
                status.value = status.value.copy(alwaysOn = alwaysOn)
                KaisenWidgetProvider.updateAll(this)
            }
            return if (alwaysOn) START_STICKY else START_NOT_STICKY
        }
        try {
            startForeground(1, notification(alwaysOn))
            val settings = Settings.load(this)
            val tunnel = KaisenEngine(settings.config(this), object : SocketProtector {
                override fun protectFd(fd: Int) = this@KaisenVpnService.protect(fd)
            })
            engine = tunnel
            activeEngine = tunnel
            val builder = Builder().setSession("Kaisen")
                .addAddress("198.18.0.1", 15)
                .addRoute("0.0.0.0", 0)
                .addRoute("10.7.0.0", 24)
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
            connectivity.registerDefaultNetworkCallback(network, handler)
            monitoring = true
            status.value = TunnelState(active = settings, alwaysOn = alwaysOn)
            KaisenWidgetProvider.updateAll(this)
            poll.run()
            return if (alwaysOn) START_STICKY else START_NOT_STICKY
        } catch (error: Exception) {
            shutdown(error.localizedMessage ?: "Could not start the tunnel.")
            stopSelf(startId)
            return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        handler.post { shutdown(); stopSelf() }
    }

    private fun shutdown(error: String? = null, keepForeground: Boolean = false) {
        handler.removeCallbacks(poll)
        if (monitoring) {
            connectivity.unregisterNetworkCallback(network)
            monitoring = false
        }
        activeEngine = null
        engine?.let { it.stop(); it.close() }
        engine = null
        if (!keepForeground) {
            status.value = TunnelState(error = error)
            KaisenWidgetProvider.updateAll(this)
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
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
