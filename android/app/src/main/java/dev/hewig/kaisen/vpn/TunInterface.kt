package dev.hewig.kaisen.vpn

import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.net.InetAddress

internal fun VpnService.establishTun(localhostCidr: String?): ParcelFileDescriptor {
    val builder = Builder().setSession("Kaisen")
        .addAddress("198.18.0.1", 15)
        .addRoute("0.0.0.0", 0)
        .addRoute("100.64.0.0", 10)
        .addDnsServer("198.18.0.2")
        .setMtu(1500)
        .addDisallowedApplication(packageName)
    if (localhostCidr != null) {
        val (localhostAddr, localhostPrefix) = parseCidr(localhostCidr)
        builder.addRoute(localhostAddr, localhostPrefix)
    }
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
    return builder.establish() ?: error("VPN permission was revoked.")
}

/** Returns the network address and prefix length; `addRoute` rejects addresses with host bits set. */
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
