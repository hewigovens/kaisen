package dev.hewig.kaisen.data

import android.content.Context
import android.os.Build
import java.io.File
import uniffi.kaisen_ffi.KaisenConfig
import uniffi.kaisen_ffi.PortForward
import uniffi.kaisen_ffi.ProxyProfile
import uniffi.kaisen_ffi.ProxyProtocol
import uniffi.kaisen_ffi.RoutingRuleConfig
import uniffi.kaisen_ffi.RuleActionKind
import uniffi.kaisen_ffi.RuleKind

fun Settings.config(context: Context): KaisenConfig {
    val validProfiles = profiles.filter { it.host.isNotBlank() }
    val nameById = validProfiles.uniqueFfiNames()

    return KaisenConfig(
        localhostCidr = localhostCidr,
        localhostPorts = emptyList(),
        portForwards = forwards.map { PortForward(it.virtual.toUShort(), it.local.toUShort()) },
        tailnetProxy = validProfiles.firstOrNull { it.id == tailscaleProxyId }?.profile(nameById),
        defaultProxy = null,
        proxyProfiles = validProfiles.map { it.profile(nameById) },
        defaultProxyName = proxy?.takeIf { it.host.isNotBlank() }?.let { nameById[it.id] },
        rules = routingRules(nameById),
        geoipDbPath = ensureGeoipFile(context),
        bypassDomains = bypass,
        tailscaleAuthKey = authKey.takeIf { tailscale && it.isNotBlank() },
        tailscaleHostname = deviceTailscaleHostname(),
        stateDir = context.filesDir.absolutePath,
    )
}

fun StoredProxy.profile(nameById: Map<String, String>) = ProxyProfile(
    name = nameById.getValue(id),
    host = host,
    port = port.toUShort(),
    protocol = protocol,
    sni = sni.ifBlank { null },
    username = username.ifEmpty { null },
    password = password.ifEmpty { null },
    dialerProxy = if (protocol == ProxyProtocol.HTTP2) dialerProxyId?.let { nameById[it] } else null,
    dohUrl = dohUrl.trim().ifBlank { null },
)

/**
 * Builds collision-free FFI profile names so duplicate display names
 * (e.g. two blank-named profiles for the same host) never fail core config validation.
 */
fun List<StoredProxy>.uniqueFfiNames(): Map<String, String> = buildMap(size) {
    val used = HashSet<String>(size)
    for (profile in this@uniqueFfiNames) {
        val base = profile.displayName
        var candidate = base
        var suffix = 2
        while (!used.add(candidate)) {
            candidate = "$base ($suffix)"
            suffix += 1
        }
        put(profile.id, candidate)
    }
}

private fun Settings.routingRules(nameById: Map<String, String>): List<RoutingRuleConfig> = buildList {
    if (bypassCN) {
        add(RoutingRuleConfig(RuleKind.DOMAIN_SUFFIX, "cn", RuleActionKind.DIRECT, null))
        add(RoutingRuleConfig(RuleKind.GEO_IP, "CN", RuleActionKind.DIRECT, null))
    }
    if (bypassJP) {
        add(RoutingRuleConfig(RuleKind.DOMAIN_SUFFIX, "jp", RuleActionKind.DIRECT, null))
        add(RoutingRuleConfig(RuleKind.GEO_IP, "JP", RuleActionKind.DIRECT, null))
    }
    for (rule in rules) {
        val value = rule.value.trim()
        if (value.isEmpty()) continue
        val action = rule.action.ffi
        val targetProxy = if (action == RuleActionKind.PROXY) rule.targetProxyId?.let { nameById[it] } else null
        add(RoutingRuleConfig(rule.kind.ffi, value, action, targetProxy))
    }
}

private val StoredRuleKind.ffi: RuleKind
    get() = when (this) {
        StoredRuleKind.DOMAIN_SUFFIX -> RuleKind.DOMAIN_SUFFIX
        StoredRuleKind.DOMAIN_EXACT -> RuleKind.DOMAIN_EXACT
        StoredRuleKind.IP_CIDR -> RuleKind.IP_CIDR
        StoredRuleKind.GEOIP -> RuleKind.GEO_IP
    }

private val StoredRuleAction.ffi: RuleActionKind
    get() = when (this) {
        StoredRuleAction.DIRECT -> RuleActionKind.DIRECT
        StoredRuleAction.TAILNET -> RuleActionKind.TAILNET
        StoredRuleAction.PROXY -> RuleActionKind.PROXY
        StoredRuleAction.REJECT -> RuleActionKind.REJECT
    }

private fun deviceTailscaleHostname(): String {
    val slug = Build.MODEL
        .lowercase()
        .replace(Regex("[^a-z0-9]+"), "-")
        .trim('-')
        .take(20)
    return if (slug.isEmpty()) "kaisen-android" else "kaisen-$slug"
}

private fun ensureGeoipFile(context: Context): String? {
    val dst = File(context.filesDir, "geoip.bin")
    runCatching {
        context.assets.open("geoip.bin").use { input ->
            val bytes = input.readBytes()
            if (!dst.exists() || dst.length() != bytes.size.toLong()) {
                dst.writeBytes(bytes)
            }
        }
    }
    return dst.takeIf { it.exists() }?.absolutePath
}
