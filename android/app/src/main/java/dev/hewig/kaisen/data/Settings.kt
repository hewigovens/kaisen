package dev.hewig.kaisen.data

import android.content.Context
import android.os.Build
import java.io.File
import java.util.UUID
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encodeToString
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import uniffi.kaisen_ffi.KaisenConfig
import uniffi.kaisen_ffi.PortForward
import uniffi.kaisen_ffi.ProxyProfile
import uniffi.kaisen_ffi.ProxyProtocol
import uniffi.kaisen_ffi.RoutingRuleConfig
import uniffi.kaisen_ffi.RuleActionKind
import uniffi.kaisen_ffi.RuleKind

val ProxyProtocol.label: String
    get() = when (this) {
        ProxyProtocol.HTTP2 -> "HTTP/2"
        ProxyProtocol.HTTP3 -> "HTTP/3 (QUIC)"
        ProxyProtocol.AUTO -> "Auto (H3 → H2)"
    }

val ProxyProtocol.shortLabel: String
    get() = when (this) {
        ProxyProtocol.HTTP2 -> "H2"
        ProxyProtocol.HTTP3 -> "H3"
        ProxyProtocol.AUTO -> "Auto"
    }

object ProxyProtocolSerializer : KSerializer<ProxyProtocol> {
    override val descriptor = PrimitiveSerialDescriptor("ProxyProtocol", PrimitiveKind.STRING)
    override fun serialize(encoder: Encoder, value: ProxyProtocol) = encoder.encodeString(value.name)
    override fun deserialize(decoder: Decoder): ProxyProtocol =
        when (decoder.decodeString().uppercase()) {
            "HTTP3" -> ProxyProtocol.HTTP3
            "AUTO" -> ProxyProtocol.AUTO
            else -> ProxyProtocol.HTTP2
        }
}

@Serializable
data class StoredProxy(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val host: String = "",
    val port: Int = 443,
    @Serializable(with = ProxyProtocolSerializer::class)
    val protocol: ProxyProtocol = ProxyProtocol.HTTP2,
    val sni: String = "",
    val username: String = "",
    val password: String = "",
    val dialerProxyId: String? = null,
    val dohUrl: String = "",
    @Transient val encryptedPasswordFallback: String? = null,
) {
    val displayName get() = name.ifBlank { host }

    fun profile(nameById: Map<String, String>) = ProxyProfile(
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
}

@Serializable
enum class StoredRuleKind(val label: String, val placeholder: String) {
    DOMAIN_SUFFIX("Domain Suffix", "example.com"),
    DOMAIN_EXACT("Domain Exact", "api.example.com"),
    IP_CIDR("IP CIDR", "203.0.113.0/24"),
    GEOIP("GeoIP", "CN"),
}

@Serializable
enum class StoredRuleAction(val label: String) {
    DIRECT("Direct"),
    TAILNET("Tailnet"),
    PROXY("Proxy"),
    REJECT("Reject"),
}

@Serializable
data class StoredRule(
    val id: String = UUID.randomUUID().toString(),
    val kind: StoredRuleKind = StoredRuleKind.DOMAIN_SUFFIX,
    val value: String = "",
    val action: StoredRuleAction = StoredRuleAction.DIRECT,
    val targetProxyId: String? = null,
)

@Serializable
data class Forward(val virtual: Int, val local: Int)

@Serializable
data class Settings(
    val cidr: String = "10.7.0.0/24",
    val forwards: List<Forward> = emptyList(),
    val tailscale: Boolean = false,
    val authKey: String = "",
    val tailscaleProxyId: String? = null,
    val profiles: List<StoredProxy> = emptyList(),
    val selected: String? = null,
    val bypass: List<String> = listOf("local"),
    val bypassCN: Boolean = false,
    val bypassJP: Boolean = false,
    val rules: List<StoredRule> = emptyList(),
    @Transient val encryptedAuthKeyFallback: String? = null,
) {
    val proxy get() = profiles.firstOrNull { it.id == selected }

    fun config(context: Context): KaisenConfig {
        val validProfiles = profiles.filter { it.host.isNotBlank() }
        val nameById = validProfiles.uniqueFfiNames()
        val ffiProfiles = validProfiles.map { it.profile(nameById) }

        val compiledRules = buildList {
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
                val kind = when (rule.kind) {
                    StoredRuleKind.DOMAIN_SUFFIX -> RuleKind.DOMAIN_SUFFIX
                    StoredRuleKind.DOMAIN_EXACT -> RuleKind.DOMAIN_EXACT
                    StoredRuleKind.IP_CIDR -> RuleKind.IP_CIDR
                    StoredRuleKind.GEOIP -> RuleKind.GEO_IP
                }
                val action = when (rule.action) {
                    StoredRuleAction.DIRECT -> RuleActionKind.DIRECT
                    StoredRuleAction.TAILNET -> RuleActionKind.TAILNET
                    StoredRuleAction.PROXY -> RuleActionKind.PROXY
                    StoredRuleAction.REJECT -> RuleActionKind.REJECT
                }
                val targetProxy = if (action == RuleActionKind.PROXY) rule.targetProxyId?.let { nameById[it] } else null
                add(RoutingRuleConfig(kind, value, action, targetProxy))
            }
        }

        val geoipPath = ensureGeoipFile(context)
        val tailnetProxy = validProfiles.firstOrNull { it.id == tailscaleProxyId }?.profile(nameById)

        return KaisenConfig(
            localDevCidr = cidr,
            localDevPorts = emptyList(),
            portForwards = forwards.map { PortForward(it.virtual.toUShort(), it.local.toUShort()) },
            tailnetProxy = tailnetProxy,
            defaultProxy = null,
            proxyProfiles = ffiProfiles,
            defaultProxyName = proxy?.takeIf { it.host.isNotBlank() }?.let { nameById[it.id] },
            rules = compiledRules,
            geoipDbPath = geoipPath,
            bypassDomains = bypass,
            tailscaleAuthKey = authKey.takeIf { tailscale && it.isNotBlank() },
            tailscaleHostname = deviceTailscaleHostname(),
            stateDir = context.filesDir.absolutePath,
        )
    }

    fun save(context: Context) {
        val encrypted = copy(
            authKey = encryptOrPreserve(authKey, encryptedAuthKeyFallback),
            profiles = profiles.map {
                it.copy(password = encryptOrPreserve(it.password, it.encryptedPasswordFallback))
            },
        )
        prefs(context).edit().putString("settings.v1", json.encodeToString(encrypted)).apply()
    }

    companion object {
        private val json = Json { ignoreUnknownKeys = true }
        private fun prefs(context: Context) = context.getSharedPreferences("kaisen", Context.MODE_PRIVATE)

        private fun encryptOrPreserve(plain: String, fallbackCiphertext: String?): String =
            if (plain.isEmpty() && fallbackCiphertext != null) {
                fallbackCiphertext
            } else {
                SecretBox.encrypt(plain)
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

        fun load(context: Context): Settings =
            prefs(context).getString("settings.v1", null)?.let { raw ->
                runCatching { json.decodeFromString<Settings>(raw) }.getOrNull()?.let { decoded ->
                    val authKey = SecretBox.decrypt(decoded.authKey)
                    decoded.copy(
                        authKey = authKey ?: "",
                        encryptedAuthKeyFallback = if (authKey == null) decoded.authKey else null,
                        profiles = decoded.profiles.map { profile ->
                            val password = SecretBox.decrypt(profile.password)
                            profile.copy(
                                password = password ?: "",
                                encryptedPasswordFallback = if (password == null) profile.password else null,
                            )
                        },
                    )
                }
            } ?: Settings()
    }
}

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
