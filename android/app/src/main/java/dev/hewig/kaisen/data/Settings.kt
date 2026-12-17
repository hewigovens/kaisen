package dev.hewig.kaisen.data

import android.content.Context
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
import uniffi.kaisen_ffi.ProxyProtocol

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

    fun withProfile(saved: StoredProxy): Settings {
        val exists = profiles.any { it.id == saved.id }
        return copy(
            profiles = if (exists) profiles.map { if (it.id == saved.id) saved else it } else profiles + saved,
            selected = if (profiles.isEmpty()) saved.id else selected,
        )
    }

    fun withoutProfile(id: String): Settings =
        copy(profiles = profiles.filterNot { it.id == id }).withoutDanglingReferences()

    /** Routing already treats a reference to a missing profile as unset; this stops storing it. */
    internal fun withoutDanglingReferences(): Settings {
        val ids = profiles.mapTo(mutableSetOf()) { it.id }
        fun String?.ifPresent() = takeIf { it in ids }
        return copy(
            profiles = profiles.map { it.copy(dialerProxyId = it.dialerProxyId.ifPresent()) },
            selected = selected.ifPresent(),
            tailscaleProxyId = tailscaleProxyId.ifPresent(),
            rules = rules.map { it.copy(targetProxyId = it.targetProxyId.ifPresent()) },
        )
    }

    fun save(context: Context) {
        val encoded = json.encodeToString(withEncryptedSecrets())
        prefs(context).edit().putString(KEY, encoded).apply()
    }

    private fun withEncryptedSecrets(): Settings = copy(
        authKey = encryptOrPreserve(authKey, encryptedAuthKeyFallback),
        profiles = profiles.map {
            it.copy(password = encryptOrPreserve(it.password, it.encryptedPasswordFallback))
        },
    )

    /**
     * A secret that cannot be decrypted loads as empty with its ciphertext kept aside, so the
     * next save writes that ciphertext back instead of erasing the secret.
     */
    private fun withDecryptedSecrets(): Settings {
        val decryptedAuthKey = SecretBox.decrypt(authKey)
        return copy(
            authKey = decryptedAuthKey ?: "",
            encryptedAuthKeyFallback = if (decryptedAuthKey == null) authKey else null,
            profiles = profiles.map { profile ->
                val password = SecretBox.decrypt(profile.password)
                profile.copy(
                    password = password ?: "",
                    encryptedPasswordFallback = if (password == null) profile.password else null,
                )
            },
        )
    }

    companion object {
        private const val KEY = "settings.v1"
        private val json = Json { ignoreUnknownKeys = true }
        private fun prefs(context: Context) = context.getSharedPreferences("kaisen", Context.MODE_PRIVATE)

        private fun encryptOrPreserve(plain: String, fallbackCiphertext: String?): String =
            if (plain.isEmpty() && fallbackCiphertext != null) {
                fallbackCiphertext
            } else {
                SecretBox.encrypt(plain)
            }

        fun load(context: Context): Settings {
            val raw = prefs(context).getString(KEY, null) ?: return Settings()
            val stored = runCatching { json.decodeFromString<Settings>(raw) }.getOrNull() ?: return Settings()
            return stored.withDecryptedSecrets().withoutDanglingReferences()
        }
    }
}
