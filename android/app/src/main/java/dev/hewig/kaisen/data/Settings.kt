package dev.hewig.kaisen.data

import android.content.Context
import java.util.UUID
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import uniffi.kaisen_ffi.KaisenConfig
import uniffi.kaisen_ffi.PortForward
import uniffi.kaisen_ffi.ProxyProfile

@Serializable
data class StoredProxy(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val host: String = "",
    val port: Int = 443,
    val sni: String = "",
    val username: String = "",
    val password: String = "",
) {
    val displayName get() = name.ifBlank { host }

    fun profile() = ProxyProfile(
        displayName,
        host,
        port.toUShort(),
        sni.ifBlank { null },
        username.ifEmpty { null },
        password.ifEmpty { null },
    )
}

@Serializable
data class Forward(val virtual: Int, val local: Int)

@Serializable
data class Settings(
    val cidr: String = "10.7.0.0/24",
    val forwards: List<Forward> = emptyList(),
    val tailscale: Boolean = false,
    val authKey: String = "",
    val profiles: List<StoredProxy> = emptyList(),
    val selected: String? = null,
    val bypass: List<String> = listOf("local"),
) {
    val proxy get() = profiles.firstOrNull { it.id == selected }

    fun config(context: Context) = KaisenConfig(
        localDevCidr = cidr,
        localDevPorts = emptyList(),
        portForwards = forwards.map { PortForward(it.virtual.toUShort(), it.local.toUShort()) },
        tailnetProxy = null,
        defaultProxy = proxy?.profile(),
        bypassDomains = bypass,
        tailscaleAuthKey = authKey.takeIf { tailscale && it.isNotBlank() },
        stateDir = context.filesDir.absolutePath,
    )

    fun save(context: Context) {
        val encrypted = copy(
            authKey = SecretBox.encrypt(authKey),
            profiles = profiles.map { it.copy(password = SecretBox.encrypt(it.password)) },
        )
        prefs(context).edit().putString("settings.v1", json.encodeToString(encrypted)).apply()
    }

    companion object {
        private val json = Json { ignoreUnknownKeys = true }
        private fun prefs(context: Context) = context.getSharedPreferences("kaisen", Context.MODE_PRIVATE)

        fun load(context: Context): Settings =
            prefs(context).getString("settings.v1", null)?.let { raw ->
                runCatching { json.decodeFromString<Settings>(raw) }.getOrNull()?.let { decoded ->
                    decoded.copy(
                        authKey = SecretBox.decrypt(decoded.authKey),
                        profiles = decoded.profiles.map { it.copy(password = SecretBox.decrypt(it.password)) },
                    )
                }
            } ?: Settings()
    }
}
