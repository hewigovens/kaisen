package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.StoredProxy
import dev.hewig.kaisen.data.label
import dev.hewig.kaisen.data.profile
import dev.hewig.kaisen.data.uniqueFfiNames
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.kaisen_ffi.ProxyProtocol
import uniffi.kaisen_ffi.ProxyValidationResult
import uniffi.kaisen_ffi.validateProxy

@Composable
internal fun ProxyEditor(
    profile: StoredProxy,
    relayCandidates: List<StoredProxy>,
    dismiss: () -> Unit,
    save: (StoredProxy) -> Unit,
    delete: (() -> Unit)?,
) {
    var draft by remember(profile) { mutableStateOf(profile) }
    var port by remember(profile) { mutableStateOf(profile.port.toString()) }
    var passwordEdited by remember(profile) { mutableStateOf(false) }
    val number = portNumber(port)
    val scope = rememberCoroutineScope()
    var validating by remember { mutableStateOf(false) }
    var validation by remember { mutableStateOf<ProxyValidationResult?>(null) }

    Editor(
        if (delete == null) "Add proxy profile" else "Edit proxy profile",
        dismiss,
        number != null && draft.host.isNotBlank(),
        {
            save(
                draft.copy(
                    host = draft.host.trim(),
                    name = draft.name.trim(),
                    sni = draft.sni.trim(),
                    dohUrl = draft.dohUrl.trim(),
                    port = requireNotNull(number),
                    encryptedPasswordFallback = if (passwordEdited) null else draft.encryptedPasswordFallback,
                ),
            )
        },
    ) {
        Field("Name", draft.name, { draft = draft.copy(name = it) }, imeAction = ImeAction.Next)
        Field("Host", draft.host, { draft = draft.copy(host = it) }, imeAction = ImeAction.Next, keyboardType = KeyboardType.Uri)
        Field("Port", port, { port = it }, imeAction = ImeAction.Next, keyboardType = KeyboardType.Number)
        Spacer(Modifier.height(4.dp))
        Text("Protocol", style = MaterialTheme.typography.labelLarge)
        ProxyProtocol.entries.forEach { proto ->
            ProxyChoice(
                proto.label,
                draft.protocol == proto,
                {
                    draft = draft.copy(
                        protocol = proto,
                        dialerProxyId = if (proto != ProxyProtocol.HTTP2) null else draft.dialerProxyId,
                    )
                },
            )
        }
        Field("TLS server name (optional)", draft.sni, { draft = draft.copy(sni = it) }, imeAction = ImeAction.Next, keyboardType = KeyboardType.Uri)
        Field("DoH URL (optional)", draft.dohUrl, { draft = draft.copy(dohUrl = it) }, imeAction = ImeAction.Next, keyboardType = KeyboardType.Uri)
        Field("Username", draft.username, { draft = draft.copy(username = it) }, imeAction = ImeAction.Next)
        Field(
            "Password",
            draft.password,
            {
                passwordEdited = true
                draft = draft.copy(password = it)
            },
            secret = true,
            imeAction = ImeAction.Done,
        )
        if (draft.protocol == ProxyProtocol.HTTP2 && relayCandidates.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            Text("Relay proxy (chaining)", style = MaterialTheme.typography.labelLarge)
            ProxyChoice("Direct", draft.dialerProxyId == null, { draft = draft.copy(dialerProxyId = null) })
            relayCandidates.forEach { candidate ->
                ProxyChoice(
                    candidate.displayName,
                    draft.dialerProxyId == candidate.id,
                    { draft = draft.copy(dialerProxyId = candidate.id) },
                )
            }
        }
        Spacer(Modifier.height(4.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = {
                    val p = number ?: return@OutlinedButton
                    validating = true
                    validation = null
                    scope.launch {
                        val candidate = draft.copy(
                            host = draft.host.trim(),
                            name = draft.name.trim(),
                            sni = draft.sni.trim(),
                            dohUrl = draft.dohUrl.trim(),
                            port = p,
                        )
                        val validRelays = relayCandidates.filter { it.host.isNotBlank() }
                        val nameById = (validRelays + candidate).uniqueFfiNames()
                        val res = withContext(Dispatchers.IO) {
                            validateProxy(
                                candidate.profile(nameById),
                                validRelays.map { it.profile(nameById) },
                            )
                        }
                        if (res.ok && res.resolvedProtocol != draft.protocol) {
                            draft = draft.copy(protocol = res.resolvedProtocol)
                        }
                        validation = res
                        validating = false
                    }
                },
                enabled = !validating && number != null && draft.host.isNotBlank(),
            ) {
                Text(if (validating) "Validating…" else "Validate proxy")
            }
        }
        validation?.let { res ->
            Text(
                res.message,
                style = MaterialTheme.typography.bodySmall,
                color = if (res.ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
            )
        }
        delete?.let { TextButton(onClick = it) { Text("Delete profile", color = MaterialTheme.colorScheme.error) } }
    }
}
