package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.StoredProxy
import dev.hewig.kaisen.data.StoredRule
import dev.hewig.kaisen.data.StoredRuleAction
import dev.hewig.kaisen.data.StoredRuleKind
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.kaisen_ffi.ProxyValidationResult
import uniffi.kaisen_ffi.validateProxy

internal fun portNumber(text: String) = text.toIntOrNull()?.takeIf { it in 1..65535 }

internal fun isValidIpv4(address: String): Boolean {
    val parts = address.split('.')
    return parts.size == 4 && parts.all { part ->
        part.isNotEmpty() && part.all { it.isDigit() } && part.toIntOrNull() in 0..255
    }
}

@Composable
internal fun ProxyChoice(title: String, selected: Boolean, select: () -> Unit, address: String? = null) {
    Row(
        Modifier
            .fillMaxWidth()
            .selectable(selected, role = Role.RadioButton, onClick = select)
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        RadioButton(selected, onClick = null)
        Column {
            Text(title)
            address?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

@Composable
internal fun Editor(
    title: String,
    dismiss: () -> Unit,
    valid: Boolean,
    save: () -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) {
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(title) },
        text = {
            Column(
                Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                content = content,
            )
        },
        confirmButton = { TextButton(onClick = save, enabled = valid) { Text("Save") } },
        dismissButton = { TextButton(onClick = dismiss) { Text("Cancel") } },
    )
}

@Composable
internal fun Field(
    label: String,
    value: String,
    change: (String) -> Unit,
    secret: Boolean = false,
    imeAction: ImeAction = ImeAction.Done,
    keyboardType: KeyboardType = if (secret) KeyboardType.Password else KeyboardType.Text,
) {
    val focusManager = LocalFocusManager.current
    var visible by remember { mutableStateOf(false) }

    OutlinedTextField(
        value = value,
        onValueChange = change,
        modifier = Modifier.fillMaxWidth(),
        label = { Text(label) },
        singleLine = true,
        visualTransformation = if (secret && !visible) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(
            keyboardType = keyboardType,
            imeAction = imeAction,
            autoCorrectEnabled = false,
        ),
        keyboardActions = KeyboardActions(
            onNext = { focusManager.moveFocus(FocusDirection.Down) },
            onDone = { focusManager.clearFocus() },
        ),
        trailingIcon = if (secret) {
            {
                TextButton(onClick = { visible = !visible }) {
                    Text(if (visible) "Hide" else "Show")
                }
            }
        } else {
            null
        },
    )
}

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
                    port = requireNotNull(number),
                ),
            )
        },
    ) {
        Field("Name", draft.name, { draft = draft.copy(name = it) }, imeAction = ImeAction.Next)
        Field("Host", draft.host, { draft = draft.copy(host = it) }, imeAction = ImeAction.Next, keyboardType = KeyboardType.Uri)
        Field("Port", port, { port = it }, imeAction = ImeAction.Next, keyboardType = KeyboardType.Number)
        Field("TLS server name (optional)", draft.sni, { draft = draft.copy(sni = it) }, imeAction = ImeAction.Next, keyboardType = KeyboardType.Uri)
        Field("Username", draft.username, { draft = draft.copy(username = it) }, imeAction = ImeAction.Next)
        Field("Password", draft.password, { draft = draft.copy(password = it) }, secret = true, imeAction = ImeAction.Done)
        if (relayCandidates.isNotEmpty()) {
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
                            port = p,
                        )
                        val nameById = relayCandidates.associate { it.id to it.displayName }
                        val res = withContext(Dispatchers.IO) {
                            validateProxy(
                                candidate.profile(nameById),
                                relayCandidates.filter { it.host.isNotBlank() }.map { it.profile(nameById) },
                            )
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

@Composable
internal fun RuleEditor(
    profiles: List<StoredProxy>,
    dismiss: () -> Unit,
    save: (StoredRule) -> Unit,
) {
    var kind by remember { mutableStateOf(StoredRuleKind.DOMAIN_SUFFIX) }
    var value by remember { mutableStateOf("") }
    var action by remember { mutableStateOf(StoredRuleAction.DIRECT) }
    var targetProxyId by remember { mutableStateOf<String?>(null) }

    Editor(
        "Add routing rule",
        dismiss,
        value.trim().isNotEmpty(),
        {
            val trimmed = value.trim()
            val normalized = if (kind == StoredRuleKind.GEOIP) trimmed.uppercase() else trimmed
            save(
                StoredRule(
                    kind = kind,
                    value = normalized,
                    action = action,
                    targetProxyId = if (action == StoredRuleAction.PROXY) targetProxyId else null,
                ),
            )
        },
    ) {
        Text("Match type", style = MaterialTheme.typography.labelLarge)
        StoredRuleKind.entries.forEach { item ->
            ProxyChoice(item.label, kind == item, { kind = item })
        }
        Field(kind.placeholder, value, { value = it })
        Spacer(Modifier.height(4.dp))
        Text("Action", style = MaterialTheme.typography.labelLarge)
        StoredRuleAction.entries.forEach { item ->
            ProxyChoice(item.label, action == item, { action = item })
        }
        if (action == StoredRuleAction.PROXY && profiles.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            Text("Target proxy", style = MaterialTheme.typography.labelLarge)
            ProxyChoice("Default", targetProxyId == null, { targetProxyId = null })
            profiles.forEach { p ->
                ProxyChoice(p.displayName, targetProxyId == p.id, { targetProxyId = p.id })
            }
        }
    }
}
