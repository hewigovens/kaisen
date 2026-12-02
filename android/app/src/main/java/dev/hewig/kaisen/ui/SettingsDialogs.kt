package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.StoredProxy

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
internal fun Field(label: String, value: String, change: (String) -> Unit, secret: Boolean = false) {
    OutlinedTextField(
        value,
        change,
        Modifier.fillMaxWidth(),
        label = { Text(label) },
        singleLine = true,
        visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None,
    )
}

@Composable
internal fun ProxyEditor(
    profile: StoredProxy,
    dismiss: () -> Unit,
    save: (StoredProxy) -> Unit,
    delete: (() -> Unit)?,
) {
    var draft by remember(profile) { mutableStateOf(profile) }
    var port by remember(profile) { mutableStateOf(profile.port.toString()) }
    val number = portNumber(port)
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
        Field("Name", draft.name, { draft = draft.copy(name = it) })
        Field("Host", draft.host, { draft = draft.copy(host = it) })
        Field("Port", port, { port = it })
        Field("TLS server name (optional)", draft.sni, { draft = draft.copy(sni = it) })
        Field("Username", draft.username, { draft = draft.copy(username = it) })
        Field("Password", draft.password, { draft = draft.copy(password = it) }, secret = true)
        delete?.let { TextButton(onClick = it) { Text("Delete profile", color = MaterialTheme.colorScheme.error) } }
    }
}
