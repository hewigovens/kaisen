package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.Row
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import dev.hewig.kaisen.data.Forward
import dev.hewig.kaisen.data.Settings

@Composable
internal fun DevelopmentSection(settings: Settings, update: (Settings) -> Unit) {
    var editingCidr by remember { mutableStateOf(false) }
    var addingForward by remember { mutableStateOf(false) }

    Section("Development") {
        TextButton(onClick = { editingCidr = true }) { Text("Localhost CIDR · ${settings.cidr}") }
        if (settings.forwards.isNotEmpty()) {
            Text("Port forwards", style = MaterialTheme.typography.labelLarge)
            settings.forwards.forEach { forward ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("${forward.virtual} → 127.0.0.1:${forward.local}", Modifier.weight(1f))
                    TextButton(onClick = { update(settings.copy(forwards = settings.forwards - forward)) }) {
                        Text("Remove")
                    }
                }
            }
        }
        TextButton(onClick = { addingForward = true }) { Text("Add port forward") }
    }

    if (editingCidr) {
        CidrEditor(settings.cidr, dismiss = { editingCidr = false }) { cidr ->
            update(settings.copy(cidr = cidr))
            editingCidr = false
        }
    }
    if (addingForward) {
        PortForwardEditor(settings.forwards, dismiss = { addingForward = false }) { forward ->
            update(settings.copy(forwards = settings.forwards + forward))
            addingForward = false
        }
    }
}

@Composable
private fun CidrEditor(current: String, dismiss: () -> Unit, save: (String) -> Unit) {
    var cidr by remember { mutableStateOf(current) }
    val address = cidr.substringBefore('/')
    val prefix = cidr.substringAfter('/', "").toIntOrNull()
    val valid = isValidIpv4(address) && prefix != null && prefix in 0..32

    Editor("Localhost network", dismiss, valid, { save(cidr) }) {
        Field("Virtual IPv4 CIDR", cidr, { cidr = it.trim() })
    }
}

@Composable
private fun PortForwardEditor(existing: List<Forward>, dismiss: () -> Unit, save: (Forward) -> Unit) {
    var virtual by remember { mutableStateOf("") }
    var local by remember { mutableStateOf("") }
    val source = portNumber(virtual)
    val target = portNumber(local)
    val duplicate = existing.any { it.virtual == source }

    Editor(
        "Port forward",
        dismiss,
        source != null && target != null && !duplicate,
        { save(Forward(requireNotNull(source), requireNotNull(target))) },
    ) {
        Field("Virtual port", virtual, { virtual = it }, imeAction = ImeAction.Next, keyboardType = KeyboardType.Number)
        Field("Local port", local, { local = it }, imeAction = ImeAction.Done, keyboardType = KeyboardType.Number)
        if (duplicate) Text("This virtual port already has a forward.")
    }
}
