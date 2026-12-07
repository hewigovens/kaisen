package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.Settings
import dev.hewig.kaisen.data.StoredRuleAction

@Composable
internal fun RoutingSection(settings: Settings, update: (Settings) -> Unit) {
    var addingRule by remember { mutableStateOf(false) }
    var editingDomains by remember { mutableStateOf(false) }

    Section("Routing") {
        SwitchRow(
            "Bypass China (CN)",
            settings.bypassCN,
            { update(settings.copy(bypassCN = it)) },
            description = "Bypass China",
        )
        SwitchRow(
            "Bypass Japan (JP)",
            settings.bypassJP,
            { update(settings.copy(bypassJP = it)) },
            description = "Bypass Japan",
        )
        settings.rules.forEach { rule ->
            val target = when (rule.action) {
                StoredRuleAction.DIRECT -> "Direct"
                StoredRuleAction.TAILNET -> "Tailnet"
                StoredRuleAction.REJECT -> "Reject"
                StoredRuleAction.PROXY -> rule.targetProxyId
                    ?.let { id -> settings.profiles.firstOrNull { it.id == id }?.displayName }
                    ?: "Default Proxy"
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(rule.value)
                    Text("${rule.kind.label} → $target", style = MaterialTheme.typography.bodySmall)
                }
                TextButton(onClick = { update(settings.copy(rules = settings.rules - rule)) }) {
                    Text("Remove")
                }
            }
        }
        TextButton(onClick = { addingRule = true }) { Text("Add routing rule") }
        HorizontalDivider(Modifier.padding(vertical = 4.dp))
        Text("Bypass domains", style = MaterialTheme.typography.labelLarge)
        Text(settings.bypass.joinToString(", ").ifBlank { "None" }, style = MaterialTheme.typography.bodySmall)
        TextButton(onClick = { editingDomains = true }) { Text("Edit bypass domains") }
    }

    if (addingRule) {
        RuleEditor(settings.profiles, dismiss = { addingRule = false }) { rule ->
            update(settings.copy(rules = settings.rules + rule))
            addingRule = false
        }
    }
    if (editingDomains) {
        BypassDomainsEditor(settings.bypass, dismiss = { editingDomains = false }) { domains ->
            update(settings.copy(bypass = domains))
            editingDomains = false
        }
    }
}

@Composable
private fun BypassDomainsEditor(current: List<String>, dismiss: () -> Unit, save: (List<String>) -> Unit) {
    var domains by remember { mutableStateOf(current.joinToString("\n")) }

    Editor(
        "Bypass domains",
        dismiss,
        true,
        { save(domains.lines().map { it.trim() }.filter { it.isNotEmpty() }.distinct()) },
    ) {
        OutlinedTextField(domains, { domains = it }, label = { Text("One domain per line") })
    }
}
