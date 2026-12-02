package dev.hewig.kaisen.ui

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.hewig.kaisen.data.StoredProxy
import dev.hewig.kaisen.data.StoredRule
import dev.hewig.kaisen.data.StoredRuleAction
import dev.hewig.kaisen.data.StoredRuleKind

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
