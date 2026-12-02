import SwiftUI

struct RoutingRulesView: View {
    @Binding var settings: KaisenProfileSettings
    @State private var showingAddRule = false

    var body: some View {
        Form {
            Section("Regional Bypass") {
                Toggle("Bypass China (CN)", isOn: $settings.bypassCN)
                    .toggleStyle(.switch)
                Toggle("Bypass Japan (JP)", isOn: $settings.bypassJP)
                    .toggleStyle(.switch)
            }

            Section("Custom Rules") {
                if settings.customRules.isEmpty {
                    Text("No custom rules")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(settings.customRules) { rule in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(rule.value)
                                    .font(.body)
                                Text(rule.kind.label)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(actionSummary(for: rule))
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .onDelete { offsets in
                        settings.customRules.remove(atOffsets: offsets)
                    }
                    .onMove { from, to in
                        settings.customRules.move(fromOffsets: from, toOffset: to)
                    }
                }

                Button {
                    showingAddRule = true
                } label: {
                    Label("Add Rule", systemImage: "plus")
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Routing Rules")
        .kaisenInlineTitle()
        .sheet(isPresented: $showingAddRule) {
            AddRoutingRuleSheet(profiles: settings.proxyProfiles) { newRule in
                settings.customRules.append(newRule)
            }
        }
    }

    private func actionSummary(for rule: StoredRoutingRule) -> String {
        switch rule.action {
        case .direct:
            return "Direct"
        case .tailnet:
            return "Tailnet"
        case .reject:
            return "Reject"
        case .proxy:
            if let id = rule.targetProxyID,
               let proxy = settings.proxyProfiles.first(where: { $0.id == id })
            {
                return proxy.displayName
            }
            return "Default Proxy"
        }
    }
}

private struct AddRoutingRuleSheet: View {
    @Environment(\.dismiss) private var dismiss
    let profiles: [StoredProxyProfile]
    let onSave: (StoredRoutingRule) -> Void

    @State private var kind: StoredRuleKind = .domainSuffix
    @State private var value: String = ""
    @State private var action: StoredRuleAction = .direct
    @State private var targetProxyID: UUID? = nil

    var body: some View {
        NavigationStack {
            Form {
                Section("Match") {
                    Picker("Type", selection: $kind) {
                        ForEach(StoredRuleKind.allCases) { item in
                            Text(item.label).tag(item)
                        }
                    }
                    LabeledContent("Value") {
                        TextField("", text: $value, prompt: Text(kind.placeholder))
                            .labelsHidden()
                            .lineLimit(1)
                            .multilineTextAlignment(.trailing)
                            .kaisenCharactersAutocap(kind == .geoIp)
                            .autocorrectionDisabled()
                            .submitLabel(.done)
                    }
                }

                Section("Action") {
                    Picker("Route", selection: $action) {
                        ForEach(StoredRuleAction.allCases) { item in
                            Text(item.label).tag(item)
                        }
                    }
                    if action == .proxy && !profiles.isEmpty {
                        Picker("Proxy", selection: $targetProxyID) {
                            Text("Default").tag(UUID?.none)
                            ForEach(profiles) { profile in
                                Text(profile.displayName).tag(Optional(profile.id))
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("New Rule")
            .kaisenInlineTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                        let normalized = (kind == .geoIp) ? trimmed.uppercased() : trimmed
                        onSave(
                            StoredRoutingRule(
                                kind: kind,
                                value: normalized,
                                action: action,
                                targetProxyID: action == .proxy ? targetProxyID : nil
                            )
                        )
                        dismiss()
                    }
                    .disabled(value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}
