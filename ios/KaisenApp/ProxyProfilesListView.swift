import SwiftUI

struct ProxyProfilesListView: View {
    @Binding var profiles: [StoredProxyProfile]
    @Binding var selectedProfileID: UUID?
    @State private var addingProfile: StoredProxyProfile?

    var body: some View {
        List {
            Section {
                Button {
                    selectedProfileID = nil
                } label: {
                    HStack {
                        Text("Off (Direct)")
                            .foregroundStyle(.primary)
                        Spacer()
                        if selectedProfileID == nil {
                            Image(systemName: "checkmark")
                                .foregroundStyle(.tint)
                                .fontWeight(.semibold)
                        }
                    }
                }
            }

            Section("Profiles") {
                ForEach($profiles) { $profile in
                    HStack {
                        Button {
                            selectedProfileID = profile.id
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(profile.displayName)
                                        .foregroundStyle(.primary)
                                    Text(profile.addressText)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if selectedProfileID == profile.id {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(.tint)
                                        .fontWeight(.semibold)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        NavigationLink {
                            ProxyProfileEditorView(profile: $profile)
                        } label: {
                            Image(systemName: "info.circle")
                                .foregroundStyle(.tint)
                        }
                        .fixedSize()
                    }
                }
                .onDelete { offsets in
                    let deletedIDs = offsets.map { profiles[$0].id }
                    profiles.remove(atOffsets: offsets)
                    if let sel = selectedProfileID, deletedIDs.contains(sel) {
                        selectedProfileID = profiles.first?.id
                    }
                }

                Button {
                    addingProfile = .empty()
                } label: {
                    Label("Add Proxy Profile", systemImage: "plus")
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("HTTP/2 Proxy")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $addingProfile) { draft in
            NewProxyProfileSheet(draft: draft) { created in
                profiles.append(created)
                if selectedProfileID == nil {
                    selectedProfileID = created.id
                }
            }
        }
    }
}

private struct NewProxyProfileSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State var draft: StoredProxyProfile
    let onSave: (StoredProxyProfile) -> Void

    var body: some View {
        NavigationStack {
            ProxyProfileFieldsForm(profile: $draft)
                .navigationTitle("New Proxy Profile")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Save") {
                            onSave(draft)
                            dismiss()
                        }
                        .disabled(draft.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
        }
    }
}

private struct ProxyProfileEditorView: View {
    @Binding var profile: StoredProxyProfile

    var body: some View {
        ProxyProfileFieldsForm(profile: $profile)
            .navigationTitle(profile.displayName)
            .navigationBarTitleDisplayMode(.inline)
    }
}

private struct ProxyProfileFieldsForm: View {
    @Binding var profile: StoredProxyProfile

    var body: some View {
        Form {
            Section("Server") {
                LabeledContent("Name") {
                    TextField("Tokyo VPS", text: $profile.name)
                        .multilineTextAlignment(.trailing)
                }
                LabeledContent("Host") {
                    TextField("proxy.example.com", text: $profile.host)
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                }
                LabeledContent("Port") {
                    TextField("443", value: $profile.port, format: .number)
                        .multilineTextAlignment(.trailing)
                        .keyboardType(.numberPad)
                }
                LabeledContent("SNI") {
                    TextField("Optional", text: $profile.sni)
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
            }

            Section("Authentication") {
                LabeledContent("Username") {
                    TextField("Optional", text: $profile.username)
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                LabeledContent("Password") {
                    SecureField("Optional", text: $profile.password)
                        .multilineTextAlignment(.trailing)
                }
            }
        }
    }
}
