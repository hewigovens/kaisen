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
                    HStack(spacing: 12) {
                        Button {
                            selectedProfileID = profile.id
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(profile.displayName)
                                        .foregroundStyle(.primary)
                                    Text(subtitle(for: profile))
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
                            ProxyProfileEditorView(profile: $profile, allProfiles: profiles)
                        } label: {
                            EmptyView()
                        }
                        .frame(width: 20)
                    }
                    .contextMenu {
                        Button("Select") {
                            selectedProfileID = profile.id
                        }
                        Button("Delete", role: .destructive) {
                            deleteProfile(id: profile.id)
                        }
                    }
                }
                .onDelete { offsets in
                    let deletedIDs = Set(offsets.map { profiles[$0].id })
                    profiles.remove(atOffsets: offsets)
                    for idx in profiles.indices {
                        if let dialer = profiles[idx].dialerProxyID, deletedIDs.contains(dialer) {
                            profiles[idx].dialerProxyID = nil
                        }
                    }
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
            NewProxyProfileSheet(draft: draft, allProfiles: profiles) { created in
                profiles.append(created)
                if selectedProfileID == nil {
                    selectedProfileID = created.id
                }
            }
        }
    }

    private func subtitle(for profile: StoredProxyProfile) -> String {
        if let dialerID = profile.dialerProxyID,
           let dialer = profiles.first(where: { $0.id == dialerID })
        {
            return "\(profile.addressText) · via \(dialer.displayName)"
        }
        return profile.addressText
    }

    private func deleteProfile(id: UUID) {
        profiles.removeAll { $0.id == id }
        for idx in profiles.indices where profiles[idx].dialerProxyID == id {
            profiles[idx].dialerProxyID = nil
        }
        if selectedProfileID == id {
            selectedProfileID = profiles.first?.id
        }
    }
}

private struct NewProxyProfileSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State var draft: StoredProxyProfile
    let allProfiles: [StoredProxyProfile]
    let onSave: (StoredProxyProfile) -> Void

    var body: some View {
        NavigationStack {
            ProxyProfileFieldsForm(profile: $draft, allProfiles: allProfiles)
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
    let allProfiles: [StoredProxyProfile]

    var body: some View {
        ProxyProfileFieldsForm(profile: $profile, allProfiles: allProfiles)
            .navigationTitle(profile.displayName)
            .navigationBarTitleDisplayMode(.inline)
    }
}

private struct ProxyProfileFieldsForm: View {
    private enum Field: Hashable {
        case name, host, port, sni, username, password
    }

    @Binding var profile: StoredProxyProfile
    let allProfiles: [StoredProxyProfile]
    @State private var showPassword = false
    @State private var validating = false
    @State private var validationResult: ProxyValidationResult?
    @FocusState private var focusedField: Field?

    private var relayCandidates: [StoredProxyProfile] {
        allProfiles.filter { $0.id != profile.id }
    }

    var body: some View {
        Form {
            Section("Server") {
                LabeledContent("Name") {
                    TextField("Tokyo VPS", text: $profile.name)
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .submitLabel(.next)
                        .focused($focusedField, equals: .name)
                        .onSubmit { focusedField = .host }
                }
                LabeledContent("Host") {
                    TextField("proxy.example.com", text: $profile.host)
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .submitLabel(.next)
                        .focused($focusedField, equals: .host)
                        .onSubmit { focusedField = .port }
                }
                LabeledContent("Port") {
                    TextField("443", value: $profile.port, format: .number)
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .keyboardType(.numberPad)
                        .submitLabel(.next)
                        .focused($focusedField, equals: .port)
                        .onSubmit { focusedField = .sni }
                }
                LabeledContent("SNI") {
                    TextField("Optional", text: $profile.sni)
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.next)
                        .focused($focusedField, equals: .sni)
                        .onSubmit { focusedField = .username }
                }
            }

            Section("Authentication") {
                LabeledContent("Username") {
                    TextField("Optional", text: $profile.username)
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .textContentType(.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.next)
                        .focused($focusedField, equals: .username)
                        .onSubmit { focusedField = .password }
                }
                HStack(spacing: 8) {
                    Text("Password")
                        .layoutPriority(1)
                    Group {
                        if showPassword {
                            TextField("Optional", text: $profile.password)
                        } else {
                            SecureField("Optional", text: $profile.password)
                        }
                    }
                    .lineLimit(1)
                    .frame(minWidth: 0, maxWidth: .infinity, alignment: .trailing)
                    .multilineTextAlignment(.trailing)
                    .textContentType(.password)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .focused($focusedField, equals: .password)
                    .onSubmit { focusedField = nil }

                    Button {
                        showPassword.toggle()
                    } label: {
                        Image(systemName: showPassword ? "eye.slash" : "eye")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(showPassword ? "Hide Password" : "Show Password")
                }
            }

            if !relayCandidates.isEmpty {
                Section("Chaining") {
                    Picker("Relay Proxy", selection: $profile.dialerProxyID) {
                        Text("Direct").tag(UUID?.none)
                        ForEach(relayCandidates) { candidate in
                            Text(candidate.displayName).tag(Optional(candidate.id))
                        }
                    }
                }
            }

            Section {
                Button {
                    runValidation()
                } label: {
                    HStack {
                        Text(validating ? "Validating..." : "Validate Proxy")
                        Spacer()
                        if validating {
                            ProgressView()
                        } else if let res = validationResult {
                            Image(systemName: res.ok ? "checkmark.circle.fill" : "xmark.circle.fill")
                                .foregroundStyle(res.ok ? .green : .red)
                        }
                    }
                }
                .disabled(validating || profile.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                if let res = validationResult {
                    Text(res.message)
                        .font(.footnote)
                        .foregroundStyle(res.ok ? .green : .red)
                }
            }
        }
    }

    private func runValidation() {
        focusedField = nil
        validating = true
        validationResult = nil

        let current = profile
        let others = allProfiles
        Task.detached(priority: .userInitiated) {
            let validOthers = others.filter {
                !$0.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            }
            let nameByID = Dictionary(uniqueKeysWithValues: validOthers.map { ($0.id, $0.displayName) })
            let ffiOthers = validOthers.map { p in
                ProxyProfile(
                    name: p.displayName,
                    host: p.host.trimmingCharacters(in: .whitespacesAndNewlines),
                    port: p.port,
                    sni: p.sni.isEmpty ? nil : p.sni,
                    username: p.username.isEmpty ? nil : p.username,
                    password: p.password.isEmpty ? nil : p.password,
                    dialerProxy: p.dialerProxyID.flatMap { nameByID[$0] }
                )
            }
            let ffiTarget = ProxyProfile(
                name: current.displayName,
                host: current.host.trimmingCharacters(in: .whitespacesAndNewlines),
                port: current.port,
                sni: current.sni.isEmpty ? nil : current.sni,
                username: current.username.isEmpty ? nil : current.username,
                password: current.password.isEmpty ? nil : current.password,
                dialerProxy: current.dialerProxyID.flatMap { nameByID[$0] }
            )
            let result = validateProxy(profile: ffiTarget, allProfiles: ffiOthers)
            await MainActor.run {
                validationResult = result
                validating = false
            }
        }
    }
}
