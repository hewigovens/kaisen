import SwiftUI

struct NewProxyProfileSheet: View {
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

struct ProxyProfileEditorView: View {
    @Binding var profile: StoredProxyProfile
    let allProfiles: [StoredProxyProfile]

    var body: some View {
        ProxyProfileFieldsForm(profile: $profile, allProfiles: allProfiles)
            .navigationTitle(profile.displayName)
            .navigationBarTitleDisplayMode(.inline)
    }
}

struct ProxyProfileFieldsForm: View {
    private enum Field: Hashable {
        case name, host, port, sni, dohURL, username, password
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
                        .onSubmit { focusedField = .dohURL }
                }
                LabeledContent("DoH URL") {
                    TextField("https://.../dns-query", text: $profile.dohURL)
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .submitLabel(.next)
                        .focused($focusedField, equals: .dohURL)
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
            let ffiOthers = validOthers.map { $0.toFfiProfile(nameByID: nameByID) }
            let ffiTarget = current.toFfiProfile(nameByID: nameByID)
            let result = validateProxy(profile: ffiTarget, allProfiles: ffiOthers)
            await MainActor.run {
                validationResult = result
                validating = false
            }
        }
    }
}
