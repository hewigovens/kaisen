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
                .kaisenInlineTitle()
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
            .kaisenInlineTitle()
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
                    TextField("", text: $profile.name, prompt: Text("Tokyo VPS"))
                        .labelsHidden()
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .submitLabel(.next)
                        .focused($focusedField, equals: .name)
                        .onSubmit { focusedField = .host }
                }
                LabeledContent("Host") {
                    TextField("", text: $profile.host, prompt: Text("proxy.example.com"))
                        .labelsHidden()
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .kaisenNoAutocap()
                        .autocorrectionDisabled()
                        .kaisenURLKeyboard()
                        .submitLabel(.next)
                        .focused($focusedField, equals: .host)
                        .onSubmit { focusedField = .port }
                }
                LabeledContent("Port") {
                    TextField("", value: $profile.port, format: .number, prompt: Text("443"))
                        .labelsHidden()
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .kaisenNumberKeyboard()
                        .submitLabel(.next)
                        .focused($focusedField, equals: .port)
                        .onSubmit { focusedField = .sni }
                }
                Picker("Protocol", selection: $profile.protocolKind) {
                    ForEach(ProxyProtocol.allCases) { proto in
                        Text(proto.label).tag(proto)
                    }
                }
                .onChange(of: profile.protocolKind) { _, newValue in
                    if newValue != .http2 {
                        profile.dialerProxyID = nil
                    }
                }
                LabeledContent("SNI") {
                    TextField("", text: $profile.sni, prompt: Text("Optional"))
                        .labelsHidden()
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .kaisenNoAutocap()
                        .autocorrectionDisabled()
                        .submitLabel(.next)
                        .focused($focusedField, equals: .sni)
                        .onSubmit { focusedField = .dohURL }
                }
                LabeledContent("DoH URL") {
                    TextField("", text: $profile.dohURL, prompt: Text("https://.../dns-query"))
                        .labelsHidden()
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .kaisenNoAutocap()
                        .autocorrectionDisabled()
                        .kaisenURLKeyboard()
                        .submitLabel(.next)
                        .focused($focusedField, equals: .dohURL)
                        .onSubmit { focusedField = .username }
                }
            }

            Section("Authentication") {
                LabeledContent("Username") {
                    TextField("", text: $profile.username, prompt: Text("Optional"))
                        .labelsHidden()
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .textContentType(.username)
                        .kaisenNoAutocap()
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
                            TextField("", text: $profile.password, prompt: Text("Optional"))
                                .labelsHidden()
                        } else {
                            SecureField("", text: $profile.password, prompt: Text("Optional"))
                                .labelsHidden()
                        }
                    }
                    .lineLimit(1)
                    .frame(minWidth: 0, maxWidth: .infinity, alignment: .trailing)
                    .multilineTextAlignment(.trailing)
                    .textContentType(.password)
                    .kaisenNoAutocap()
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

            if profile.protocolKind == .http2 && !relayCandidates.isEmpty {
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
        .formStyle(.grouped)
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
            var allForNaming = validOthers
            if !allForNaming.contains(where: { $0.id == current.id }) {
                allForNaming.append(current)
            }
            let nameByID = allForNaming.uniqueFfiNames()
            let ffiOthers = validOthers.map { $0.toFfiProfile(nameByID: nameByID) }
            let ffiTarget = current.toFfiProfile(nameByID: nameByID)
            let result = validateProxy(profile: ffiTarget, allProfiles: ffiOthers)
            await MainActor.run {
                if result.ok && result.resolvedProtocol != profile.protocolKind {
                    profile.protocolKind = result.resolvedProtocol
                }
                validationResult = result
                validating = false
            }
        }
    }
}
