import SwiftUI

struct LocalhostSettingsView: View {
    private enum Field: Hashable {
        case cidr, virtualPort, localPort
    }

    @Binding var settings: KaisenProfileSettings
    @State private var newVirtualPort: String = ""
    @State private var newLocalPort: String = ""
    @FocusState private var focusedField: Field?

    var body: some View {
        Form {
            Section {
                LabeledContent("Virtual CIDR") {
                    TextField("", text: $settings.localhostCidr, prompt: Text("10.7.0.0/24"))
                        .labelsHidden()
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .kaisenNoAutocap()
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .focused($focusedField, equals: .cidr)
                        .onSubmit { focusedField = nil }
                }
            }

            if !settings.portForwards.isEmpty {
                Section("Port Forwards") {
                    ForEach(settings.portForwards) { pf in
                        Text(":\(pf.virtualPort)  ->  127.0.0.1:\(pf.localPort)")
                            .font(.system(.body, design: .monospaced))
                    }
                    .onDelete { offsets in
                        settings.portForwards.remove(atOffsets: offsets)
                    }
                }
            }

            Section("Add Port Forward") {
                LabeledContent("Virtual Port") {
                    TextField("", text: $newVirtualPort, prompt: Text("8080"))
                        .labelsHidden()
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .kaisenNumberKeyboard()
                        .submitLabel(.next)
                        .focused($focusedField, equals: .virtualPort)
                        .onSubmit { focusedField = .localPort }
                }
                LabeledContent("Local Port") {
                    TextField("", text: $newLocalPort, prompt: Text("8080"))
                        .labelsHidden()
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .kaisenNumberKeyboard()
                        .submitLabel(.done)
                        .focused($focusedField, equals: .localPort)
                        .onSubmit { focusedField = nil }
                }
                Button("Add") {
                    if let v = UInt16(newVirtualPort), let l = UInt16(newLocalPort), v > 0, l > 0 {
                        settings.portForwards.append(StoredPortForward(virtualPort: v, localPort: l))
                        newVirtualPort = ""
                        newLocalPort = ""
                    }
                }
                .disabled(UInt16(newVirtualPort) == nil || UInt16(newLocalPort) == nil)
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Localhost")
        .kaisenInlineTitle()
    }
}
