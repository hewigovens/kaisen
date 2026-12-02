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
                    TextField("10.7.0.0/24", text: $settings.localDevCidr)
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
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
                    TextField("8080", text: $newVirtualPort)
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .keyboardType(.numberPad)
                        .submitLabel(.next)
                        .focused($focusedField, equals: .virtualPort)
                        .onSubmit { focusedField = .localPort }
                }
                LabeledContent("Local Port") {
                    TextField("8080", text: $newLocalPort)
                        .lineLimit(1)
                        .multilineTextAlignment(.trailing)
                        .keyboardType(.numberPad)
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
        .navigationTitle("Localhost")
        .navigationBarTitleDisplayMode(.inline)
    }
}
