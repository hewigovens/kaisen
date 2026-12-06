import SwiftUI

struct OnDemandSettingsView: View {
    @Binding var settings: KaisenProfileSettings
    let isSystemOnDemandEnabled: Bool
    @State private var newSSID: String = ""

    var body: some View {
        Form {
            Section {
                Toggle("Connect On Demand", isOn: $settings.connectOnDemand)
                    .toggleStyle(.switch)
            } footer: {
                if settings.connectOnDemand && !isSystemOnDemandEnabled {
                    Text("Paused after manual disconnect. Connect again to re-arm On Demand.")
                } else {
                    Text("Automatically start and reconnect the tunnel after network changes, sleep, or device restarts.")
                }
            }

            Section {
                ForEach(settings.trustedSSIDs, id: \.self) { ssid in
                    HStack {
                        Text(ssid)
                        #if os(macOS)
                        Spacer()
                        Button {
                            settings.trustedSSIDs.removeAll { $0 == ssid }
                        } label: {
                            Image(systemName: "trash")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.borderless)
                        .help("Remove \(ssid)")
                        #endif
                    }
                }
                .onDelete { offsets in
                    settings.trustedSSIDs.remove(atOffsets: offsets)
                }

                HStack {
                    TextField("", text: $newSSID, prompt: Text("Home Wi-Fi"))
                        .labelsHidden()
                        .kaisenNoAutocap()
                        .autocorrectionDisabled()
                        .onSubmit {
                            addSSID()
                        }
                    Button("Add") {
                        addSSID()
                    }
                    .disabled(newSSID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            } header: {
                Text("Trusted Wi-Fi")
            } footer: {
                Text("Disconnect automatically on these Wi-Fi networks and reconnect on all other networks.")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("On Demand")
        .kaisenInlineTitle()
    }

    private func addSSID() {
        let cleaned = newSSID.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleaned.isEmpty && !settings.trustedSSIDs.contains(cleaned) {
            settings.trustedSSIDs.append(cleaned)
            newSSID = ""
        }
    }
}
