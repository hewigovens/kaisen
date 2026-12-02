import SwiftUI

struct TailscaleSettingsView: View {
    @Binding var config: NativeTailscaleSettings
    @State private var showAuthKey = false

    var body: some View {
        Form {
            Section {
                Toggle("Enable Tailscale", isOn: $config.enabled)
                    .toggleStyle(.switch)
            }

            Section {
                HStack(spacing: 8) {
                    Group {
                        if showAuthKey {
                            TextField("", text: $config.authKey, prompt: Text("tskey-auth-..."))
                                .labelsHidden()
                        } else {
                            SecureField("", text: $config.authKey, prompt: Text("tskey-auth-..."))
                                .labelsHidden()
                        }
                    }
                    .lineLimit(1)
                    .submitLabel(.done)
                    .textContentType(.password)
                    .kaisenNoAutocap()
                    .autocorrectionDisabled()

                    Button {
                        showAuthKey.toggle()
                    } label: {
                        Image(systemName: showAuthKey ? "eye.slash" : "eye")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(showAuthKey ? "Hide Auth Key" : "Show Auth Key")
                }
            } header: {
                Text("Auth Key")
            } footer: {
                Text("Create an auth key in [Tailscale Admin Console](https://login.tailscale.com/admin/settings/keys) (Settings → Keys).")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Tailscale")
        .kaisenInlineTitle()
    }
}
