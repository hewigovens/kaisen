import SwiftUI

struct TailscaleSettingsView: View {
    @Binding var config: NativeTailscaleSettings

    var body: some View {
        Form {
            Section {
                Toggle("Enable Tailscale", isOn: $config.enabled)
            }

            Section {
                SecureField("tskey-auth-...", text: $config.authKey)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } header: {
                Text("Auth Key")
            } footer: {
                Text("Create an auth key in [Tailscale Admin Console](https://login.tailscale.com/admin/settings/keys) (Settings → Keys).")
            }
        }
        .navigationTitle("Tailscale")
        .navigationBarTitleDisplayMode(.inline)
    }
}
