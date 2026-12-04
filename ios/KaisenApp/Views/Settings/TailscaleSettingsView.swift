import SwiftUI

struct TailscaleSettingsView: View {
    @Binding var config: NativeTailscaleSettings
    let proxyProfiles: [StoredProxyProfile]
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

            Section {
                Picker("Connect via Proxy", selection: $config.proxyProfileID) {
                    Text("Direct").tag(UUID?.none)
                    ForEach(proxyProfiles) { profile in
                        Text(profile.displayName).tag(UUID?.some(profile.id))
                    }
                }
            } header: {
                Text("Transport")
            } footer: {
                Text("Route Tailscale controlplane and DERP relay through an HTTP/2 proxy when direct DERP is unreachable.")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Tailscale")
        .kaisenInlineTitle()
    }
}
