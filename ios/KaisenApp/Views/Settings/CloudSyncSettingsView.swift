import SwiftUI

struct CloudSyncSettingsView: View {
    let manager: TunnelManager

    var body: some View {
        Form {
            Section {
                Toggle(
                    "iCloud Sync",
                    isOn: Binding(
                        get: { manager.iCloudSyncEnabled },
                        set: { manager.setiCloudSyncEnabled($0) }
                    )
                )
                .toggleStyle(.switch)
            } footer: {
                Text("Sync proxy profiles, routing rules, and On Demand settings across your Apple devices via iCloud. Proxy passwords and Tailscale auth keys sync end-to-end encrypted via iCloud Keychain.")
            }

            if manager.iCloudSyncEnabled {
                Section("Status") {
                    LabeledContent("Last Synced") {
                        if let date = manager.lastCloudSync {
                            Text(date, style: .relative)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("Ready")
                                .foregroundStyle(.secondary)
                        }
                    }

                    Button {
                        manager.syncWithiCloudNow()
                    } label: {
                        Label("Sync Now", systemImage: "arrow.triangle.2.circlepath")
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("iCloud Sync")
        .kaisenInlineTitle()
    }
}
