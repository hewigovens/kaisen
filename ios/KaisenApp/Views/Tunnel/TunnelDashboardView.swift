import NetworkExtension
import SwiftUI

struct TunnelDashboardView: View {
    let manager: TunnelManager
    @State private var copiedLockCommand = false

    var body: some View {
        #if os(macOS)
        dashboardForm
        #else
        NavigationStack {
            dashboardForm
        }
        #endif
    }

    private var dashboardForm: some View {
        Form {
            statusSection
            if manager.hasPendingSettingsChanges {
                Section {
                    HStack {
                        Label("Settings changed", systemImage: "arrow.triangle.2.circlepath")
                            .font(.subheadline)
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("Reconnect") {
                            Task { await manager.reconnect() }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }
            }
            if let lockCmd = manager.stats.tailnetLockCommand, manager.status == .connected {
                tailnetLockSection(command: lockCmd)
            }
            if manager.status == .connected {
                statsSection
            }
            activeRoutesSection
            if let err = manager.lastError {
                Section("Error") {
                    Text(err)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Kaisen 回線")
        .kaisenInlineTitle()
    }

    private func tailnetLockSection(command: String) -> some View {
        Section("Tailnet Lock") {
            VStack(alignment: .leading, spacing: 6) {
                Label("This device needs to be signed on a trusted node.", systemImage: "lock.trianglebadge.exclamationmark")
                    .font(.subheadline)
                    .foregroundStyle(.orange)
                Text(command)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
            }
            Button {
                PlatformPasteboard.copy(command)
                copiedLockCommand = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                    copiedLockCommand = false
                }
            } label: {
                Label(copiedLockCommand ? "Copied" : "Copy Sign Command", systemImage: copiedLockCommand ? "checkmark" : "doc.on.doc")
            }
        }
    }

    private var statusSection: some View {
        Section {
            Toggle(isOn: Binding(
                get: { manager.isConnectedOrConnecting },
                set: { newValue in
                    Task {
                        if newValue {
                            await manager.connect()
                        } else {
                            await manager.disconnect()
                        }
                    }
                }
            )) {
                HStack(spacing: 10) {
                    Circle()
                        .fill(statusColor)
                        .frame(width: 10, height: 10)
                    Text(manager.statusLabel)
                        .font(.headline)
                }
            }
            .toggleStyle(.switch)
        }
    }

    private var statusColor: Color {
        switch manager.status {
        case .connected: return .green
        case .connecting, .reasserting: return .orange
        default: return .secondary
        }
    }

    private var statsSection: some View {
        Section("Live Tunnel Stats") {
            SettingsRowLabel(
                icon: "arrow.up",
                color: .blue,
                title: "TX",
                value: formatBytes(manager.stats.bytesTx)
            )
            SettingsRowLabel(
                icon: "arrow.down",
                color: .green,
                title: "RX",
                value: formatBytes(manager.stats.bytesRx)
            )
            NavigationLink {
                TrafficDetailsView(manager: manager, initialTab: .active)
            } label: {
                SettingsRowLabel(
                    icon: "waveform.path.ecg",
                    color: .teal,
                    title: "Active TCP",
                    value: "\(manager.stats.activeTcpSessions)"
                )
            }
            NavigationLink {
                TrafficDetailsView(manager: manager, initialTab: .recent)
            } label: {
                SettingsRowLabel(
                    icon: "arrow.left.arrow.right",
                    color: .purple,
                    title: "Total TCP",
                    value: "\(manager.stats.totalTcpSessions)"
                )
            }
            NavigationLink {
                TrafficDetailsView(manager: manager, initialTab: .dns)
            } label: {
                SettingsRowLabel(
                    icon: "magnifyingglass",
                    color: .orange,
                    title: "DNS Queries",
                    value: "\(manager.stats.dnsQueries)"
                )
            }
        }
    }

    private var activeRoutesSection: some View {
        Section("Active Routing") {
            if manager.settings.localhostEnabled {
                SettingsRowLabel(
                    icon: "hammer.fill",
                    color: .orange,
                    title: "Localhost",
                    value: manager.settings.localhostCidr
                )
            }
            SettingsRowLabel(
                icon: "point.3.connected.trianglepath.dotted",
                color: .indigo,
                title: "Tailscale",
                value: manager.settings.nativeTailscale.summaryText
            )
            if manager.settings.proxyProfiles.isEmpty {
                SettingsRowLabel(
                    icon: "globe",
                    color: .blue,
                    title: "HTTP Proxy",
                    value: manager.settings.proxySummaryText
                )
            } else {
                Menu {
                    Button {
                        manager.selectProxyProfile(nil)
                    } label: {
                        if manager.settings.selectedProxyProfileID == nil {
                            Label("Off (Direct)", systemImage: "checkmark")
                        } else {
                            Text("Off (Direct)")
                        }
                    }
                    Divider()
                    ForEach(manager.settings.proxyProfiles) { profile in
                        Button {
                            manager.selectProxyProfile(profile.id)
                        } label: {
                            let title = "\(profile.displayName) (\(profile.protocolKind.shortLabel))"
                            if manager.settings.selectedProxyProfileID == profile.id {
                                Label(title, systemImage: "checkmark")
                            } else {
                                Text(title)
                            }
                        }
                    }
                } label: {
                    SettingsRowLabel(
                        icon: "globe",
                        color: .blue,
                        title: "HTTP Proxy",
                        value: manager.settings.proxySummaryText
                    )
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .binary)
    }
}
