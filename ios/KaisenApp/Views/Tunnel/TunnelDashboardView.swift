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
            LabeledContent("TX", value: formatBytes(manager.stats.bytesTx))
            LabeledContent("RX", value: formatBytes(manager.stats.bytesRx))
            NavigationLink {
                TrafficDetailsView(manager: manager, initialTab: .active)
            } label: {
                LabeledContent("Active TCP", value: "\(manager.stats.activeTcpSessions)")
            }
            NavigationLink {
                TrafficDetailsView(manager: manager, initialTab: .recent)
            } label: {
                LabeledContent("Total TCP", value: "\(manager.stats.totalTcpSessions)")
            }
            NavigationLink {
                TrafficDetailsView(manager: manager, initialTab: .dns)
            } label: {
                LabeledContent("DNS Queries", value: "\(manager.stats.dnsQueries)")
            }
        }
    }

    private var activeRoutesSection: some View {
        Section("Active Routing") {
            LabeledContent("Localhost") {
                Text(manager.settings.localDevCidr)
                    .foregroundStyle(.secondary)
            }
            LabeledContent("Tailscale") {
                Text(manager.settings.nativeTailscale.summaryText)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            LabeledContent("HTTP/2 Proxy") {
                Text(manager.settings.proxySummaryText)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .binary)
    }
}
