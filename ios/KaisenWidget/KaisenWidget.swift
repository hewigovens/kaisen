import AppIntents
import NetworkExtension
import SwiftUI
import WidgetKit

// MARK: - Interactive Toggle Intent

struct ToggleTunnelIntent: AppIntent {
    static var title: LocalizedStringResource = "Toggle Kaisen Tunnel"
    static var description = IntentDescription("Connect or disconnect the Kaisen VPN tunnel.")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult {
        let managers = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        guard let mgr = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                == KaisenConstants.tunnelBundleID
        }) else {
            return .result()
        }

        let status = mgr.connection.status
        let isActive = status == .connected || status == .connecting || status == .reasserting

        let targetConnected: Bool
        if isActive {
            targetConnected = false
            if mgr.isOnDemandEnabled {
                mgr.isOnDemandEnabled = false
                try? await mgr.saveToPreferences()
                try? await mgr.loadFromPreferences()
            }
            mgr.connection.stopVPNTunnel()
        } else {
            targetConnected = true
            let settings = KaisenProfileSettings.load()
            mgr.isEnabled = true
            mgr.onDemandRules = Self.buildOnDemandRules(for: settings)
            mgr.isOnDemandEnabled = settings.connectOnDemand
            try? await mgr.saveToPreferences()
            try? await mgr.loadFromPreferences()
            try? mgr.connection.startVPNTunnel()
        }

        // Wait briefly for NEVPNStatus to settle so WidgetKit's post-intent reload
        // renders the final state instead of getting stuck on "Connecting"/"Disconnecting".
        var sawConnecting = false
        for _ in 0..<30 {
            try? await Task.sleep(nanoseconds: 150_000_000)
            let current = mgr.connection.status
            if targetConnected {
                if current == .connected {
                    break
                }
                if current == .connecting || current == .reasserting {
                    sawConnecting = true
                } else if sawConnecting && current == .disconnected {
                    break
                }
            } else if current == .disconnected {
                break
            }
        }

        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
        return .result()
    }

    private static func buildOnDemandRules(for settings: KaisenProfileSettings) -> [NEOnDemandRule] {
        var rules: [NEOnDemandRule] = []
        let ssids = settings.trustedSSIDs
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if !ssids.isEmpty {
            let disconnectRule = NEOnDemandRuleDisconnect()
            disconnectRule.interfaceTypeMatch = .wiFi
            disconnectRule.ssidMatch = ssids
            rules.append(disconnectRule)
        }
        let connectRule = NEOnDemandRuleConnect()
        connectRule.interfaceTypeMatch = .any
        rules.append(connectRule)
        return rules
    }
}

// MARK: - Timeline

struct KaisenWidgetEntry: TimelineEntry {
    let date: Date
    let status: NEVPNStatus
    let isConfigured: Bool
    let proxySummary: String
    let tailscaleSummary: String
    let onDemandSummary: String

    var isConnected: Bool { status == .connected }
    var isTransitioning: Bool {
        status == .connecting || status == .reasserting || status == .disconnecting
    }
    var isActive: Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    var statusLabel: String {
        switch status {
        case .connected: return "Connected"
        case .connecting: return "Connecting"
        case .reasserting: return "Reconnecting"
        case .disconnecting: return "Disconnecting"
        case .disconnected: return "Disconnected"
        case .invalid: return "Not Set Up"
        @unknown default: return "Disconnected"
        }
    }

    var statusColor: Color {
        switch status {
        case .connected: return .green
        case .connecting, .reasserting: return .orange
        default: return .secondary
        }
    }

    static let placeholder = KaisenWidgetEntry(
        date: .now,
        status: .connected,
        isConfigured: true,
        proxySummary: "Tokyo H2",
        tailscaleSummary: "Enabled",
        onDemandSummary: "On"
    )
}

struct KaisenTimelineProvider: TimelineProvider {
    func placeholder(in context: Context) -> KaisenWidgetEntry {
        .placeholder
    }

    func getSnapshot(in context: Context, completion: @escaping (KaisenWidgetEntry) -> Void) {
        if context.isPreview {
            completion(.placeholder)
            return
        }
        Task {
            completion(await loadCurrentEntry())
        }
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<KaisenWidgetEntry>) -> Void) {
        Task {
            let entry = await loadCurrentEntry()
            let nextRefresh: Date
            if entry.isTransitioning {
                nextRefresh = .now.addingTimeInterval(3)
            } else {
                nextRefresh = Calendar.current.date(byAdding: .minute, value: 15, to: .now)
                    ?? .now.addingTimeInterval(900)
            }
            completion(Timeline(entries: [entry], policy: .after(nextRefresh)))
        }
    }

    private func loadCurrentEntry() async -> KaisenWidgetEntry {
        let settings = KaisenProfileSettings.load()
        let managers = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        let manager = managers.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                == KaisenConstants.tunnelBundleID
        }
        return KaisenWidgetEntry(
            date: .now,
            status: manager?.connection.status ?? .disconnected,
            isConfigured: manager != nil,
            proxySummary: settings.proxySummaryText,
            tailscaleSummary: settings.nativeTailscale.summaryText,
            onDemandSummary: settings.onDemandSummaryText
        )
    }
}

// MARK: - Views

struct KaisenWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let entry: KaisenWidgetEntry

    var body: some View {
        switch family {
        case .systemMedium:
            mediumView
        default:
            smallView
        }
    }

    private var smallView: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "network.badge.shield.half.filled")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(entry.isConnected ? .green : .accentColor)
                Text("Kaisen")
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
            }

            Spacer(minLength: 0)

            HStack(spacing: 6) {
                Circle()
                    .fill(entry.statusColor)
                    .frame(width: 8, height: 8)
                Text(entry.statusLabel)
                    .font(.headline)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
            }

            Spacer(minLength: 0)

            toggleControl
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
    }

    private var mediumView: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "network.badge.shield.half.filled")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(entry.isConnected ? .green : .accentColor)
                    Text("Kaisen 回線")
                        .font(.subheadline.weight(.semibold))
                }

                Spacer(minLength: 0)

                HStack(spacing: 6) {
                    Circle()
                        .fill(entry.statusColor)
                        .frame(width: 8, height: 8)
                    Text(entry.statusLabel)
                        .font(.headline)
                        .lineLimit(1)
                }

                Spacer(minLength: 0)

                toggleControl
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                infoRow(icon: "globe", title: "Proxy", value: entry.proxySummary)
                infoRow(icon: "lock.shield", title: "Tailscale", value: entry.tailscaleSummary)
                infoRow(icon: "bolt.shield", title: "On Demand", value: entry.onDemandSummary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
    }

    @ViewBuilder
    private var toggleControl: some View {
        if entry.isConfigured {
            Button(intent: ToggleTunnelIntent()) {
                HStack {
                    Spacer(minLength: 0)
                    Text(entry.isActive ? "Disconnect" : "Connect")
                        .font(.caption.weight(.semibold))
                        .lineLimit(1)
                    Spacer(minLength: 0)
                }
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .center)
                .background(
                    Capsule()
                        .fill(entry.isActive ? Color.secondary.opacity(0.2) : Color.accentColor)
                )
                .foregroundStyle(entry.isActive ? Color.primary : Color.white)
            }
            .buttonStyle(.plain)
            .frame(maxWidth: .infinity)
        } else {
            Text("Open to Set Up")
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(.vertical, 6)
                .background(Capsule().fill(Color.secondary.opacity(0.15)))
        }
    }

    private func infoRow(icon: String, title: String, value: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: icon)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 14)
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
            }
        }
    }
}

// MARK: - Widget & Bundle

struct KaisenTunnelWidget: Widget {
    let kind: String = KaisenConstants.widgetKind

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: KaisenTimelineProvider()) { entry in
            KaisenWidgetView(entry: entry)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Kaisen Tunnel")
        .description("View status and toggle your Kaisen VPN tunnel.")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}

@main
struct KaisenWidgetBundle: WidgetBundle {
    var body: some Widget {
        KaisenTunnelWidget()
    }
}
