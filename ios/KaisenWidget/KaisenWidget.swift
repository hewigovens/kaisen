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
        do {
            guard let mgr = try await TunnelControl.loadManager() else {
                throw TunnelControlError.notConfigured
            }

            let status = mgr.connection.status
            let isActive = status == .connected || status == .connecting || status == .reasserting
            let targetConnected: Bool

            if isActive {
                targetConnected = false
                try await TunnelControl.stop(manager: mgr)
            } else {
                targetConnected = true
                let settings = KaisenProfileSettings.load()
                try await TunnelControl.start(manager: mgr, settings: settings, updateProtocol: false)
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
        } catch {
            TunnelControl.saveLastError(error.localizedDescription)
            WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
            throw error
        }
    }
}

// MARK: - Timeline

struct KaisenWidgetEntry: TimelineEntry {
    let date: Date
    let status: NEVPNStatus
    let isConfigured: Bool
    let lastError: String?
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
    var hasError: Bool {
        lastError != nil && !isConnected && !isTransitioning
    }

    var statusLabel: String {
        if hasError { return "Error" }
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
        if hasError { return .red }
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
        lastError: nil,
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
        let manager: NETunnelProviderManager?
        let errorMessage: String?
        do {
            manager = try await TunnelControl.loadManager()
            errorMessage = TunnelControl.loadLastError()
        } catch {
            manager = nil
            errorMessage = error.localizedDescription
        }
        return KaisenWidgetEntry(
            date: .now,
            status: manager?.connection.status ?? .disconnected,
            isConfigured: manager != nil,
            lastError: errorMessage,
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
        VStack(spacing: 0) {
            headerRow(title: "Kaisen")
            Spacer(minLength: 4)
            powerControl(diameter: 58, iconSize: 24)
            Spacer(minLength: 2)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var mediumView: some View {
        HStack(spacing: 14) {
            VStack(spacing: 0) {
                headerRow(title: "Kaisen 回線")
                Spacer(minLength: 4)
                powerControl(diameter: 56, iconSize: 22)
                Spacer(minLength: 2)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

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

    private func headerRow(title: String) -> some View {
        HStack(spacing: 5) {
            Image(systemName: "network.badge.shield.half.filled")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(entry.isConnected ? .green : .secondary)
            Text(title)
                .font(.subheadline.weight(.semibold))
                .lineLimit(1)
            Spacer(minLength: 0)
        }
    }

    @ViewBuilder
    private func powerControl(diameter: CGFloat, iconSize: CGFloat) -> some View {
        let circleFill: Color = {
            if entry.isConnected { return .green }
            if entry.isTransitioning { return .orange }
            if entry.hasError { return Color.red.opacity(0.18) }
            return Color.secondary.opacity(0.16)
        }()
        let iconColor: Color = {
            if entry.isConnected || entry.isTransitioning { return .white }
            if entry.hasError { return .red }
            return .primary
        }()
        let labelColor: Color = {
            if entry.isConnected { return .green }
            if entry.isTransitioning { return .orange }
            if entry.hasError { return .red }
            return .secondary
        }()

        let controlContent = VStack(spacing: 8) {
            ZStack {
                Circle()
                    .fill(circleFill)
                    .frame(width: diameter, height: diameter)
                Image(systemName: "power")
                    .font(.system(size: iconSize, weight: .bold))
                    .foregroundStyle(iconColor)
            }
            Text(entry.isConfigured ? entry.statusLabel : "Open to Set Up")
                .font(.caption.weight(.semibold))
                .foregroundStyle(labelColor)
                .lineLimit(1)
                .frame(maxWidth: .infinity, alignment: .center)
        }
        .frame(maxWidth: .infinity, alignment: .center)

        if entry.isConfigured {
            Button(intent: ToggleTunnelIntent()) {
                controlContent
            }
            .buttonStyle(.plain)
            .frame(maxWidth: .infinity, alignment: .center)
        } else {
            controlContent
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
