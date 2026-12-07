import NetworkExtension
import WidgetKit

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
            errorMessage = KaisenConstants.loadLastError()
        } catch {
            manager = nil
            errorMessage = error.localizedDescription
        }
        let onDemandSummary = settings.onDemandSummaryText(
            systemEnabled: manager?.isOnDemandEnabled == true
        )
        return KaisenWidgetEntry(
            date: .now,
            status: manager?.connection.status ?? .disconnected,
            isConfigured: manager != nil,
            lastError: errorMessage,
            proxySummary: settings.proxySummaryText,
            tailscaleSummary: settings.nativeTailscale.summaryText,
            onDemandSummary: onDemandSummary
        )
    }
}
