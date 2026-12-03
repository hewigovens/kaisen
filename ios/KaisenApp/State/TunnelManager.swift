import Foundation
import NetworkExtension
import Observation
import WidgetKit

@MainActor
@Observable
final class TunnelManager {
    var status: NEVPNStatus = .disconnected
    var settings: KaisenProfileSettings = .load()
    var stats: TunnelStatsPayload = .zero
    var lastError: String?

    @ObservationIgnored private var manager: NETunnelProviderManager?
    @ObservationIgnored private var statusObserver: NSObjectProtocol?
    @ObservationIgnored private var statsTimer: Timer?

    init() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            Task { @MainActor [weak self] in
                self?.status = connection.status
                self?.updateStatsPolling()
                WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
            }
        }
        Task {
            await loadManager()
        }
    }

    deinit {
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        statsTimer?.invalidate()
    }

    var isConnectedOrConnecting: Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    var statusLabel: String {
        switch status {
        case .invalid: return "Not Configured"
        case .disconnected: return "Disconnected"
        case .connecting: return "Connecting..."
        case .connected: return "Connected"
        case .reasserting: return "Reconnecting..."
        case .disconnecting: return "Disconnecting..."
        @unknown default: return "Unknown"
        }
    }

    func loadManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                    == KaisenConstants.tunnelBundleID
            }) {
                manager = existing
                status = existing.connection.status
                updateStatsPolling()
            }
        } catch {
            lastError = error.localizedDescription
        }
    }

    func saveSettings() {
        settings.save()
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    func toggleConnection() async {
        if isConnectedOrConnecting {
            await disconnect()
        } else {
            await connect()
        }
    }

    func connect() async {
        lastError = nil
        settings.save()

        do {
            let mgr = manager ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = KaisenConstants.tunnelBundleID
            proto.serverAddress = settings.activeProxyProfile?.host
                ?? KaisenConstants.localDevPeerAddress
            proto.providerConfiguration = settings.toProviderConfiguration()

            mgr.protocolConfiguration = proto
            mgr.localizedDescription = "Kaisen (回線)"
            mgr.isEnabled = true
            mgr.onDemandRules = Self.buildOnDemandRules(for: settings)
            mgr.isOnDemandEnabled = settings.connectOnDemand

            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()
            manager = mgr

            try mgr.connection.startVPNTunnel()
            status = mgr.connection.status
            updateStatsPolling()
            WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
        } catch {
            lastError = error.localizedDescription
        }
    }

    func disconnect() async {
        if let mgr = manager, mgr.isOnDemandEnabled {
            mgr.isOnDemandEnabled = false
            try? await mgr.saveToPreferences()
            try? await mgr.loadFromPreferences()
        }
        manager?.connection.stopVPNTunnel()
        stats = .zero
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    /// Push On Demand rule changes to the saved VPN profile without starting the tunnel.
    func syncOnDemandPreferences() async {
        settings.save()
        guard let mgr = manager else { return }
        mgr.onDemandRules = Self.buildOnDemandRules(for: settings)
        mgr.isOnDemandEnabled = settings.connectOnDemand
        do {
            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()
        } catch {
            lastError = error.localizedDescription
        }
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

    func fetchTrafficDetails() async -> TrafficDetailsPayload {
        guard let session = manager?.connection as? NETunnelProviderSession,
              isConnectedOrConnecting,
              let msg = "traffic".data(using: .utf8)
        else { return .empty }

        return await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(msg) { data in
                    if let data,
                       let decoded = try? JSONDecoder().decode(TrafficDetailsPayload.self, from: data)
                    {
                        continuation.resume(returning: decoded)
                    } else {
                        continuation.resume(returning: .empty)
                    }
                }
            } catch {
                continuation.resume(returning: .empty)
            }
        }
    }

    func fetchLogs() async -> [String] {
        if let session = manager?.connection as? NETunnelProviderSession,
           isConnectedOrConnecting,
           let msg = "logs".data(using: .utf8)
        {
            let live: [String]? = await withCheckedContinuation { continuation in
                do {
                    try session.sendProviderMessage(msg) { data in
                        if let data,
                           let decoded = try? JSONDecoder().decode([String].self, from: data)
                        {
                            continuation.resume(returning: decoded)
                        } else {
                            continuation.resume(returning: nil)
                        }
                    }
                } catch {
                    continuation.resume(returning: nil)
                }
            }
            if let live, !live.isEmpty {
                return live
            }
        }

        if let url = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: KaisenConstants.appGroupID)?
            .appendingPathComponent("kaisen.log"),
           let text = try? String(contentsOf: url, encoding: .utf8)
        {
            return text.split(separator: "\n").map(String.init)
        }

        return []
    }

    func clearLogs() async {
        if let session = manager?.connection as? NETunnelProviderSession,
           isConnectedOrConnecting,
           let msg = "clear_logs".data(using: .utf8)
        {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                do {
                    try session.sendProviderMessage(msg) { _ in
                        continuation.resume()
                    }
                } catch {
                    continuation.resume()
                }
            }
        }
        if let url = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: KaisenConstants.appGroupID)?
            .appendingPathComponent("kaisen.log")
        {
            try? FileManager.default.removeItem(at: url)
        }
    }

    private func updateStatsPolling() {
        statsTimer?.invalidate()
        statsTimer = nil
        guard status == .connected else { return }

        statsTimer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.requestStats()
            }
        }
    }

    private func requestStats() {
        guard let session = manager?.connection as? NETunnelProviderSession,
              let msg = "stats".data(using: .utf8)
        else { return }

        try? session.sendProviderMessage(msg) { [weak self] responseData in
            guard let responseData,
                  let decoded = try? JSONDecoder().decode(TunnelStatsPayload.self, from: responseData)
            else { return }
            Task { @MainActor [weak self] in
                self?.stats = decoded
            }
        }
    }
}
