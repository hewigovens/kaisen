import Foundation
import NetworkExtension
import Observation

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
    }

    func toggleConnection() async {
        if isConnectedOrConnecting {
            disconnect()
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

            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()
            manager = mgr

            try mgr.connection.startVPNTunnel()
            status = mgr.connection.status
            updateStatsPolling()
        } catch {
            lastError = error.localizedDescription
        }
    }

    func disconnect() {
        manager?.connection.stopVPNTunnel()
        stats = .zero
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
