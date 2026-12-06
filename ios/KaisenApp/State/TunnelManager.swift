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
    var iCloudSyncEnabled: Bool = false
    var lastCloudSync: Date?

    @ObservationIgnored private var manager: NETunnelProviderManager?
    @ObservationIgnored private var statusObserver: NSObjectProtocol?
    @ObservationIgnored private var statsTimer: Timer?
    @ObservationIgnored private var cloudSync: CloudSyncManager?
    @ObservationIgnored private var isApplyingCloudUpdate = false
    @ObservationIgnored private var reconnectTask: Task<Void, Never>?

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
        let sync = CloudSyncManager { [weak self] remote, syncedAt in
            guard let self else { return }
            self.applyRemoteSettings(remote, syncedAt: syncedAt)
        }
        cloudSync = sync
        iCloudSyncEnabled = sync.isEnabled
        if let (remote, syncedAt) = sync.pullIfNewer() {
            applyRemoteSettings(remote, syncedAt: syncedAt)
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
        lastError = TunnelControl.loadLastError()
        do {
            if let existing = try await TunnelControl.loadManager() {
                manager = existing
                status = existing.connection.status
                updateStatsPolling()
            }
        } catch {
            lastError = error.localizedDescription
            TunnelControl.saveLastError(lastError)
        }
    }

    func saveSettings() {
        guard !isApplyingCloudUpdate else { return }
        settings.save(syncSecretsToiCloud: false)
        if let syncedAt = cloudSync?.push(settings) {
            lastCloudSync = syncedAt
        }
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    func setiCloudSyncEnabled(_ enabled: Bool) {
        iCloudSyncEnabled = enabled
        cloudSync?.isEnabled = enabled
        if enabled {
            syncWithiCloudNow()
        }
    }

    func syncWithiCloudNow() {
        guard let cloudSync else { return }
        let (pulled, syncedAt) = cloudSync.syncNow(currentSettings: settings)
        if let pulled, let syncedAt {
            applyRemoteSettings(pulled, syncedAt: syncedAt)
        } else if let syncedAt {
            lastCloudSync = syncedAt
        }
    }

    private func applyRemoteSettings(_ remote: KaisenProfileSettings, syncedAt: Date) {
        isApplyingCloudUpdate = true
        settings = remote
        lastCloudSync = syncedAt
        isApplyingCloudUpdate = false
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    func toggleConnection() async {
        if isConnectedOrConnecting {
            await disconnect()
        } else {
            await connect()
        }
    }

    /// Switch active HTTP proxy profile and reconnect cleanly if the tunnel is active.
    /// Coalesces rapid switches via `reconnectTask` and waits for `.disconnected` before restarting.
    func selectProxyProfile(_ id: UUID?) async {
        guard settings.selectedProxyProfileID != id else { return }
        let wasActive = isConnectedOrConnecting || reconnectTask != nil
        settings.selectedProxyProfileID = id
        saveSettings()
        guard wasActive else { return }

        reconnectTask?.cancel()
        let task = Task { [weak self] in
            guard let self else { return }
            if self.status != .disconnected {
                await self.disconnect()
                // Wait up to 3s for NEPacketTunnelProvider teardown before reconnecting.
                for _ in 0..<60 {
                    if Task.isCancelled || self.status == .disconnected { break }
                    try? await Task.sleep(nanoseconds: 50_000_000)
                }
            }
            guard !Task.isCancelled else { return }
            await self.connect()
        }
        reconnectTask = task
        await task.value
        if reconnectTask == task {
            reconnectTask = nil
        }
    }

    func connect() async {
        lastError = nil
        TunnelControl.saveLastError(nil)
        settings.save()

        do {
            let mgr = manager ?? NETunnelProviderManager()
            try await TunnelControl.start(manager: mgr, settings: settings, updateProtocol: true)
            manager = mgr
            status = mgr.connection.status
            updateStatsPolling()
        } catch {
            lastError = error.localizedDescription
            TunnelControl.saveLastError(lastError)
            WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
        }
    }

    func disconnect() async {
        lastError = nil
        guard let mgr = manager else { return }
        do {
            try await TunnelControl.stop(manager: mgr)
            stats = .zero
        } catch {
            lastError = error.localizedDescription
            TunnelControl.saveLastError(lastError)
            WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
        }
    }

    /// Push On Demand rule changes to the saved VPN profile without starting the tunnel.
    func syncOnDemandPreferences() async {
        settings.save()
        guard let mgr = manager else { return }
        mgr.onDemandRules = TunnelControl.buildOnDemandRules(for: settings)
        mgr.isOnDemandEnabled = settings.connectOnDemand
        do {
            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()
        } catch {
            lastError = error.localizedDescription
            TunnelControl.saveLastError(lastError)
        }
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
