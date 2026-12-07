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
    var systemOnDemandEnabled: Bool = false
    private(set) var appliedSettings: KaisenProfileSettings?

    @ObservationIgnored private var manager: NETunnelProviderManager?
    @ObservationIgnored private var statusObserver: NSObjectProtocol?
    @ObservationIgnored private var configObserver: NSObjectProtocol?
    @ObservationIgnored private var statsTimer: Timer?
    @ObservationIgnored private var reconnectTask: Task<Void, Never>?

    // Sync bookkeeping; not private only because TunnelManager+Settings.swift owns its logic.
    @ObservationIgnored private(set) var cloudSync: CloudSyncManager?
    @ObservationIgnored var lastAppliedRemoteSettings: KaisenProfileSettings?
    @ObservationIgnored var lastSavedSettings: KaisenProfileSettings = .default

    init() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.status = connection.status
                if connection.status == .disconnected {
                    self.appliedSettings = nil
                    self.lastError = KaisenConstants.loadLastError()
                }
                self.updateStatsPolling()
                WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
            }
        }
        configObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNConfigurationChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.loadManager()
            }
        }
        let sync = CloudSyncManager { [weak self] remote, syncedAt in
            guard let self else { return }
            self.applyRemoteSettings(remote, syncedAt: syncedAt)
        }
        cloudSync = sync
        iCloudSyncEnabled = sync.isEnabled
        lastSavedSettings = settings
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
        if let observer = configObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        statsTimer?.invalidate()
    }

    var isConnectedOrConnecting: Bool {
        status.isActive
    }

    var providerSession: NETunnelProviderSession? {
        manager?.connection as? NETunnelProviderSession
    }

    var hasPendingSettingsChanges: Bool {
        guard isConnectedOrConnecting, let applied = appliedSettings else { return false }
        var a = applied
        var b = settings
        // On Demand settings sync immediately without restarting the tunnel.
        a.connectOnDemand = false
        b.connectOnDemand = false
        a.trustedSSIDs = []
        b.trustedSSIDs = []
        return a != b
    }

    var onDemandDisplaySummary: String {
        settings.onDemandSummaryText(systemEnabled: systemOnDemandEnabled)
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
        lastError = KaisenConstants.loadLastError()
        do {
            if let existing = try await TunnelControl.loadManager() {
                manager = existing
                status = existing.connection.status
                systemOnDemandEnabled = existing.isOnDemandEnabled
                if isConnectedOrConnecting && appliedSettings == nil {
                    appliedSettings = settings
                }
            } else {
                manager = nil
                status = .disconnected
                systemOnDemandEnabled = false
                appliedSettings = nil
            }
            updateStatsPolling()
        } catch {
            lastError = error.localizedDescription
            KaisenConstants.saveLastError(lastError)
        }
    }

    func toggleConnection() async {
        if isConnectedOrConnecting {
            await disconnect()
        } else {
            await connect()
        }
    }

    func reconnect() async {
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

    /// Switches the active proxy profile and reconnects when the tunnel is up. A reconnect in
    /// flight counts as up, since its status passes through `.disconnected`.
    func selectProxyProfile(_ id: UUID?) {
        guard settings.selectedProxyProfileID != id else { return }
        let wasActive = isConnectedOrConnecting || reconnectTask != nil
        settings.selectedProxyProfileID = id
        saveSettings()
        guard wasActive else { return }
        Task { await reconnect() }
    }

    func connect() async {
        lastError = nil
        KaisenConstants.saveLastError(nil)
        settings.save()

        do {
            if manager == nil {
                manager = try? await TunnelControl.loadManager()
            }
            let mgr = manager ?? NETunnelProviderManager()
            try await TunnelControl.start(manager: mgr, settings: settings, updateProtocol: true)
            manager = mgr
            appliedSettings = settings
            status = mgr.connection.status
            systemOnDemandEnabled = mgr.isOnDemandEnabled
            updateStatsPolling()
        } catch {
            lastError = error.localizedDescription
            KaisenConstants.saveLastError(lastError)
            WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
        }
    }

    func disconnect() async {
        lastError = nil
        guard let mgr = manager else { return }
        defer { systemOnDemandEnabled = mgr.isOnDemandEnabled }
        do {
            try await TunnelControl.stop(manager: mgr)
            stats = .zero
        } catch {
            lastError = error.localizedDescription
            KaisenConstants.saveLastError(lastError)
            WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
        }
    }

    /// Push On Demand rule changes to the saved VPN profile without starting the tunnel.
    func syncOnDemandPreferences() async {
        settings.save()
        guard let mgr = manager else { return }
        try? await mgr.loadFromPreferences()
        mgr.onDemandRules = TunnelControl.buildOnDemandRules(for: settings)
        mgr.isOnDemandEnabled = settings.connectOnDemand
        do {
            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()
            systemOnDemandEnabled = mgr.isOnDemandEnabled
        } catch {
            lastError = error.localizedDescription
            KaisenConstants.saveLastError(lastError)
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
}
