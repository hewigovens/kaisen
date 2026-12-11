import Foundation
import NetworkExtension
import WidgetKit

extension NEVPNStatus {
    var isActive: Bool {
        self == .connected || self == .connecting || self == .reasserting
    }
}

enum TunnelControlError: LocalizedError {
    case notConfigured

    var errorDescription: String? {
        switch self {
        case .notConfigured:
            return "Open Kaisen to configure the VPN profile first."
        }
    }
}

/// VPN profile lookup and start/stop shared by KaisenApp and KaisenWidget.
enum TunnelControl {
    static func loadManager() async throws -> NETunnelProviderManager? {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        return managers.first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                == KaisenConstants.tunnelBundleID
        }
    }

    static func buildOnDemandRules(for settings: KaisenProfileSettings) -> [NEOnDemandRule] {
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

    static func start(
        manager: NETunnelProviderManager,
        settings: KaisenProfileSettings,
        updateProtocol: Bool
    ) async throws {
        if manager.protocolConfiguration != nil {
            try? await manager.loadFromPreferences()
        }
        if updateProtocol {
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = KaisenConstants.tunnelBundleID
            proto.serverAddress = settings.activeProxyProfile?.host
                ?? KaisenConstants.localhostPeerAddress
            proto.providerConfiguration = settings.toProviderConfiguration()
            manager.protocolConfiguration = proto
            manager.localizedDescription = "Kaisen (回線)"
        }
        manager.isEnabled = true
        manager.onDemandRules = buildOnDemandRules(for: settings)
        manager.isOnDemandEnabled = settings.connectOnDemand

        try await manager.saveToPreferences()
        // startVPNTunnel fails on a freshly saved manager until it is reloaded from preferences.
        try await manager.loadFromPreferences()
        try manager.connection.startVPNTunnel()
        KaisenConstants.saveLastError(nil)
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    static func stop(manager: NETunnelProviderManager) async throws {
        try? await manager.loadFromPreferences()
        var saveError: Error?
        defer {
            manager.connection.stopVPNTunnel()
            KaisenConstants.saveLastError(saveError?.localizedDescription)
            WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
        }
        // With On Demand still armed the system would restart the tunnel right after a manual stop.
        if manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            do {
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            } catch {
                saveError = error
                throw error
            }
        }
    }
}
