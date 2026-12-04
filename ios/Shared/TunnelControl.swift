import Foundation
import NetworkExtension
import WidgetKit

enum TunnelControlError: LocalizedError {
    case notConfigured

    var errorDescription: String? {
        switch self {
        case .notConfigured:
            return "Open Kaisen to configure the VPN profile first."
        }
    }
}

/// Shared VPN lifecycle & error persistence helpers used by both KaisenApp and KaisenWidget.
enum TunnelControl {
    private static var sharedDefaults: UserDefaults? {
        UserDefaults(suiteName: KaisenConstants.appGroupID)
    }

    static func loadLastError() -> String? {
        sharedDefaults?.string(forKey: KaisenConstants.lastErrorKey)
    }

    static func saveLastError(_ message: String?) {
        if let message, !message.isEmpty {
            sharedDefaults?.set(message, forKey: KaisenConstants.lastErrorKey)
        } else {
            sharedDefaults?.removeObject(forKey: KaisenConstants.lastErrorKey)
        }
    }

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
        if updateProtocol {
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = KaisenConstants.tunnelBundleID
            proto.serverAddress = settings.activeProxyProfile?.host
                ?? KaisenConstants.localDevPeerAddress
            proto.providerConfiguration = settings.toProviderConfiguration()
            manager.protocolConfiguration = proto
            manager.localizedDescription = "Kaisen (回線)"
        }
        manager.isEnabled = true
        manager.onDemandRules = buildOnDemandRules(for: settings)
        manager.isOnDemandEnabled = settings.connectOnDemand

        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        try manager.connection.startVPNTunnel()
        saveLastError(nil)
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    static func stop(manager: NETunnelProviderManager) async throws {
        if manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
        }
        manager.connection.stopVPNTunnel()
        saveLastError(nil)
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }
}
