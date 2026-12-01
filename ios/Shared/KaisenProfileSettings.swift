import Foundation

struct StoredProxyProfile: Codable, Equatable, Identifiable {
    var id: UUID = UUID()
    var name: String
    var host: String
    var port: UInt16
    var sni: String
    var username: String
    var password: String

    var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return host.isEmpty ? "Untitled" : host
    }

    var addressText: String {
        host.isEmpty ? "Not configured" : "\(host):\(port)"
    }

    static func empty() -> StoredProxyProfile {
        StoredProxyProfile(
            name: "",
            host: "",
            port: 443,
            sni: "",
            username: "",
            password: ""
        )
    }
}

struct StoredPortForward: Codable, Equatable, Identifiable {
    var id: UUID = UUID()
    var virtualPort: UInt16
    var localPort: UInt16
}

struct NativeTailscaleSettings: Codable, Equatable {
    var enabled: Bool
    var authKey: String

    var summaryText: String {
        guard enabled else { return "Off" }
        return authKey.isEmpty ? "Needs Key" : "Enabled"
    }

    static let `default` = NativeTailscaleSettings(
        enabled: false,
        authKey: ""
    )
}

struct KaisenProfileSettings: Codable, Equatable {
    var localDevCidr: String
    var portForwards: [StoredPortForward]
    var nativeTailscale: NativeTailscaleSettings
    var proxyProfiles: [StoredProxyProfile]
    var selectedProxyProfileID: UUID?
    var bypassDomains: [String]

    private static let tailscaleAuthKeyAccount = "tailscale.authKey"
    private static func proxyPasswordAccount(id: UUID) -> String {
        "proxy.password.\(id.uuidString)"
    }

    var activeProxyProfile: StoredProxyProfile? {
        guard let id = selectedProxyProfileID else { return nil }
        return proxyProfiles.first(where: {
            $0.id == id && !$0.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        })
    }

    var proxySummaryText: String {
        if let active = activeProxyProfile {
            return active.displayName
        }
        return "Off"
    }

    static let `default` = KaisenProfileSettings(
        localDevCidr: "10.7.0.0/24",
        portForwards: [],
        nativeTailscale: .default,
        proxyProfiles: [],
        selectedProxyProfileID: nil,
        bypassDomains: ["local"]
    )

    static func load() -> KaisenProfileSettings {
        let defaults = UserDefaults(suiteName: KaisenConstants.appGroupID) ?? .standard
        guard let data = defaults.data(forKey: KaisenConstants.settingsKey),
              var decoded = try? JSONDecoder().decode(KaisenProfileSettings.self, from: data)
        else {
            return .default
        }
        decoded.hydrateSecretsFromKeychain()
        return decoded
    }

    func save() {
        persistSecretsToKeychain()
        let defaults = UserDefaults(suiteName: KaisenConstants.appGroupID) ?? .standard
        if let data = try? JSONEncoder().encode(redactedForStorage()) {
            defaults.set(data, forKey: KaisenConstants.settingsKey)
        }
    }

    func toProviderConfiguration() -> [String: Any] {
        persistSecretsToKeychain()
        guard let data = try? JSONEncoder().encode(redactedForStorage()) else {
            return [:]
        }
        return [KaisenConstants.settingsKey: data]
    }

    static func fromProviderConfiguration(_ config: [String: Any]?) -> KaisenProfileSettings {
        if let data = config?[KaisenConstants.settingsKey] as? Data,
           var decoded = try? JSONDecoder().decode(KaisenProfileSettings.self, from: data)
        {
            decoded.hydrateSecretsFromKeychain()
            return decoded
        }
        return load()
    }

    private func persistSecretsToKeychain() {
        KaisenKeychain.save(nativeTailscale.authKey, account: Self.tailscaleAuthKeyAccount)
        for profile in proxyProfiles {
            KaisenKeychain.save(profile.password, account: Self.proxyPasswordAccount(id: profile.id))
        }
    }

    private mutating func hydrateSecretsFromKeychain() {
        if nativeTailscale.authKey.isEmpty,
           let savedKey = KaisenKeychain.load(account: Self.tailscaleAuthKeyAccount)
        {
            nativeTailscale.authKey = savedKey
        }
        for idx in proxyProfiles.indices where proxyProfiles[idx].password.isEmpty {
            let account = Self.proxyPasswordAccount(id: proxyProfiles[idx].id)
            if let savedPass = KaisenKeychain.load(account: account) {
                proxyProfiles[idx].password = savedPass
            }
        }
    }

    private func redactedForStorage() -> KaisenProfileSettings {
        var copy = self
        copy.nativeTailscale.authKey = ""
        for idx in copy.proxyProfiles.indices {
            copy.proxyProfiles[idx].password = ""
        }
        return copy
    }
}

struct TunnelStatsPayload: Codable, Equatable {
    var bytesTx: UInt64
    var bytesRx: UInt64
    var activeTcpSessions: UInt64
    var totalTcpSessions: UInt64
    var dnsQueries: UInt64

    static let zero = TunnelStatsPayload(
        bytesTx: 0,
        bytesRx: 0,
        activeTcpSessions: 0,
        totalTcpSessions: 0,
        dnsQueries: 0
    )
}
