import Foundation

extension KaisenProfileSettings {
    static func load() -> KaisenProfileSettings {
        let defaults = UserDefaults(suiteName: KaisenConstants.appGroupID) ?? .standard
        guard let data = defaults.data(forKey: KaisenConstants.settingsKey),
              var decoded = try? JSONDecoder().decode(KaisenProfileSettings.self, from: data)
        else {
            return .default
        }
        let syncEnabled = defaults.bool(forKey: KaisenConstants.iCloudSyncEnabledKey)
        try? decoded.hydrateSecretsFromKeychain(scope: syncEnabled ? .localThenCloud : .localOnly)
        return decoded
    }

    func save(syncSecretsToiCloud: Bool = false) {
        persistSecretsToKeychain(syncToiCloud: syncSecretsToiCloud)
        let defaults = UserDefaults(suiteName: KaisenConstants.appGroupID) ?? .standard
        if let data = try? JSONEncoder().encode(redactedForStorage()) {
            defaults.set(data, forKey: KaisenConstants.settingsKey)
        }
    }

    func toProviderConfiguration() -> [String: Any] {
        persistSecretsToKeychain(syncToiCloud: false)
        guard let data = try? JSONEncoder().encode(redactedForStorage()) else {
            return [:]
        }
        return [KaisenConstants.settingsKey: data]
    }

    static func fromProviderConfiguration(_ config: [String: Any]?) throws -> KaisenProfileSettings {
        // Prefer the App Group UserDefaults copy so On Demand restarts pick up edits
        // made since the last manual connect; fall back to providerConfiguration.
        let defaults = UserDefaults(suiteName: KaisenConstants.appGroupID) ?? .standard
        let candidates = [
            defaults.data(forKey: KaisenConstants.settingsKey),
            config?[KaisenConstants.settingsKey] as? Data,
        ]
        for case let data? in candidates {
            if var decoded = try? JSONDecoder().decode(KaisenProfileSettings.self, from: data) {
                try decoded.hydrateSecretsFromKeychain(scope: .localOnly)
                return decoded
            }
        }
        return .default
    }
}

// Secrets are persisted only in the Keychain: every encoded copy (UserDefaults,
// providerConfiguration, iCloud KVS) is redacted first and re-hydrated after decoding.
extension KaisenProfileSettings {
    private static let tailscaleAuthKeyAccount = "tailscale.authKey"
    private static func proxyPasswordAccount(id: UUID) -> String {
        "proxy.password.\(id.uuidString)"
    }

    func redactedForStorage() -> KaisenProfileSettings {
        var copy = self
        copy.nativeTailscale.authKey = ""
        for idx in copy.proxyProfiles.indices {
            copy.proxyProfiles[idx].password = ""
        }
        return copy
    }

    func persistSecretsToKeychain(syncToiCloud: Bool = false) {
        KaisenKeychain.save(
            nativeTailscale.authKey,
            account: Self.tailscaleAuthKeyAccount,
            syncToiCloud: syncToiCloud
        )
        for profile in proxyProfiles {
            KaisenKeychain.save(
                profile.password,
                account: Self.proxyPasswordAccount(id: profile.id),
                syncToiCloud: syncToiCloud
            )
        }
    }

    mutating func hydrateSecretsFromKeychain(scope: KaisenKeychain.Scope = .localThenCloud) throws {
        if nativeTailscale.authKey.isEmpty,
           let savedKey = try KaisenKeychain.load(account: Self.tailscaleAuthKeyAccount, scope: scope)
        {
            nativeTailscale.authKey = savedKey
        }
        for idx in proxyProfiles.indices where proxyProfiles[idx].password.isEmpty {
            let account = Self.proxyPasswordAccount(id: proxyProfiles[idx].id)
            if let savedPass = try KaisenKeychain.load(account: account, scope: scope) {
                proxyProfiles[idx].password = savedPass
            }
        }
    }

    static func deleteKeychainSecret(forProfileID id: UUID, deleteFromiCloud: Bool = false) {
        KaisenKeychain.delete(
            account: proxyPasswordAccount(id: id),
            deleteFromiCloud: deleteFromiCloud
        )
    }

    static func deleteCloudTailscaleAuthKey() {
        KaisenKeychain.deleteFromiCloudOnly(account: tailscaleAuthKeyAccount)
    }

    func deleteCloudSecrets() {
        KaisenKeychain.deleteFromiCloudOnly(account: Self.tailscaleAuthKeyAccount)
        for profile in proxyProfiles {
            KaisenKeychain.deleteFromiCloudOnly(account: Self.proxyPasswordAccount(id: profile.id))
        }
    }
}
