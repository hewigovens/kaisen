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
        // iCloud Keychain can still hold a cleared secret for a while after the marker arrives.
        let cleared = Self.clearedSecretAccounts
        func saved(_ account: String) throws -> String? {
            cleared.contains(account) ? nil : try KaisenKeychain.load(account: account, scope: scope)
        }
        if nativeTailscale.authKey.isEmpty, let savedKey = try saved(Self.tailscaleAuthKeyAccount) {
            nativeTailscale.authKey = savedKey
        }
        for idx in proxyProfiles.indices where proxyProfiles[idx].password.isEmpty {
            if let savedPass = try saved(Self.proxyPasswordAccount(id: proxyProfiles[idx].id)) {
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

    func deleteCloudSecrets() {
        KaisenKeychain.deleteFromiCloudOnly(account: Self.tailscaleAuthKeyAccount)
        for profile in proxyProfiles {
            KaisenKeychain.deleteFromiCloudOnly(account: Self.proxyPasswordAccount(id: profile.id))
        }
    }
}

// A secret emptied on one device has to stay empty on the others, which still hold a local
// copy and would upload it again on their next push. Each device therefore remembers the
// Keychain accounts of emptied secrets, and the synced envelope carries them to the rest.
extension KaisenProfileSettings {
    static var clearedSecretAccounts: Set<String> {
        get {
            let defaults = UserDefaults(suiteName: KaisenConstants.appGroupID) ?? .standard
            return Set(defaults.stringArray(forKey: KaisenConstants.clearedSecretsKey) ?? [])
        }
        set {
            let defaults = UserDefaults(suiteName: KaisenConstants.appGroupID) ?? .standard
            defaults.set(newValue.sorted(), forKey: KaisenConstants.clearedSecretsKey)
        }
    }

    /// The markers once these settings replace `previous`: secrets that edit emptied are added,
    /// and secrets that are set again or whose profile is gone are dropped. Only a secret that
    /// was set before counts as emptied, because an empty one may just never have been hydrated.
    func clearedSecretAccounts(updating markers: Set<String>, since previous: KaisenProfileSettings) -> Set<String> {
        let previousSecrets = previous.secretsByAccount
        let cleared = secretsByAccount.filter { account, secret in
            secret.isEmpty && (markers.contains(account) || previousSecrets[account]?.isEmpty == false)
        }
        return Set(cleared.keys)
    }

    func recordClearedSecrets(since previous: KaisenProfileSettings) {
        let markers = Self.clearedSecretAccounts
        let updated = clearedSecretAccounts(updating: markers, since: previous)
        if updated != markers {
            Self.clearedSecretAccounts = updated
        }
    }

    /// Takes over the markers of a newer synced copy and deletes the local secrets they name.
    /// The iCloud copies are left to the device that cleared them: one found here may already
    /// be a newer value whose envelope has not arrived yet.
    static func adoptClearedSecretAccounts(_ accounts: Set<String>) {
        for account in accounts {
            KaisenKeychain.delete(account: account)
        }
        clearedSecretAccounts = accounts
    }

    static func deleteClearedSecretsFromiCloud() {
        for account in clearedSecretAccounts {
            KaisenKeychain.deleteFromiCloudOnly(account: account)
        }
    }

    private var secretsByAccount: [String: String] {
        var secrets = [Self.tailscaleAuthKeyAccount: nativeTailscale.authKey]
        for profile in proxyProfiles {
            secrets[Self.proxyPasswordAccount(id: profile.id)] = profile.password
        }
        return secrets
    }
}
