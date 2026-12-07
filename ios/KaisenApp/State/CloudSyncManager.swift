import Foundation

/// Timestamped wrapper stored in `NSUbiquitousKeyValueStore` for last-write-wins sync.
/// Secrets are stripped before encoding and mirrored separately via iCloud Keychain.
private struct SyncedSettingsEnvelope: Codable {
    let updatedAt: TimeInterval
    let settings: KaisenProfileSettings
    /// Keychain accounts of secrets emptied on purpose. Missing in envelopes from older builds.
    var clearedSecrets: [String]?
}

@MainActor
final class CloudSyncManager {
    private let kvs = NSUbiquitousKeyValueStore.default
    private let localDefaults: UserDefaults
    private var observer: NSObjectProtocol?
    private let onRemoteSettings: (KaisenProfileSettings, Date) -> Void

    init(onRemoteSettings: @escaping (KaisenProfileSettings, Date) -> Void) {
        self.localDefaults = UserDefaults(suiteName: KaisenConstants.appGroupID) ?? .standard
        self.onRemoteSettings = onRemoteSettings

        observer = NotificationCenter.default.addObserver(
            forName: NSUbiquitousKeyValueStore.didChangeExternallyNotification,
            object: kvs,
            queue: .main
        ) { [weak self] notification in
            let keys = notification.userInfo?[NSUbiquitousKeyValueStoreChangedKeysKey] as? [String]
            guard keys == nil || keys?.contains(KaisenConstants.iCloudSettingsKey) == true else {
                return
            }
            Task { @MainActor [weak self] in
                self?.handleExternalChange()
            }
        }

        if isEnabled {
            kvs.synchronize()
        }
    }

    deinit {
        if let observer {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    var isEnabled: Bool {
        get {
            localDefaults.bool(forKey: KaisenConstants.iCloudSyncEnabledKey)
        }
        set {
            localDefaults.set(newValue, forKey: KaisenConstants.iCloudSyncEnabledKey)
            if newValue {
                kvs.synchronize()
            }
        }
    }

    private var localUpdatedAt: TimeInterval {
        get { localDefaults.double(forKey: KaisenConstants.settingsUpdatedAtKey) }
        set { localDefaults.set(newValue, forKey: KaisenConstants.settingsUpdatedAtKey) }
    }

    /// Pushes settings to iCloud KVS and their secrets to iCloud Keychain. The local edit time is
    /// stamped even while sync is off, so last-write-wins still holds once it is turned on.
    @discardableResult
    func push(_ settings: KaisenProfileSettings) -> Date? {
        let now = Date()
        localUpdatedAt = now.timeIntervalSince1970
        guard isEnabled else { return nil }

        settings.persistSecretsToKeychain(syncToiCloud: true)
        KaisenProfileSettings.deleteClearedSecretsFromiCloud()
        let envelope = SyncedSettingsEnvelope(
            updatedAt: now.timeIntervalSince1970,
            settings: settings.redactedForStorage(),
            clearedSecrets: KaisenProfileSettings.clearedSecretAccounts.sorted()
        )
        if let data = try? JSONEncoder().encode(envelope) {
            kvs.set(data, forKey: KaisenConstants.iCloudSettingsKey)
            kvs.synchronize()
            return now
        }
        return nil
    }

    /// Returns the remote settings when they are newer than the local copy, after re-attaching
    /// their secrets and saving them locally.
    func pullIfNewer() -> (KaisenProfileSettings, Date)? {
        guard isEnabled,
              let data = kvs.data(forKey: KaisenConstants.iCloudSettingsKey),
              let envelope = try? JSONDecoder().decode(SyncedSettingsEnvelope.self, from: data),
              envelope.updatedAt > localUpdatedAt
        else { return nil }

        KaisenProfileSettings.adoptClearedSecretAccounts(Set(envelope.clearedSecrets ?? []))
        var merged = envelope.settings
        try? merged.hydrateSecretsFromKeychain(scope: .cloudThenLocal)
        merged.save(syncSecretsToiCloud: false)
        localUpdatedAt = envelope.updatedAt
        return (merged, Date(timeIntervalSince1970: envelope.updatedAt))
    }

    func clearCloudData(for settings: KaisenProfileSettings) {
        kvs.removeObject(forKey: KaisenConstants.iCloudSettingsKey)
        kvs.synchronize()
        settings.deleteCloudSecrets()
    }

    /// Manual sync: pulls if remote is newer, otherwise pushes local config.
    func syncNow(currentSettings: KaisenProfileSettings) -> (KaisenProfileSettings?, Date?) {
        guard isEnabled else { return (nil, nil) }
        kvs.synchronize()
        if let (pulled, date) = pullIfNewer() {
            return (pulled, date)
        }
        let pushedAt = push(currentSettings)
        return (nil, pushedAt)
    }

    private func handleExternalChange() {
        if let (merged, date) = pullIfNewer() {
            onRemoteSettings(merged, date)
        }
    }
}
