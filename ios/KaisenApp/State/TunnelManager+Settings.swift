import Foundation
import WidgetKit

extension TunnelManager {
    func saveSettings() {
        // Applying a remote pull assigns `settings`, which re-enters here through the view's
        // onChange. Skip that echo so pulled settings are not pushed back with a newer timestamp.
        let prevRemote = lastAppliedRemoteSettings
        lastAppliedRemoteSettings = nil
        if prevRemote == settings {
            return
        }
        if iCloudSyncEnabled {
            deleteClearedSecretsFromiCloud()
        }
        settings.save(syncSecretsToiCloud: false)
        lastSavedSettings = settings
        if let syncedAt = cloudSync?.push(settings) {
            lastCloudSync = syncedAt
        }
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    /// Saving an empty secret only removes the local Keychain item, so its iCloud copy would
    /// hydrate it again on the next load. Delete that copy, but only for secrets that were
    /// non-empty at the last save: an empty value may also be one that was never hydrated.
    private func deleteClearedSecretsFromiCloud() {
        if !lastSavedSettings.nativeTailscale.authKey.isEmpty && settings.nativeTailscale.authKey.isEmpty {
            KaisenProfileSettings.deleteCloudTailscaleAuthKey()
        }
        let prevPasswords = Dictionary(
            lastSavedSettings.proxyProfiles.map { ($0.id, $0.password) },
            uniquingKeysWith: { a, _ in a }
        )
        for profile in settings.proxyProfiles {
            if let prev = prevPasswords[profile.id], !prev.isEmpty, profile.password.isEmpty {
                KaisenProfileSettings.deleteKeychainSecret(forProfileID: profile.id, deleteFromiCloud: true)
            }
        }
    }

    func setiCloudSyncEnabled(_ enabled: Bool) {
        iCloudSyncEnabled = enabled
        cloudSync?.isEnabled = enabled
        if enabled {
            syncWithiCloudNow()
        } else {
            cloudSync?.clearCloudData(for: settings)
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

    func applyRemoteSettings(_ remote: KaisenProfileSettings, syncedAt: Date) {
        lastAppliedRemoteSettings = remote
        lastSavedSettings = remote
        settings = remote
        lastCloudSync = syncedAt
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    func deleteProxyProfiles(ids: Set<UUID>) {
        let wasSelected = settings.removeProxyProfiles(ids: ids)
        for id in ids {
            KaisenProfileSettings.deleteKeychainSecret(
                forProfileID: id,
                deleteFromiCloud: iCloudSyncEnabled
            )
        }
        if wasSelected {
            selectProxyProfile(settings.proxyProfiles.first?.id)
        }
    }
}
