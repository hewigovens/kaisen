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
        settings.recordClearedSecrets(since: lastSavedSettings)
        settings.save(syncSecretsToiCloud: false)
        lastSavedSettings = settings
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
