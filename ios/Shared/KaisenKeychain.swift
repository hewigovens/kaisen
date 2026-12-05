import Foundation
import Security

/// Minimal Keychain wrapper for storing proxy passwords and Tailscale auth keys
/// instead of persisting secrets in plaintext `UserDefaults`.
///
/// Secrets are always written locally (App Group Keychain, `ThisDeviceOnly`) so
/// `NEPacketTunnelProvider` works offline. When `syncToiCloud` is enabled, secrets
/// are also mirrored into Apple's end-to-end encrypted iCloud Keychain.
enum KaisenKeychain {
    private static let service = KaisenConstants.appBundleID
    private static let iCloudService = "\(KaisenConstants.appBundleID).icloud"

    static func save(_ value: String, account: String, syncToiCloud: Bool = false) {
        if value.isEmpty {
            delete(account: account, deleteFromiCloud: syncToiCloud)
            return
        }
        guard let data = value.data(using: .utf8) else { return }
        if !saveItem(
            data,
            query: localBaseQuery(account: account, useAccessGroup: true),
            accessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ) {
            _ = saveItem(
                data,
                query: localBaseQuery(account: account, useAccessGroup: false),
                accessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            )
        }
        if syncToiCloud {
            _ = saveItem(
                data,
                query: cloudBaseQuery(account: account),
                accessible: kSecAttrAccessibleAfterFirstUnlock
            )
        }
    }

    static func load(account: String, includeiCloud: Bool = true) -> String? {
        loadItem(query: localBaseQuery(account: account, useAccessGroup: true))
            ?? loadItem(query: localBaseQuery(account: account, useAccessGroup: false))
            ?? (includeiCloud ? loadItem(query: cloudBaseQuery(account: account)) : nil)
    }

    static func delete(account: String, deleteFromiCloud: Bool = false) {
        SecItemDelete(localBaseQuery(account: account, useAccessGroup: true) as CFDictionary)
        SecItemDelete(localBaseQuery(account: account, useAccessGroup: false) as CFDictionary)
        if deleteFromiCloud {
            SecItemDelete(cloudBaseQuery(account: account) as CFDictionary)
        }
    }

    private static func localBaseQuery(account: String, useAccessGroup: Bool) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if useAccessGroup {
            query[kSecAttrAccessGroup as String] = KaisenConstants.appGroupID
        }
        return query
    }

    private static func cloudBaseQuery(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: iCloudService,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanTrue as Any,
            kSecUseDataProtectionKeychain as String: kCFBooleanTrue as Any,
        ]
    }

    private static func saveItem(
        _ data: Data,
        query: [String: Any],
        accessible: CFString
    ) -> Bool {
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = accessible
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }

    private static func loadItem(query base: [String: Any]) -> String? {
        var query = base
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data
        else { return nil }
        return String(data: data, encoding: .utf8)
    }
}
