import Foundation
import Security

/// Minimal Keychain wrapper for storing proxy passwords and Tailscale auth keys
/// instead of persisting secrets in plaintext `UserDefaults`.
enum KaisenKeychain {
    private static let service = KaisenConstants.appBundleID

    static func save(_ value: String, account: String) {
        if value.isEmpty {
            delete(account: account)
            return
        }
        guard let data = value.data(using: .utf8) else { return }
        if !saveItem(data, account: account, useAccessGroup: true) {
            _ = saveItem(data, account: account, useAccessGroup: false)
        }
    }

    static func load(account: String) -> String? {
        if let value = loadItem(account: account, useAccessGroup: true) {
            return value
        }
        return loadItem(account: account, useAccessGroup: false)
    }

    static func delete(account: String) {
        SecItemDelete(baseQuery(account: account, useAccessGroup: true) as CFDictionary)
        SecItemDelete(baseQuery(account: account, useAccessGroup: false) as CFDictionary)
    }

    private static func baseQuery(account: String, useAccessGroup: Bool) -> [String: Any] {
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

    private static func saveItem(_ data: Data, account: String, useAccessGroup: Bool) -> Bool {
        let query = baseQuery(account: account, useAccessGroup: useAccessGroup)
        SecItemDelete(query as CFDictionary)

        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        return status == errSecSuccess
    }

    private static func loadItem(account: String, useAccessGroup: Bool) -> String? {
        var query = baseQuery(account: account, useAccessGroup: useAccessGroup)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }
}
