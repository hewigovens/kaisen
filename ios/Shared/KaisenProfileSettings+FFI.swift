import Foundation

// KaisenWidget compiles this file but does not link KaisenFFI.
#if !KAISEN_WIDGET
extension StoredProxyProfile {
    /// `nameByID` must come from `uniqueFfiNames()` on a list that contains this profile.
    func toFfiProfile(nameByID: [UUID: String]) -> ProxyProfile {
        let trimmedDoh = dohURL.trimmingCharacters(in: .whitespacesAndNewlines)
        return ProxyProfile(
            name: nameByID[id]!,
            host: host.trimmingCharacters(in: .whitespacesAndNewlines),
            port: port,
            protocol: protocolKind,
            sni: sni.isEmpty ? nil : sni,
            username: username.isEmpty ? nil : username,
            password: password.isEmpty ? nil : password,
            dialerProxy: protocolKind == .http2 ? dialerProxyID.flatMap { nameByID[$0] } : nil,
            dohUrl: trimmedDoh.isEmpty ? nil : trimmedDoh
        )
    }
}

extension Array where Element == StoredProxyProfile {
    /// Builds deterministic, collision-free FFI profile names so duplicate display names
    /// (e.g. two blank-named profiles for the same host) never fail core config validation.
    func uniqueFfiNames() -> [UUID: String] {
        var result: [UUID: String] = [:]
        var used: Set<String> = []
        for profile in self {
            let base = profile.displayName
            var candidate = base
            var suffix = 2
            while used.contains(candidate) {
                candidate = "\(base) (\(suffix))"
                suffix += 1
            }
            used.insert(candidate)
            result[profile.id] = candidate
        }
        return result
    }
}
#endif
