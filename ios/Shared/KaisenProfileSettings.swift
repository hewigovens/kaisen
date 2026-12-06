import Foundation

#if KAISEN_WIDGET
// KaisenWidget does not link KaisenFFI; mirror the UniFFI ProxyProtocol cases for settings decoding.
enum ProxyProtocol: Equatable, Hashable {
    case http2
    case http3
    case auto
}
#endif

extension ProxyProtocol: Codable, CaseIterable, Identifiable {
    public static var allCases: [ProxyProtocol] { [.auto, .http2, .http3] }
    public var id: String { rawValueString }

    private var rawValueString: String {
        switch self {
        case .http2: return "http2"
        case .http3: return "http3"
        case .auto: return "auto"
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        switch raw {
        case "http3": self = .http3
        case "auto": self = .auto
        default: self = .http2
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValueString)
    }

    var label: String {
        switch self {
        case .http2: return "HTTP/2"
        case .http3: return "HTTP/3 (QUIC)"
        case .auto: return "Auto (H3 → H2)"
        }
    }

    var shortLabel: String {
        switch self {
        case .http2: return "H2"
        case .http3: return "H3"
        case .auto: return "Auto"
        }
    }
}

struct StoredProxyProfile: Codable, Equatable, Identifiable {
    var id: UUID = UUID()
    var name: String
    var host: String
    var port: UInt16
    var protocolKind: ProxyProtocol = .http2
    var sni: String
    var username: String
    var password: String
    var dialerProxyID: UUID? = nil
    var dohURL: String = ""

    init(
        id: UUID = UUID(),
        name: String,
        host: String,
        port: UInt16,
        protocolKind: ProxyProtocol = .http2,
        sni: String,
        username: String,
        password: String,
        dialerProxyID: UUID? = nil,
        dohURL: String = ""
    ) {
        self.id = id
        self.name = name
        self.host = host
        self.port = port
        self.protocolKind = protocolKind
        self.sni = sni
        self.username = username
        self.password = password
        self.dialerProxyID = dialerProxyID
        self.dohURL = dohURL
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
        port = try c.decodeIfPresent(UInt16.self, forKey: .port) ?? 443
        protocolKind = try c.decodeIfPresent(ProxyProtocol.self, forKey: .protocolKind) ?? .http2
        sni = try c.decodeIfPresent(String.self, forKey: .sni) ?? ""
        username = try c.decodeIfPresent(String.self, forKey: .username) ?? ""
        password = try c.decodeIfPresent(String.self, forKey: .password) ?? ""
        dialerProxyID = try c.decodeIfPresent(UUID.self, forKey: .dialerProxyID)
        dohURL = try c.decodeIfPresent(String.self, forKey: .dohURL) ?? ""
    }

    var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return host.isEmpty ? "Untitled" : host
    }

    var addressText: String {
        host.isEmpty ? "Not configured" : "\(host):\(port)"
    }

    #if !KAISEN_WIDGET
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
    #endif

    static func empty() -> StoredProxyProfile {
        StoredProxyProfile(
            name: "",
            host: "",
            port: 443,
            sni: "",
            username: "",
            password: "",
            dialerProxyID: nil,
            dohURL: ""
        )
    }
}

enum StoredRuleKind: String, Codable, CaseIterable, Identifiable {
    case domainSuffix
    case domainExact
    case ipCidr
    case geoIp

    var id: String { rawValue }

    var label: String {
        switch self {
        case .domainSuffix: return "Domain Suffix"
        case .domainExact: return "Domain Exact"
        case .ipCidr: return "IP CIDR"
        case .geoIp: return "GeoIP"
        }
    }

    var placeholder: String {
        switch self {
        case .domainSuffix: return "example.com"
        case .domainExact: return "api.example.com"
        case .ipCidr: return "203.0.113.0/24"
        case .geoIp: return "CN"
        }
    }
}

enum StoredRuleAction: String, Codable, CaseIterable, Identifiable {
    case direct
    case tailnet
    case proxy
    case reject

    var id: String { rawValue }

    var label: String {
        switch self {
        case .direct: return "Direct"
        case .tailnet: return "Tailnet"
        case .proxy: return "Proxy"
        case .reject: return "Reject"
        }
    }
}

struct StoredRoutingRule: Codable, Equatable, Identifiable {
    var id: UUID = UUID()
    var kind: StoredRuleKind
    var value: String
    var action: StoredRuleAction
    var targetProxyID: UUID? = nil
}

struct StoredPortForward: Codable, Equatable, Identifiable {
    var id: UUID = UUID()
    var virtualPort: UInt16
    var localPort: UInt16
}

struct NativeTailscaleSettings: Codable, Equatable {
    var enabled: Bool
    var authKey: String
    var proxyProfileID: UUID?

    init(enabled: Bool, authKey: String, proxyProfileID: UUID? = nil) {
        self.enabled = enabled
        self.authKey = authKey
        self.proxyProfileID = proxyProfileID
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        authKey = try c.decodeIfPresent(String.self, forKey: .authKey) ?? ""
        proxyProfileID = try c.decodeIfPresent(UUID.self, forKey: .proxyProfileID)
    }

    var summaryText: String {
        guard enabled else { return "Off" }
        return authKey.isEmpty ? "Needs Key" : "Enabled"
    }

    static let `default` = NativeTailscaleSettings(
        enabled: false,
        authKey: "",
        proxyProfileID: nil
    )
}

struct KaisenProfileSettings: Codable, Equatable {
    var localDevCidr: String
    var portForwards: [StoredPortForward]
    var nativeTailscale: NativeTailscaleSettings
    var proxyProfiles: [StoredProxyProfile]
    var selectedProxyProfileID: UUID?
    var bypassDomains: [String]
    var bypassCN: Bool
    var bypassJP: Bool
    var customRules: [StoredRoutingRule]
    var connectOnDemand: Bool
    var trustedSSIDs: [String]

    private static let tailscaleAuthKeyAccount = "tailscale.authKey"
    private static func proxyPasswordAccount(id: UUID) -> String {
        "proxy.password.\(id.uuidString)"
    }

    init(
        localDevCidr: String,
        portForwards: [StoredPortForward],
        nativeTailscale: NativeTailscaleSettings,
        proxyProfiles: [StoredProxyProfile],
        selectedProxyProfileID: UUID?,
        bypassDomains: [String],
        bypassCN: Bool = false,
        bypassJP: Bool = false,
        customRules: [StoredRoutingRule] = [],
        connectOnDemand: Bool = false,
        trustedSSIDs: [String] = []
    ) {
        self.localDevCidr = localDevCidr
        self.portForwards = portForwards
        self.nativeTailscale = nativeTailscale
        self.proxyProfiles = proxyProfiles
        self.selectedProxyProfileID = selectedProxyProfileID
        self.bypassDomains = bypassDomains
        self.bypassCN = bypassCN
        self.bypassJP = bypassJP
        self.customRules = customRules
        self.connectOnDemand = connectOnDemand
        self.trustedSSIDs = trustedSSIDs
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        localDevCidr = try c.decodeIfPresent(String.self, forKey: .localDevCidr) ?? "10.7.0.0/24"
        portForwards = try c.decodeIfPresent([StoredPortForward].self, forKey: .portForwards) ?? []
        nativeTailscale = try c.decodeIfPresent(NativeTailscaleSettings.self, forKey: .nativeTailscale) ?? .default
        proxyProfiles = try c.decodeIfPresent([StoredProxyProfile].self, forKey: .proxyProfiles) ?? []
        selectedProxyProfileID = try c.decodeIfPresent(UUID.self, forKey: .selectedProxyProfileID)
        bypassDomains = try c.decodeIfPresent([String].self, forKey: .bypassDomains) ?? ["local"]
        bypassCN = try c.decodeIfPresent(Bool.self, forKey: .bypassCN) ?? false
        bypassJP = try c.decodeIfPresent(Bool.self, forKey: .bypassJP) ?? false
        customRules = try c.decodeIfPresent([StoredRoutingRule].self, forKey: .customRules) ?? []
        connectOnDemand = try c.decodeIfPresent(Bool.self, forKey: .connectOnDemand) ?? false
        trustedSSIDs = try c.decodeIfPresent([String].self, forKey: .trustedSSIDs) ?? []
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

    var routingSummaryText: String {
        var parts: [String] = []
        if bypassCN { parts.append("CN") }
        if bypassJP { parts.append("JP") }
        if !customRules.isEmpty { parts.append("\(customRules.count)") }
        return parts.isEmpty ? "Default" : parts.joined(separator: " · ")
    }

    func onDemandSummaryText(systemEnabled: Bool) -> String {
        guard connectOnDemand else { return "Off" }
        guard systemEnabled else { return "Paused" }
        let ssids = trustedSSIDs.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        return ssids.isEmpty ? "On" : "On · \(ssids.count) Wi-Fi"
    }

    @discardableResult
    mutating func removeProxyProfiles(ids: Set<UUID>) -> Bool {
        let wasSelected = selectedProxyProfileID.map { ids.contains($0) } ?? false
        proxyProfiles.removeAll { ids.contains($0.id) }
        for idx in proxyProfiles.indices {
            if let dialer = proxyProfiles[idx].dialerProxyID, ids.contains(dialer) {
                proxyProfiles[idx].dialerProxyID = nil
            }
        }
        return wasSelected
    }

    static let `default` = KaisenProfileSettings(
        localDevCidr: "10.7.0.0/24",
        portForwards: [],
        nativeTailscale: .default,
        proxyProfiles: [],
        selectedProxyProfileID: nil,
        bypassDomains: ["local"],
        bypassCN: false,
        bypassJP: false,
        customRules: []
    )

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

    func redactedForStorage() -> KaisenProfileSettings {
        var copy = self
        copy.nativeTailscale.authKey = ""
        for idx in copy.proxyProfiles.indices {
            copy.proxyProfiles[idx].password = ""
        }
        return copy
    }
}

#if !KAISEN_WIDGET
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
