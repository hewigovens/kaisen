import Foundation
#if os(iOS)
import UIKit
#endif

extension KaisenProfileSettings {
    func toEngineConfig() -> KaisenConfig {
        let validProfiles = proxyProfiles.filter(\.hasHost)
        let nameByID = validProfiles.uniqueFfiNames()

        let containerURL = KaisenConstants.sharedContainerURL
        let geoipPath = [
            containerURL?.appendingPathComponent("geoip.bin").path,
            Bundle.main.path(forResource: "geoip", ofType: "bin"),
        ].compactMap { $0 }.first { FileManager.default.fileExists(atPath: $0) }

        let tailscaleAuthKey = nativeTailscale.enabled && !nativeTailscale.authKey.isEmpty
            ? nativeTailscale.authKey
            : nil
        let tailnetProxy = nativeTailscale.proxyProfileID
            .flatMap { id in validProfiles.first { $0.id == id } }
            .map { $0.toFfiProfile(nameByID: nameByID) }

        return KaisenConfig(
            localhostCidr: localhostEnabled ? localhostCidr : nil,
            localhostPorts: [],
            portForwards: portForwards.map {
                PortForward(virtualPort: $0.virtualPort, localPort: $0.localPort)
            },
            tailnetProxy: tailnetProxy,
            defaultProxy: nil,
            proxyProfiles: validProfiles.map { $0.toFfiProfile(nameByID: nameByID) },
            defaultProxyName: activeProxyProfile.flatMap { nameByID[$0.id] },
            rules: routingRules(proxyNameByID: nameByID),
            geoipDbPath: geoipPath,
            bypassDomains: bypassDomains,
            tailscaleAuthKey: tailscaleAuthKey,
            tailscaleHostname: deviceTailscaleHostname(),
            stateDir: containerURL?.path
        )
    }

    private func routingRules(proxyNameByID: [UUID: String]) -> [RoutingRuleConfig] {
        var rules: [RoutingRuleConfig] = []
        if bypassCN { rules += Self.regionalBypassRules(countryCode: "CN") }
        if bypassJP { rules += Self.regionalBypassRules(countryCode: "JP") }
        rules += customRules.compactMap { $0.toFfiRule(proxyNameByID: proxyNameByID) }
        return rules
    }

    private static func regionalBypassRules(countryCode: String) -> [RoutingRuleConfig] {
        let tld = countryCode.lowercased()
        return [
            RoutingRuleConfig(kind: .domainSuffix, value: tld, action: .direct, targetProxy: nil),
            RoutingRuleConfig(kind: .geoIp, value: countryCode, action: .direct, targetProxy: nil),
        ]
    }
}

private extension StoredRoutingRule {
    func toFfiRule(proxyNameByID: [UUID: String]) -> RoutingRuleConfig? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return RoutingRuleConfig(
            kind: kind.ffiKind,
            value: trimmed,
            action: action.ffiAction,
            targetProxy: action == .proxy ? targetProxyID.flatMap { proxyNameByID[$0] } : nil
        )
    }
}

private extension StoredRuleKind {
    var ffiKind: RuleKind {
        switch self {
        case .domainExact: return .domainExact
        case .domainSuffix: return .domainSuffix
        case .ipCidr: return .ipCidr
        case .geoIp: return .geoIp
        }
    }
}

private extension StoredRuleAction {
    var ffiAction: RuleActionKind {
        switch self {
        case .direct: return .direct
        case .tailnet: return .tailnet
        case .proxy: return .proxy
        case .reject: return .reject
        }
    }
}

private func deviceTailscaleHostname() -> String {
    #if os(iOS)
    let raw = UIDevice.current.model.lowercased()
    let fallback = "ios"
    #elseif os(macOS)
    let raw = (Host.current().localizedName ?? "mac").lowercased()
    let fallback = "mac"
    #else
    let raw = "apple"
    let fallback = "apple"
    #endif
    let slug = raw
        .components(separatedBy: CharacterSet.alphanumerics.inverted)
        .filter { !$0.isEmpty }
        .joined(separator: "-")
    let suffix = slug.isEmpty ? fallback : String(slug.prefix(20))
    return "kaisen-\(suffix)"
}
