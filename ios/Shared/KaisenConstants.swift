import Foundation

enum KaisenConstants {
    #if os(macOS)
    static let appGroupID = "V28VJH6B6S.group.dev.hewig.kaisen"
    #else
    static let appGroupID = "group.dev.hewig.kaisen"
    #endif
    static let appBundleID = "dev.hewig.kaisen"
    static let tunnelBundleID = "dev.hewig.kaisen.tunnel"
    static let widgetKind = "dev.hewig.kaisen.widget"
    static let settingsKey = "kaisen.profile.settings.v2"
    static let lastErrorKey = "kaisen.tunnel.lastError"
    static let virtualDNSAddress = "198.18.0.2"
    static let tunnelIPv4Address = "198.18.0.1"
    static let tunnelIPv4SubnetMask = "255.254.0.0"
    static let localDevTunnelAddress = "10.7.0.2"
    static let localDevPeerAddress = "10.7.0.1"
}
