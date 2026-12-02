import Foundation

struct TunnelStatsPayload: Codable, Equatable {
    var bytesTx: UInt64
    var bytesRx: UInt64
    var activeTcpSessions: UInt64
    var totalTcpSessions: UInt64
    var dnsQueries: UInt64
    var tailnetLockCommand: String? = nil

    static let zero = TunnelStatsPayload(
        bytesTx: 0,
        bytesRx: 0,
        activeTcpSessions: 0,
        totalTcpSessions: 0,
        dnsQueries: 0,
        tailnetLockCommand: nil
    )
}

struct ConnectionEventPayload: Codable, Equatable, Identifiable {
    var id: String { "\(timestamp)-\(target)-\(outbound)-\(active)" }
    var timestamp: UInt64
    var target: String
    var route: String
    var outbound: String
    var active: Bool
}

struct DnsQueryEventPayload: Codable, Equatable, Identifiable {
    var id: String { "\(timestamp)-\(domain)" }
    var timestamp: UInt64
    var domain: String
}

struct TrafficDetailsPayload: Codable, Equatable {
    var stats: TunnelStatsPayload
    var activeConnections: [ConnectionEventPayload]
    var recentConnections: [ConnectionEventPayload]
    var recentDns: [DnsQueryEventPayload]

    static let empty = TrafficDetailsPayload(
        stats: .zero,
        activeConnections: [],
        recentConnections: [],
        recentDns: []
    )
}
