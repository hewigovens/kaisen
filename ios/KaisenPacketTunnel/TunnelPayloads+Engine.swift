import Foundation

extension TunnelStatsPayload {
    init(_ stats: TunnelStats, tailnetLockCommand: String? = nil) {
        self.init(
            bytesTx: stats.bytesTx,
            bytesRx: stats.bytesRx,
            activeTcpSessions: stats.activeTcpSessions,
            totalTcpSessions: stats.totalTcpSessions,
            dnsQueries: stats.dnsQueries,
            tailnetLockCommand: tailnetLockCommand
        )
    }
}

extension ConnectionEventPayload {
    init(_ event: ConnectionEvent) {
        self.init(
            timestamp: event.timestamp,
            target: event.target,
            route: event.route,
            outbound: event.outbound,
            active: event.active
        )
    }
}

extension DnsQueryEventPayload {
    init(_ event: DnsQueryEvent) {
        self.init(timestamp: event.timestamp, domain: event.domain)
    }
}

extension TrafficDetailsPayload {
    init(_ details: TrafficDetails) {
        self.init(
            stats: TunnelStatsPayload(details.stats),
            activeConnections: details.activeConnections.map(ConnectionEventPayload.init),
            recentConnections: details.recentConnections.map(ConnectionEventPayload.init),
            recentDns: details.recentDns.map(DnsQueryEventPayload.init)
        )
    }
}
