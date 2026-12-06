import Darwin
import Foundation
import Network
import NetworkExtension
#if os(iOS)
import UIKit
#endif
import os.log
import WidgetKit

private enum PacketTunnelError: LocalizedError {
    case missingTunnelFileDescriptor
    case engineStopped(String)

    var errorDescription: String? {
        switch self {
        case .missingTunnelFileDescriptor:
            return "Unable to resolve utun file descriptor"
        case .engineStopped(let reason):
            return reason
        }
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: KaisenConstants.tunnelBundleID, category: "PacketTunnel")
    private var engine: KaisenEngine?
    private var pathMonitor: NWPathMonitor?
    private var engineMonitorTimer: DispatchSourceTimer?
    private let monitorQueue = DispatchQueue(label: "dev.hewig.kaisen.pathmonitor")

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let protocolConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let settings: KaisenProfileSettings
        do {
            settings = try KaisenProfileSettings.fromProviderConfiguration(protocolConfig)
        } catch {
            recordFailure(error, stage: "Failed to load tunnel secrets", persistLogs: true)
            completionHandler(error)
            return
        }
        let networkSettings = buildNetworkSettings(settings: settings)

        setTunnelNetworkSettings(networkSettings) { [weak self] error in
            guard let self else { return }
            if let error {
                self.recordFailure(error, stage: "Failed to apply tunnel network settings")
                completionHandler(error)
                return
            }

            guard let tunFd = self.resolveTunnelFileDescriptor() else {
                let fdError = PacketTunnelError.missingTunnelFileDescriptor
                self.recordFailure(fdError, stage: "Failed to resolve tunnel fd")
                completionHandler(fdError)
                return
            }

            do {
                let kaisenConfig = self.buildKaisenConfig(from: settings)
                let engine = try KaisenEngine(config: kaisenConfig, protector: nil)
                try engine.start(tunFd: tunFd)
                self.engine = engine
                KaisenConstants.saveLastError(nil)
                self.startPathMonitor()
                self.startEngineMonitor()
                self.logger.info("KaisenEngine started on utun fd=\(tunFd)")
                completionHandler(nil)
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                    WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
                }
            } catch {
                self.recordFailure(error, stage: "Failed to start KaisenEngine", persistLogs: true)
                completionHandler(error)
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("Stopping KaisenEngine (reason=\(reason.rawValue))")
        persistLogsSnapshot(extraLine: "PacketTunnel stopped (reason=\(reason.rawValue))")
        engineMonitorTimer?.cancel()
        engineMonitorTimer = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        engine?.stop()
        engine = nil
        completionHandler()
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    override func wake() {
        super.wake()
        engine?.onNetworkChanged()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let completionHandler else { return }
        let cmd = String(data: messageData, encoding: .utf8)
        switch cmd {
        case "stats":
            guard let engine else {
                completionHandler(nil)
                return
            }
            let s = engine.stats()
            let payload = TunnelStatsPayload(
                bytesTx: s.bytesTx,
                bytesRx: s.bytesRx,
                activeTcpSessions: s.activeTcpSessions,
                totalTcpSessions: s.totalTcpSessions,
                dnsQueries: s.dnsQueries,
                tailnetLockCommand: engine.tailnetLockCommand()
            )
            completionHandler(try? JSONEncoder().encode(payload))
        case "traffic":
            guard let engine else {
                completionHandler(nil)
                return
            }
            let d = engine.trafficDetails()
            let payload = TrafficDetailsPayload(
                stats: TunnelStatsPayload(
                    bytesTx: d.stats.bytesTx,
                    bytesRx: d.stats.bytesRx,
                    activeTcpSessions: d.stats.activeTcpSessions,
                    totalTcpSessions: d.stats.totalTcpSessions,
                    dnsQueries: d.stats.dnsQueries
                ),
                activeConnections: d.activeConnections.map {
                    ConnectionEventPayload(
                        timestamp: $0.timestamp,
                        target: $0.target,
                        route: $0.route,
                        outbound: $0.outbound,
                        active: $0.active
                    )
                },
                recentConnections: d.recentConnections.map {
                    ConnectionEventPayload(
                        timestamp: $0.timestamp,
                        target: $0.target,
                        route: $0.route,
                        outbound: $0.outbound,
                        active: $0.active
                    )
                },
                recentDns: d.recentDns.map {
                    DnsQueryEventPayload(timestamp: $0.timestamp, domain: $0.domain)
                }
            )
            completionHandler(try? JSONEncoder().encode(payload))
        case "logs":
            let logs = getRecentLogs()
            completionHandler(try? JSONEncoder().encode(logs))
        case "clear_logs":
            clearRecentLogs()
            if let url = sharedLogURL() {
                try? FileManager.default.removeItem(at: url)
            }
            completionHandler(Data())
        default:
            completionHandler(nil)
        }
    }

    private func recordFailure(_ error: Error, stage: String, persistLogs: Bool = false) {
        let message = error.localizedDescription
        logger.error("\(stage): \(message)")
        if persistLogs {
            persistLogsSnapshot(extraLine: "\(stage): \(message)")
        }
        KaisenConstants.saveLastError(message)
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    private func sharedLogURL() -> URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: KaisenConstants.appGroupID)?
            .appendingPathComponent("kaisen.log")
    }

    private func persistLogsSnapshot(extraLine: String? = nil) {
        guard let url = sharedLogURL() else { return }
        var lines = getRecentLogs()
        if let extraLine {
            lines.append(extraLine)
        }
        let text = lines.joined(separator: "\n")
        try? text.write(to: url, atomically: true, encoding: .utf8)
    }

    private func buildNetworkSettings(settings: KaisenProfileSettings) -> NEPacketTunnelNetworkSettings {
        let tunnelSettings = NEPacketTunnelNetworkSettings(
            tunnelRemoteAddress: KaisenConstants.localDevPeerAddress
        )
        tunnelSettings.mtu = 1500

        let ipv4 = NEIPv4Settings(
            addresses: [KaisenConstants.tunnelIPv4Address, KaisenConstants.localDevTunnelAddress],
            subnetMasks: [KaisenConstants.tunnelIPv4SubnetMask, "255.255.255.0"]
        )
        ipv4.includedRoutes = [
            NEIPv4Route.default(),
            NEIPv4Route(destinationAddress: "10.7.0.0", subnetMask: "255.255.255.0"),
            NEIPv4Route(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0"),
        ]
        ipv4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0"),
        ]
        tunnelSettings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: ["fd00::1"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        tunnelSettings.ipv6Settings = ipv6

        let dns = NEDNSSettings(servers: [KaisenConstants.virtualDNSAddress])
        dns.matchDomains = [""]
        tunnelSettings.dnsSettings = dns

        return tunnelSettings
    }

    private func buildKaisenConfig(from settings: KaisenProfileSettings) -> KaisenConfig {
        let validProfiles = settings.proxyProfiles.filter {
            !$0.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        let nameByID = validProfiles.uniqueFfiNames()
        let ffiProfiles = validProfiles.map { $0.toFfiProfile(nameByID: nameByID) }

        let defaultProxyName = settings.activeProxyProfile.flatMap { nameByID[$0.id] }

        var rules: [RoutingRuleConfig] = []
        if settings.bypassCN {
            rules.append(RoutingRuleConfig(kind: .domainSuffix, value: "cn", action: .direct, targetProxy: nil))
            rules.append(RoutingRuleConfig(kind: .geoIp, value: "CN", action: .direct, targetProxy: nil))
        }
        if settings.bypassJP {
            rules.append(RoutingRuleConfig(kind: .domainSuffix, value: "jp", action: .direct, targetProxy: nil))
            rules.append(RoutingRuleConfig(kind: .geoIp, value: "JP", action: .direct, targetProxy: nil))
        }
        for rule in settings.customRules {
            let trimmed = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let kind: RuleKind
            switch rule.kind {
            case .domainExact: kind = .domainExact
            case .domainSuffix: kind = .domainSuffix
            case .ipCidr: kind = .ipCidr
            case .geoIp: kind = .geoIp
            }
            let action: RuleActionKind
            switch rule.action {
            case .direct: action = .direct
            case .tailnet: action = .tailnet
            case .proxy: action = .proxy
            case .reject: action = .reject
            }
            let targetProxy = (action == .proxy) ? rule.targetProxyID.flatMap { nameByID[$0] } : nil
            rules.append(RoutingRuleConfig(kind: kind, value: trimmed, action: action, targetProxy: targetProxy))
        }

        let forwards = settings.portForwards.map {
            PortForward(virtualPort: $0.virtualPort, localPort: $0.localPort)
        }

        let containerURL = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: KaisenConstants.appGroupID)
        let stateDir = containerURL?.path
        let geoipPath: String? = [
            containerURL?.appendingPathComponent("geoip.bin").path,
            Bundle.main.path(forResource: "geoip", ofType: "bin"),
        ].compactMap { $0 }.first { FileManager.default.fileExists(atPath: $0) }

        let authKey: String? = settings.nativeTailscale.enabled && !settings.nativeTailscale.authKey.isEmpty
            ? settings.nativeTailscale.authKey
            : nil
        let tailnetProxy: ProxyProfile? = settings.nativeTailscale.proxyProfileID
            .flatMap { id in validProfiles.first(where: { $0.id == id }) }
            .map { $0.toFfiProfile(nameByID: nameByID) }

        return KaisenConfig(
            localDevCidr: settings.localDevCidr,
            localDevPorts: [],
            portForwards: forwards,
            tailnetProxy: tailnetProxy,
            defaultProxy: nil,
            proxyProfiles: ffiProfiles,
            defaultProxyName: defaultProxyName,
            rules: rules,
            geoipDbPath: geoipPath,
            bypassDomains: settings.bypassDomains,
            tailscaleAuthKey: authKey,
            tailscaleHostname: Self.deviceTailscaleHostname(),
            stateDir: stateDir
        )
    }

    private static func deviceTailscaleHostname() -> String {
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

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        var isInitial = true
        monitor.pathUpdateHandler = { [weak self] _ in
            if isInitial {
                isInitial = false
                return
            }
            self?.engine?.onNetworkChanged()
        }
        monitor.start(queue: monitorQueue)
        pathMonitor = monitor
    }

    private func startEngineMonitor() {
        engineMonitorTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: monitorQueue)
        timer.schedule(deadline: .now() + 2, repeating: 2)
        timer.setEventHandler { [weak self] in
            guard let self, let engine = self.engine else { return }
            guard !engine.isRunning() else { return }
            self.engineMonitorTimer?.cancel()
            self.engineMonitorTimer = nil
            let reason = engine.lastError() ?? "Tunnel loop stopped unexpectedly"
            let err = PacketTunnelError.engineStopped(reason)
            self.recordFailure(err, stage: "KaisenEngine stopped unexpectedly", persistLogs: true)
            self.cancelTunnelWithError(err)
        }
        timer.resume()
        engineMonitorTimer = timer
    }

    /// Extract the underlying `utun` file descriptor from `NEPacketTunnelFlow`.
    private func resolveTunnelFileDescriptor() -> Int32? {
        if let fd = packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, fd >= 0 {
            return fd
        }

        // Fallback: scan open file descriptors using SYSPROTO_CONTROL (2) + UTUN_OPT_IFNAME (2).
        let sysprotoControl: Int32 = 2
        let utunOptIfname: Int32 = 2
        var ifname = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        for fd: Int32 in 0..<1024 {
            var len = socklen_t(ifname.count)
            let ret = getsockopt(fd, sysprotoControl, utunOptIfname, &ifname, &len)
            if ret == 0 {
                let name = String(cString: ifname)
                if name.hasPrefix("utun") {
                    return fd
                }
            }
        }
        return nil
    }
}
