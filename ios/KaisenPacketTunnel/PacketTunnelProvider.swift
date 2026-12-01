import Darwin
import Foundation
import Network
import NetworkExtension
import os.log

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: KaisenConstants.tunnelBundleID, category: "PacketTunnel")
    private var engine: KaisenEngine?
    private var pathMonitor: NWPathMonitor?
    private let monitorQueue = DispatchQueue(label: "dev.hewig.kaisen.pathmonitor")

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let protocolConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let settings = KaisenProfileSettings.fromProviderConfiguration(protocolConfig)
        let networkSettings = buildNetworkSettings(settings: settings)

        setTunnelNetworkSettings(networkSettings) { [weak self] error in
            guard let self else { return }
            if let error {
                self.logger.error("Failed to apply tunnel network settings: \(error.localizedDescription)")
                completionHandler(error)
                return
            }

            guard let tunFd = self.resolveTunnelFileDescriptor() else {
                let fdError = NSError(
                    domain: KaisenConstants.tunnelBundleID,
                    code: -1,
                    userInfo: [NSLocalizedDescriptionKey: "Unable to resolve utun file descriptor"]
                )
                self.logger.error("Unable to resolve utun file descriptor")
                completionHandler(fdError)
                return
            }

            do {
                let kaisenConfig = self.buildKaisenConfig(from: settings)
                let engine = try KaisenEngine(config: kaisenConfig, protector: nil)
                try engine.start(tunFd: tunFd)
                self.engine = engine
                self.startPathMonitor()
                self.logger.info("KaisenEngine started on utun fd=\(tunFd)")
                completionHandler(nil)
            } catch {
                self.logger.error("Failed to start KaisenEngine: \(error.localizedDescription)")
                completionHandler(error)
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("Stopping KaisenEngine (reason=\(reason.rawValue))")
        pathMonitor?.cancel()
        pathMonitor = nil
        engine?.stop()
        engine = nil
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let completionHandler else { return }
        if String(data: messageData, encoding: .utf8) == "stats", let engine {
            let s = engine.stats()
            let payload = TunnelStatsPayload(
                bytesTx: s.bytesTx,
                bytesRx: s.bytesRx,
                activeTcpSessions: s.activeTcpSessions,
                totalTcpSessions: s.totalTcpSessions,
                dnsQueries: s.dnsQueries
            )
            completionHandler(try? JSONEncoder().encode(payload))
        } else {
            completionHandler(nil)
        }
    }

    private func buildNetworkSettings(settings: KaisenProfileSettings) -> NEPacketTunnelNetworkSettings {
        let tunnelSettings = NEPacketTunnelNetworkSettings(
            tunnelRemoteAddress: KaisenConstants.localDevPeerAddress
        )
        tunnelSettings.mtu = 1500

        let ipv4 = NEIPv4Settings(
            addresses: [KaisenConstants.tunnelIPv4Address],
            subnetMasks: [KaisenConstants.tunnelIPv4SubnetMask]
        )
        ipv4.includedRoutes = [
            NEIPv4Route.default(),
            NEIPv4Route(destinationAddress: "10.7.0.0", subnetMask: "255.255.255.0"),
            NEIPv4Route(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0"),
        ]
        tunnelSettings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: [KaisenConstants.virtualDNSAddress])
        dns.matchDomains = [""]
        tunnelSettings.dnsSettings = dns

        return tunnelSettings
    }

    private func buildKaisenConfig(from settings: KaisenProfileSettings) -> KaisenConfig {
        let defaultProxy: ProxyProfile? = settings.activeProxyProfile.map { profile in
            ProxyProfile(
                name: profile.displayName,
                host: profile.host,
                port: profile.port,
                sni: profile.sni.isEmpty ? nil : profile.sni,
                username: profile.username.isEmpty ? nil : profile.username,
                password: profile.password.isEmpty ? nil : profile.password
            )
        }

        let forwards = settings.portForwards.map {
            PortForward(virtualPort: $0.virtualPort, localPort: $0.localPort)
        }

        let stateDir = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: KaisenConstants.appGroupID)?
            .path

        let authKey: String? = settings.nativeTailscale.enabled && !settings.nativeTailscale.authKey.isEmpty
            ? settings.nativeTailscale.authKey
            : nil

        return KaisenConfig(
            localDevCidr: settings.localDevCidr,
            localDevPorts: [],
            portForwards: forwards,
            tailnetProxy: nil,
            defaultProxy: defaultProxy,
            bypassDomains: settings.bypassDomains,
            tailscaleAuthKey: authKey,
            stateDir: stateDir
        )
    }

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in
            self?.engine?.onNetworkChanged()
        }
        monitor.start(queue: monitorQueue)
        pathMonitor = monitor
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
