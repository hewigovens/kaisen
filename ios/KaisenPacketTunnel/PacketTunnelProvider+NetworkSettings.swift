import NetworkExtension

extension PacketTunnelProvider {
    func buildNetworkSettings() -> NEPacketTunnelNetworkSettings {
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
        // An empty match domain makes the virtual resolver the default for every query.
        dns.matchDomains = [""]
        tunnelSettings.dnsSettings = dns

        return tunnelSettings
    }
}
