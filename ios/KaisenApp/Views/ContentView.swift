import NetworkExtension
import SwiftUI

#if os(macOS)
enum MacSidebarItem: Hashable {
    case tunnel
    case onDemand
    case cloudSync
    case proxy
    case rules
    case tailscale
    case localhost
    case bypassDomains
    case traffic
    case logs
}
#endif

struct ContentView: View {
    @Bindable var manager: TunnelManager
    #if os(macOS)
    @Binding var selection: MacSidebarItem?
    #else
    @State private var selectedTab: Int = 0
    #endif

    var body: some View {
        Group {
            #if os(macOS)
            NavigationSplitView {
                sidebar
            } detail: {
                detailColumn
            }
            .toggleStyle(.switch)
            .background(MacWindowPolishView())
            #else
            TabView(selection: $selectedTab) {
                TunnelDashboardView(manager: manager)
                    .tabItem {
                        Label("Tunnel", systemImage: "network.badge.shield.half.filled")
                    }
                    .tag(0)

                SettingsTabView(manager: manager, settings: $manager.settings)
                    .tabItem {
                        Label("Settings", systemImage: "gear")
                    }
                    .tag(1)
            }
            #endif
        }
        .onChange(of: manager.settings) { _, _ in
            manager.saveSettings()
        }
        .onChange(of: manager.settings.connectOnDemand) { _, _ in
            Task { await manager.syncOnDemandPreferences() }
        }
        .onChange(of: manager.settings.trustedSSIDs) { _, _ in
            Task { await manager.syncOnDemandPreferences() }
        }
    }

    #if os(macOS)
    private var sidebar: some View {
        List(selection: $selection) {
            Section("Overview") {
                HStack(spacing: 8) {
                    sidebarIcon("network.badge.shield.half.filled", color: .blue)
                    Text("Tunnel")
                    Spacer()
                    Circle()
                        .fill(statusColor)
                        .frame(width: 8, height: 8)
                }
                .tag(MacSidebarItem.tunnel)

                sidebarRow("On Demand", icon: "bolt.shield", color: .mint)
                    .tag(MacSidebarItem.onDemand)
                sidebarRow("iCloud Sync", icon: "icloud", color: .cyan)
                    .tag(MacSidebarItem.cloudSync)
            }

            Section("Routing") {
                sidebarRow("HTTP Proxy", icon: "globe", color: .blue)
                    .tag(MacSidebarItem.proxy)
                sidebarRow("Routing Rules", icon: "list.bullet.rectangle", color: .teal)
                    .tag(MacSidebarItem.rules)
                sidebarRow("Tailscale", icon: "point.3.connected.trianglepath.dotted", color: .indigo)
                    .tag(MacSidebarItem.tailscale)
                sidebarRow("Bypass Domains", icon: "arrow.triangle.branch", color: .green)
                    .tag(MacSidebarItem.bypassDomains)
            }

            Section("Diagnostics") {
                sidebarRow("Traffic Details", icon: "waveform.path.ecg", color: .purple)
                    .tag(MacSidebarItem.traffic)
                sidebarRow("Debug Logs", icon: "terminal", color: .gray)
                    .tag(MacSidebarItem.logs)
            }

            if manager.settings.developerMode {
                Section("Developer") {
                    sidebarRow("Localhost", icon: "hammer.fill", color: .orange)
                        .tag(MacSidebarItem.localhost)
                }
            }
        }
        .listStyle(.sidebar)
        .navigationSplitViewColumnWidth(min: 190, ideal: 215, max: 260)
        .toolbar(removing: .sidebarToggle)
        .safeAreaInset(edge: .bottom) {
            HStack {
                Text("Kaisen 回線")
                    .font(.caption.weight(.medium))
                Spacer()
                Text(appVersion)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .contentShape(Rectangle())
            .contextMenu {
                // The window's switch toggle style leaves a menu item disabled.
                Toggle("Developer Mode", isOn: $manager.settings.developerMode)
                    .toggleStyle(.automatic)
            }
        }
        .onChange(of: manager.settings.developerMode) { _, enabled in
            if !enabled, selection == .localhost {
                selection = .tunnel
            }
        }
    }

    private var detailColumn: some View {
        VStack(spacing: 0) {
            detailView
        }
        .frame(minWidth: 500, minHeight: 420)
        .toolbar {
            // Keep a non-empty NSToolbar on every tab so macOS uses the same unified
            // titlebar height and title font size, without drawing a Liquid Glass pill.
            if #available(macOS 26.0, *) {
                ToolbarItem(placement: .automatic) {
                    Color.clear
                        .frame(width: 1, height: 1)
                        .accessibilityHidden(true)
                }
                .sharedBackgroundVisibility(.hidden)
            } else {
                ToolbarItem(placement: .automatic) {
                    Color.clear
                        .frame(width: 1, height: 1)
                        .accessibilityHidden(true)
                }
            }
        }
    }

    private func sidebarIcon(_ systemName: String, color: Color) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: 5, style: .continuous)
                .fill(color)
                .frame(width: 20, height: 20)
            Image(systemName: systemName)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.white)
        }
    }

    private func sidebarRow(_ title: String, icon: String, color: Color) -> some View {
        HStack(spacing: 8) {
            sidebarIcon(icon, color: color)
            Text(title)
        }
    }

    @ViewBuilder
    private var detailView: some View {
        switch selection ?? .tunnel {
        case .tunnel:
            TunnelDashboardView(manager: manager)
        case .onDemand:
            OnDemandSettingsView(
                settings: $manager.settings,
                isSystemOnDemandEnabled: manager.systemOnDemandEnabled
            )
        case .cloudSync:
            CloudSyncSettingsView(manager: manager)
        case .proxy:
            ProxyProfilesListView(manager: manager)
        case .rules:
            RoutingRulesView(settings: $manager.settings)
        case .tailscale:
            TailscaleSettingsView(
                config: $manager.settings.nativeTailscale,
                proxyProfiles: manager.settings.proxyProfiles
            )
        case .localhost:
            LocalhostSettingsView(settings: $manager.settings)
        case .bypassDomains:
            BypassDomainsView(domains: $manager.settings.bypassDomains)
        case .traffic:
            TrafficDetailsView(manager: manager, initialTab: .active)
        case .logs:
            DebugLogsView(manager: manager)
        }
    }

    private var statusColor: Color {
        switch manager.status {
        case .connected: return .green
        case .connecting, .reasserting: return .orange
        default: return .secondary
        }
    }

    private var appVersion: String {
        let short = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1.0"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"
        return "\(short) (\(build))"
    }
    #endif
}
