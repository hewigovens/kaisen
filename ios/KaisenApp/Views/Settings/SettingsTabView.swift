import SwiftUI

struct SettingsTabView: View {
    let manager: TunnelManager
    @Binding var settings: KaisenProfileSettings

    var body: some View {
        NavigationStack {
            List {
                Section("Connection") {
                    NavigationLink {
                        OnDemandSettingsView(
                            settings: $settings,
                            isSystemOnDemandEnabled: manager.systemOnDemandEnabled
                        )
                    } label: {
                        SettingsRowLabel(
                            icon: "bolt.shield",
                            color: .mint,
                            title: "On Demand",
                            value: manager.onDemandDisplaySummary
                        )
                    }

                    NavigationLink {
                        CloudSyncSettingsView(manager: manager)
                    } label: {
                        SettingsRowLabel(
                            icon: "icloud",
                            color: .cyan,
                            title: "iCloud Sync",
                            value: manager.iCloudSyncEnabled ? "On" : "Off"
                        )
                    }
                }

                Section("Tailnet") {
                    NavigationLink {
                        TailscaleSettingsView(
                            config: $settings.nativeTailscale,
                            proxyProfiles: settings.proxyProfiles
                        )
                    } label: {
                        SettingsRowLabel(
                            icon: "point.3.connected.trianglepath.dotted",
                            color: .indigo,
                            title: "Tailscale",
                            value: settings.nativeTailscale.summaryText
                        )
                    }
                }

                Section("Proxy") {
                    NavigationLink {
                        ProxyProfilesListView(manager: manager)
                    } label: {
                        SettingsRowLabel(
                            icon: "globe",
                            color: .blue,
                            title: "HTTP Proxy",
                            value: settings.proxySummaryText
                        )
                    }
                }

                Section("Routing") {
                    NavigationLink {
                        RoutingRulesView(settings: $settings)
                    } label: {
                        SettingsRowLabel(
                            icon: "list.bullet.rectangle",
                            color: .teal,
                            title: "Routing Rules",
                            value: settings.routingSummaryText
                        )
                    }

                    NavigationLink {
                        BypassDomainsView(domains: $settings.bypassDomains)
                    } label: {
                        SettingsRowLabel(
                            icon: "arrow.triangle.branch",
                            color: .green,
                            title: "Bypass Domains",
                            value: "\(settings.bypassDomains.count)"
                        )
                    }
                }

                Section("Diagnostics") {
                    NavigationLink {
                        DebugLogsView(manager: manager)
                    } label: {
                        SettingsRowLabel(
                            icon: "terminal",
                            color: .gray,
                            title: "Debug Logs",
                            value: ""
                        )
                    }
                }

                if settings.developerMode {
                    Section("Developer") {
                        NavigationLink {
                            LocalhostSettingsView(settings: $settings)
                        } label: {
                            SettingsRowLabel(
                                icon: "hammer.fill",
                                color: .orange,
                                title: "Localhost",
                                value: settings.localhostCidr
                            )
                        }
                    }
                }

                Section("About") {
                    LabeledContent("Version", value: appVersion)
                        .contextMenu { Toggle("Developer Mode", isOn: $settings.developerMode) }
                    LabeledContent("Virtual DNS", value: KaisenConstants.virtualDNSAddress)
                }
            }
            .kaisenGroupedListStyle()
            .navigationTitle("Settings")
        }
    }

    private var appVersion: String {
        let short = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1.0"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"
        return "\(short) (\(build))"
    }
}

struct SettingsRowLabel: View {
    let icon: String
    let color: Color
    let title: String
    let value: String

    #if os(macOS)
    private let badgeSize: CGFloat = 20
    private let cornerRadius: CGFloat = 5
    private let iconSize: CGFloat = 11
    private let spacing: CGFloat = 8
    #else
    private let badgeSize: CGFloat = 29
    private let cornerRadius: CGFloat = 7
    private let iconSize: CGFloat = 14
    private let spacing: CGFloat = 12
    #endif

    var body: some View {
        HStack(spacing: spacing) {
            ZStack {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(color)
                    .frame(width: badgeSize, height: badgeSize)
                Image(systemName: icon)
                    .font(.system(size: iconSize, weight: .semibold))
                    .foregroundStyle(.white)
            }
            Text(title)
            Spacer()
            Text(value)
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}
