import SwiftUI

struct SettingsTabView: View {
    let manager: TunnelManager
    @Binding var settings: KaisenProfileSettings

    var body: some View {
        NavigationStack {
            List {
                Section("Connection") {
                    NavigationLink {
                        OnDemandSettingsView(settings: $settings)
                    } label: {
                        SettingsRowLabel(
                            icon: "bolt.shield",
                            color: .mint,
                            title: "On Demand",
                            value: settings.onDemandSummaryText
                        )
                    }
                }

                Section("Tailnet") {
                    NavigationLink {
                        TailscaleSettingsView(config: $settings.nativeTailscale)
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
                        ProxyProfilesListView(
                            profiles: $settings.proxyProfiles,
                            selectedProfileID: $settings.selectedProxyProfileID
                        )
                    } label: {
                        SettingsRowLabel(
                            icon: "globe",
                            color: .blue,
                            title: "HTTP/2 Proxy",
                            value: settings.proxySummaryText
                        )
                    }
                }

                Section("Development") {
                    NavigationLink {
                        LocalhostSettingsView(settings: $settings)
                    } label: {
                        SettingsRowLabel(
                            icon: "hammer.fill",
                            color: .orange,
                            title: "Localhost",
                            value: settings.localDevCidr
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

                Section("About") {
                    LabeledContent("Version", value: appVersion)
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

    var body: some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(color)
                    .frame(width: 29, height: 29)
                Image(systemName: icon)
                    .font(.system(size: 14, weight: .semibold))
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
