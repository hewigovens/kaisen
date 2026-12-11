import SwiftUI

enum TrafficDetailsTab: String, CaseIterable, Identifiable {
    case active = "Active"
    case recent = "Recent"
    case dns = "DNS"

    var id: String { rawValue }
}

struct TrafficDetailsView: View {
    let manager: TunnelManager
    @State private var selectedTab: TrafficDetailsTab
    @State private var details: TrafficDetailsPayload = .empty

    init(manager: TunnelManager, initialTab: TrafficDetailsTab = .active) {
        self.manager = manager
        _selectedTab = State(initialValue: initialTab)
    }

    var body: some View {
        Group {
            #if os(macOS)
            Form {
                tabContent
            }
            .formStyle(.grouped)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    tabPicker
                        .frame(maxWidth: 320)
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task { await reload() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                }
            }
            #else
            VStack(spacing: 0) {
                tabPicker
                    .padding(.horizontal)
                    .padding(.vertical, 8)

                List {
                    tabContent
                }
                .kaisenGroupedListStyle()
            }
            .kaisenInlineTitle()
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task { await reload() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                }
            }
            #endif
        }
        .navigationTitle("Traffic Details")
        .task {
            while !Task.isCancelled {
                await reload()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private var tabPicker: some View {
        Picker("", selection: $selectedTab) {
            ForEach(TrafficDetailsTab.allCases) { tab in
                Text(tabTitle(tab)).tag(tab)
            }
        }
        .labelsHidden()
        .pickerStyle(.segmented)
    }

    @ViewBuilder
    private var tabContent: some View {
        switch selectedTab {
        case .active:
            if details.activeConnections.isEmpty {
                Text("No active TCP connections")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(details.activeConnections) { conn in
                    connectionRow(conn)
                }
            }
        case .recent:
            if details.recentConnections.isEmpty {
                Text("No recent TCP connections")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(details.recentConnections) { conn in
                    connectionRow(conn)
                }
            }
        case .dns:
            if details.recentDns.isEmpty {
                Text("No recent DNS queries")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(details.recentDns) { query in
                    HStack {
                        Text(query.domain)
                            .font(.system(.subheadline, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        Text(formatTime(query.timestamp))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func reload() async {
        details = await manager.fetchTrafficDetails()
    }

    private func tabTitle(_ tab: TrafficDetailsTab) -> String {
        switch tab {
        case .active: return "Active (\(details.activeConnections.count))"
        case .recent: return "Recent (\(details.recentConnections.count))"
        case .dns: return "DNS (\(details.recentDns.count))"
        }
    }

    private func connectionRow(_ conn: ConnectionEventPayload) -> some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(conn.target)
                    .font(.system(.subheadline, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text("\(conn.outbound) · \(formatTime(conn.timestamp))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Text(conn.route)
                .font(.caption.weight(.medium))
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(routeColor(conn.route).opacity(0.15))
                .foregroundStyle(routeColor(conn.route))
                .clipShape(Capsule())
        }
    }

    private func routeColor(_ route: String) -> Color {
        switch route {
        case "Proxy": return .blue
        case "Direct": return .green
        case "Tailnet": return .indigo
        case "Localhost": return .orange
        case "Reject": return .red
        default: return .secondary
        }
    }

    private func formatTime(_ unix: UInt64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(unix))
        return Self.timeFormatter.string(from: date)
    }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()
}
