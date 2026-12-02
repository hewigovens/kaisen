import SwiftUI

struct ContentView: View {
    @Bindable var manager: TunnelManager
    @State private var selectedTab: Int = 0

    var body: some View {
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
        .onChange(of: manager.settings) { _, _ in
            manager.saveSettings()
        }
    }
}
