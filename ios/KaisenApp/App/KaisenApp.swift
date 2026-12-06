import NetworkExtension
import SwiftUI

@main
struct KaisenApp: App {
    @State private var tunnelManager = TunnelManager()
    #if os(macOS)
    @State private var selectedSection: MacSidebarItem? = .tunnel
    @Environment(\.openWindow) private var openWindow
    #endif

    var body: some Scene {
        #if os(macOS)
        Window("Kaisen 回線", id: "main") {
            ContentView(manager: tunnelManager, selection: $selectedSection)
        }
        .defaultSize(width: 780, height: 560)
        .windowToolbarStyle(.unified)
        .commands {
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") {
                    selectedSection = .proxy
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
                .keyboardShortcut(",", modifiers: .command)
            }
        }

        MenuBarExtra {
            Text("Kaisen 回線 — \(tunnelManager.statusLabel)")
            if !tunnelManager.settings.proxyProfiles.isEmpty {
                Menu("HTTP Proxy: \(tunnelManager.settings.proxySummaryText)") {
                    Button {
                        Task { await tunnelManager.selectProxyProfile(nil) }
                    } label: {
                        if tunnelManager.settings.selectedProxyProfileID == nil {
                            Label("Off (Direct)", systemImage: "checkmark")
                        } else {
                            Text("Off (Direct)")
                        }
                    }
                    Divider()
                    ForEach(tunnelManager.settings.proxyProfiles) { proxy in
                        Button {
                            Task { await tunnelManager.selectProxyProfile(proxy.id) }
                        } label: {
                            let label = "\(proxy.displayName) (\(proxy.protocolKind.shortLabel))"
                            if tunnelManager.settings.selectedProxyProfileID == proxy.id {
                                Label(label, systemImage: "checkmark")
                            } else {
                                Text(label)
                            }
                        }
                    }
                }
            }
            Divider()
            Button(tunnelManager.isConnectedOrConnecting ? "Disconnect" : "Connect") {
                Task {
                    if tunnelManager.isConnectedOrConnecting {
                        await tunnelManager.disconnect()
                    } else {
                        await tunnelManager.connect()
                    }
                }
            }
            Divider()
            Button("Open Kaisen") {
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            }
            Button("Quit") {
                Task {
                    if !tunnelManager.settings.connectOnDemand {
                        await tunnelManager.disconnect()
                    }
                    NSApp.terminate(nil)
                }
            }
            .keyboardShortcut("q")
        } label: {
            Image("MenuBarIcon")
                .renderingMode(.template)
        }
        #else
        WindowGroup {
            ContentView(manager: tunnelManager)
        }
        #endif
    }
}
