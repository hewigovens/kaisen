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
            if let id = tunnelManager.settings.selectedProxyProfileID,
               let proxy = tunnelManager.settings.proxyProfiles.first(where: { $0.id == id }) {
                Text("Proxy: \(proxy.displayName)")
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
