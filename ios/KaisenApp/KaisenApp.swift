import SwiftUI

@main
struct KaisenApp: App {
    @State private var tunnelManager = TunnelManager()

    var body: some Scene {
        WindowGroup {
            ContentView(manager: tunnelManager)
        }
    }
}
