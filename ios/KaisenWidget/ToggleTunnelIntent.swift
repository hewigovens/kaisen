import AppIntents
import NetworkExtension
import WidgetKit

struct ToggleTunnelIntent: AppIntent {
    static var title: LocalizedStringResource = "Toggle Kaisen Tunnel"
    static var description = IntentDescription("Connect or disconnect the Kaisen VPN tunnel.")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult {
        do {
            guard let mgr = try await TunnelControl.loadManager() else {
                throw TunnelControlError.notConfigured
            }

            let connecting = !mgr.connection.status.isActive
            if connecting {
                let settings = KaisenProfileSettings.load()
                try await TunnelControl.start(manager: mgr, settings: settings, updateProtocol: false)
            } else {
                try await TunnelControl.stop(manager: mgr)
            }
            await waitForStatusToSettle(mgr, connecting: connecting)

            WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
            return .result()
        } catch {
            KaisenConstants.saveLastError(error.localizedDescription)
            WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
            throw error
        }
    }

    /// Waits briefly for NEVPNStatus to settle so WidgetKit's post-intent reload renders the
    /// final state instead of getting stuck on "Connecting"/"Disconnecting".
    private func waitForStatusToSettle(_ manager: NETunnelProviderManager, connecting: Bool) async {
        // A start still reports .disconnected until .connecting begins, so .disconnected only
        // means the start failed once .connecting has been seen.
        var sawConnecting = false
        for _ in 0..<30 {
            try? await Task.sleep(nanoseconds: 150_000_000)
            let current = manager.connection.status
            if connecting {
                if current == .connected {
                    break
                }
                if current == .connecting || current == .reasserting {
                    sawConnecting = true
                } else if sawConnecting && current == .disconnected {
                    break
                }
            } else if current == .disconnected {
                break
            }
        }
    }
}
