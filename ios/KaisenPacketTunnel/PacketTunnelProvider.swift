import Darwin
import Foundation
import Network
import NetworkExtension
import os.log
import WidgetKit

private enum PacketTunnelError: LocalizedError {
    case missingTunnelFileDescriptor
    case engineStopped(String)

    var errorDescription: String? {
        switch self {
        case .missingTunnelFileDescriptor:
            return "Unable to resolve utun file descriptor"
        case .engineStopped(let reason):
            return reason
        }
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: KaisenConstants.tunnelBundleID, category: "PacketTunnel")
    private var engine: KaisenEngine?
    private var pathMonitor: NWPathMonitor?
    private var engineMonitorTimer: DispatchSourceTimer?
    private let monitorQueue = DispatchQueue(label: "dev.hewig.kaisen.pathmonitor")

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let protocolConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let settings: KaisenProfileSettings
        do {
            settings = try KaisenProfileSettings.fromProviderConfiguration(protocolConfig)
        } catch {
            recordFailure(error, stage: "Failed to load tunnel secrets", persistLogs: true)
            completionHandler(error)
            return
        }

        setTunnelNetworkSettings(buildNetworkSettings(localhost: settings.localhostEnabled)) { [weak self] error in
            guard let self else { return }
            if let error {
                self.recordFailure(error, stage: "Failed to apply tunnel network settings")
                completionHandler(error)
                return
            }

            guard let tunFd = self.resolveTunnelFileDescriptor() else {
                let fdError = PacketTunnelError.missingTunnelFileDescriptor
                self.recordFailure(fdError, stage: "Failed to resolve tunnel fd")
                completionHandler(fdError)
                return
            }

            do {
                let engine = try KaisenEngine(config: settings.toEngineConfig(), protector: nil)
                try engine.start(tunFd: tunFd)
                self.engine = engine
                KaisenConstants.saveLastError(nil)
                self.startPathMonitor()
                self.startEngineMonitor()
                self.logger.info("KaisenEngine started on utun fd=\(tunFd)")
                completionHandler(nil)
                // NEVPNStatus only becomes .connected once the completion handler has run, so the
                // widget must be reloaded after it.
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                    WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
                }
            } catch {
                self.recordFailure(error, stage: "Failed to start KaisenEngine", persistLogs: true)
                completionHandler(error)
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("Stopping KaisenEngine (reason=\(reason.rawValue))")
        persistLogsSnapshot(extraLine: "PacketTunnel stopped (reason=\(reason.rawValue))")
        engineMonitorTimer?.cancel()
        engineMonitorTimer = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        engine?.stop()
        engine = nil
        completionHandler()
        // Likewise, .disconnected is only reported once the completion handler has run.
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    override func wake() {
        super.wake()
        engine?.onNetworkChanged()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let completionHandler else { return }
        switch String(data: messageData, encoding: .utf8) {
        case "stats":
            guard let engine else {
                completionHandler(nil)
                return
            }
            let payload = TunnelStatsPayload(
                engine.stats(),
                tailnetLockCommand: engine.tailnetLockCommand()
            )
            completionHandler(try? JSONEncoder().encode(payload))
        case "traffic":
            guard let engine else {
                completionHandler(nil)
                return
            }
            let payload = TrafficDetailsPayload(engine.trafficDetails())
            completionHandler(try? JSONEncoder().encode(payload))
        case "logs":
            completionHandler(try? JSONEncoder().encode(getRecentLogs()))
        case "clear_logs":
            clearRecentLogs()
            if let url = KaisenConstants.sharedLogURL {
                try? FileManager.default.removeItem(at: url)
            }
            completionHandler(Data())
        default:
            completionHandler(nil)
        }
    }

    private func recordFailure(_ error: Error, stage: String, persistLogs: Bool = false) {
        let message = error.localizedDescription
        logger.error("\(stage): \(message)")
        if persistLogs {
            persistLogsSnapshot(extraLine: "\(stage): \(message)")
        }
        KaisenConstants.saveLastError(message)
        WidgetCenter.shared.reloadTimelines(ofKind: KaisenConstants.widgetKind)
    }

    private func persistLogsSnapshot(extraLine: String? = nil) {
        guard let url = KaisenConstants.sharedLogURL else { return }
        var lines = getRecentLogs()
        if let extraLine {
            lines.append(extraLine)
        }
        let text = lines.joined(separator: "\n")
        try? text.write(to: url, atomically: true, encoding: .utf8)
    }

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        // NWPathMonitor reports the current path as soon as it starts; that is not a change.
        var isInitial = true
        monitor.pathUpdateHandler = { [weak self] _ in
            if isInitial {
                isInitial = false
                return
            }
            self?.engine?.onNetworkChanged()
        }
        monitor.start(queue: monitorQueue)
        pathMonitor = monitor
    }

    private func startEngineMonitor() {
        engineMonitorTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: monitorQueue)
        timer.schedule(deadline: .now() + 2, repeating: 2)
        timer.setEventHandler { [weak self] in
            guard let self, let engine = self.engine else { return }
            guard !engine.isRunning() else { return }
            self.engineMonitorTimer?.cancel()
            self.engineMonitorTimer = nil
            let reason = engine.lastError() ?? "Tunnel loop stopped unexpectedly"
            let err = PacketTunnelError.engineStopped(reason)
            self.recordFailure(err, stage: "KaisenEngine stopped unexpectedly", persistLogs: true)
            self.cancelTunnelWithError(err)
        }
        timer.resume()
        engineMonitorTimer = timer
    }

    /// NetworkExtension has no public accessor for the utun fd the engine drives: try the private
    /// `socket.fileDescriptor` KVC path, then probe open descriptors for a utun control socket.
    private func resolveTunnelFileDescriptor() -> Int32? {
        if let fd = packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, fd >= 0 {
            return fd
        }

        let sysprotoControl: Int32 = 2
        let utunOptIfname: Int32 = 2
        var ifname = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        for fd: Int32 in 0..<1024 {
            var len = socklen_t(ifname.count)
            let ret = getsockopt(fd, sysprotoControl, utunOptIfname, &ifname, &len)
            if ret == 0 {
                let name = String(cString: ifname)
                if name.hasPrefix("utun") {
                    return fd
                }
            }
        }
        return nil
    }
}
