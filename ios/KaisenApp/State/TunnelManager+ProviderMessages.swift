import Foundation
import NetworkExtension

extension TunnelManager {
    func fetchTrafficDetails() async -> TrafficDetailsPayload {
        guard let data = await sendProviderMessage("traffic"),
              let details = try? JSONDecoder().decode(TrafficDetailsPayload.self, from: data)
        else { return .empty }
        return details
    }

    func fetchLogs() async -> [String] {
        if let data = await sendProviderMessage("logs"),
           let live = try? JSONDecoder().decode([String].self, from: data),
           !live.isEmpty
        {
            return live
        }
        if let url = KaisenConstants.sharedLogURL,
           let text = try? String(contentsOf: url, encoding: .utf8)
        {
            return text.split(separator: "\n").map(String.init)
        }
        return []
    }

    func clearLogs() async {
        _ = await sendProviderMessage("clear_logs")
        if let url = KaisenConstants.sharedLogURL {
            try? FileManager.default.removeItem(at: url)
        }
    }

    func requestStats() {
        guard let session = providerSession else { return }
        try? session.sendProviderMessage(Data("stats".utf8)) { [weak self] responseData in
            guard let responseData,
                  let decoded = try? JSONDecoder().decode(TunnelStatsPayload.self, from: responseData)
            else { return }
            Task { @MainActor [weak self] in
                self?.stats = decoded
            }
        }
    }

    /// Returns the provider's reply, or nil when the tunnel is down or the message cannot be sent.
    private func sendProviderMessage(_ command: String) async -> Data? {
        guard let session = providerSession, isConnectedOrConnecting else { return nil }
        return await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(Data(command.utf8)) { reply in
                    continuation.resume(returning: reply)
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
    }
}
