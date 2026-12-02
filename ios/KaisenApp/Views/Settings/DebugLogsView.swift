import SwiftUI
import UIKit

struct DebugLogsView: View {
    let manager: TunnelManager
    @State private var logs: [String] = []
    @State private var copied = false

    var body: some View {
        Group {
            if logs.isEmpty {
                ContentUnavailableView(
                    "No Logs Yet",
                    systemImage: "doc.text.magnifyingglass",
                    description: Text("Connect the tunnel and try a request, then tap Refresh.")
                )
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 6) {
                            ForEach(Array(logs.enumerated()), id: \.offset) { idx, line in
                                Text(line)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(color(for: line))
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .id(idx)
                            }
                        }
                        .padding(12)
                    }
                    .onChange(of: logs.count) { _, count in
                        if count > 0 {
                            proxy.scrollTo(count - 1, anchor: .bottom)
                        }
                    }
                }
            }
        }
        .navigationTitle("Debug Logs")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    Task { await reload() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }

                Button {
                    UIPasteboard.general.string = logs.joined(separator: "\n")
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copied = false
                    }
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                }
                .disabled(logs.isEmpty)

                ShareLink(item: logs.joined(separator: "\n")) {
                    Image(systemName: "square.and.arrow.up")
                }
                .disabled(logs.isEmpty)

                Button(role: .destructive) {
                    Task {
                        await manager.clearLogs()
                        logs = []
                    }
                } label: {
                    Image(systemName: "trash")
                }
                .disabled(logs.isEmpty)
            }
        }
        .task {
            await reload()
        }
    }

    private func reload() async {
        logs = await manager.fetchLogs()
    }

    private func color(for line: String) -> Color {
        if line.contains("[ERR]") { return .red }
        if line.contains("[WRN]") { return .orange }
        return .primary
    }
}
