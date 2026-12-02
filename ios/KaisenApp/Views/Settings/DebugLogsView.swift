import SwiftUI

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
                        VStack(alignment: .leading, spacing: 0) {
                            Text(attributedLogs)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            Color.clear
                                .frame(height: 1)
                                .id("bottom")
                        }
                        .padding(12)
                    }
                    .onChange(of: logs.count) { _, count in
                        if count > 0 {
                            proxy.scrollTo("bottom", anchor: .bottom)
                        }
                    }
                }
            }
        }
        .navigationTitle("Debug Logs")
        .kaisenInlineTitle()
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    Task { await reload() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
            }

            ToolbarItem(placement: .primaryAction) {
                Button {
                    PlatformPasteboard.copy(logs.joined(separator: "\n"))
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copied = false
                    }
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                }
                .disabled(logs.isEmpty)
            }

            ToolbarItem(placement: .primaryAction) {
                ShareLink(item: logs.joined(separator: "\n")) {
                    Image(systemName: "square.and.arrow.up")
                }
                .disabled(logs.isEmpty)
            }

            ToolbarItem(placement: .primaryAction) {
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

    private var attributedLogs: AttributedString {
        var combined = AttributedString()
        for (idx, line) in logs.enumerated() {
            var part = AttributedString(idx == 0 ? line : "\n\(line)")
            if line.contains("[ERR]") {
                part.foregroundColor = .red
            } else if line.contains("[WRN]") {
                part.foregroundColor = .orange
            }
            combined.append(part)
        }
        return combined
    }

    private func reload() async {
        logs = await manager.fetchLogs()
    }
}
