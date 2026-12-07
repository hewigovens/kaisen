import AppIntents
import SwiftUI
import WidgetKit

struct KaisenWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let entry: KaisenWidgetEntry

    var body: some View {
        switch family {
        case .systemMedium:
            mediumView
        default:
            smallView
        }
    }

    private var smallView: some View {
        VStack(spacing: 0) {
            headerRow(title: "Kaisen")
            Spacer(minLength: 4)
            powerControl(diameter: 58, iconSize: 24)
            Spacer(minLength: 2)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var mediumView: some View {
        HStack(spacing: 14) {
            VStack(spacing: 0) {
                headerRow(title: "Kaisen 回線")
                Spacer(minLength: 4)
                powerControl(diameter: 56, iconSize: 22)
                Spacer(minLength: 2)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()

            VStack(alignment: .leading, spacing: 8) {
                infoRow(icon: "globe", title: "Proxy", value: entry.proxySummary)
                infoRow(icon: "lock.shield", title: "Tailscale", value: entry.tailscaleSummary)
                infoRow(icon: "bolt.shield", title: "On Demand", value: entry.onDemandSummary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
    }

    private func headerRow(title: String) -> some View {
        HStack(spacing: 5) {
            Image(systemName: "network.badge.shield.half.filled")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(entry.isConnected ? .green : .secondary)
            Text(title)
                .font(.subheadline.weight(.semibold))
                .lineLimit(1)
            Spacer(minLength: 0)
        }
    }

    @ViewBuilder
    private func powerControl(diameter: CGFloat, iconSize: CGFloat) -> some View {
        let (circleFill, iconColor, labelColor): (Color, Color, Color) = if entry.isConnected {
            (.green, .white, .green)
        } else if entry.isTransitioning {
            (.orange, .white, .orange)
        } else if entry.hasError {
            (Color.red.opacity(0.18), .red, .red)
        } else {
            (Color.secondary.opacity(0.16), .primary, .secondary)
        }

        let controlContent = VStack(spacing: 8) {
            ZStack {
                Circle()
                    .fill(circleFill)
                    .frame(width: diameter, height: diameter)
                Image(systemName: "power")
                    .font(.system(size: iconSize, weight: .bold))
                    .foregroundStyle(iconColor)
            }
            Text(entry.isConfigured ? entry.statusLabel : "Open to Set Up")
                .font(.caption.weight(.semibold))
                .foregroundStyle(labelColor)
                .lineLimit(1)
                .frame(maxWidth: .infinity, alignment: .center)
        }
        .frame(maxWidth: .infinity, alignment: .center)

        if entry.isConfigured {
            Button(intent: ToggleTunnelIntent()) {
                controlContent
            }
            .buttonStyle(.plain)
            .frame(maxWidth: .infinity, alignment: .center)
        } else {
            controlContent
        }
    }

    private func infoRow(icon: String, title: String, value: String) -> some View {
        HStack(spacing: 6) {
            Image(systemName: icon)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 14)
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.caption.weight(.medium))
                    .lineLimit(1)
            }
        }
    }
}
