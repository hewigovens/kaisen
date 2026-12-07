import SwiftUI
import WidgetKit

struct KaisenTunnelWidget: Widget {
    let kind: String = KaisenConstants.widgetKind

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: KaisenTimelineProvider()) { entry in
            KaisenWidgetView(entry: entry)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Kaisen Tunnel")
        .description("View status and toggle your Kaisen VPN tunnel.")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}

@main
struct KaisenWidgetBundle: WidgetBundle {
    var body: some Widget {
        KaisenTunnelWidget()
    }
}
