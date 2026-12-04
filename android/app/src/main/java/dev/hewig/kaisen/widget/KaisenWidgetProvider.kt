package dev.hewig.kaisen.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.widget.RemoteViews
import dev.hewig.kaisen.MainActivity
import dev.hewig.kaisen.R
import dev.hewig.kaisen.vpn.KaisenVpnService

class KaisenWidgetProvider : AppWidgetProvider() {
    companion object {
        const val ACTION_TOGGLE = "dev.hewig.kaisen.WIDGET_TOGGLE"

        fun updateAll(context: Context) {
            val manager = AppWidgetManager.getInstance(context)
            val ids = manager.getAppWidgetIds(ComponentName(context, KaisenWidgetProvider::class.java))
            if (ids.isEmpty()) return
            val views = buildViews(context)
            ids.forEach { manager.updateAppWidget(it, views) }
        }

        private fun buildViews(context: Context): RemoteViews {
            val state = KaisenVpnService.state.value
            val connected = state.active != null

            val statusText = when {
                connected && state.alwaysOn -> "Always-On"
                connected -> "Connected"
                else -> "Disconnected"
            }

            val views = RemoteViews(context.packageName, R.layout.widget_kaisen)
            views.setTextViewText(R.id.widget_status_text, statusText)
            views.setTextColor(
                R.id.widget_status_text,
                context.getColor(
                    if (connected) R.color.widget_status_connected else R.color.widget_status_disconnected,
                ),
            )
            views.setInt(
                R.id.widget_header_icon,
                "setColorFilter",
                context.getColor(
                    if (connected) R.color.widget_status_connected else R.color.widget_text_secondary,
                ),
            )
            views.setInt(
                R.id.widget_power_circle,
                "setBackgroundResource",
                if (connected) R.drawable.widget_power_circle_on else R.drawable.widget_power_circle_off,
            )
            views.setInt(
                R.id.widget_power_icon,
                "setColorFilter",
                context.getColor(
                    if (connected) R.color.widget_power_icon_on else R.color.widget_power_icon_off,
                ),
            )

            val openIntent = PendingIntent.getActivity(
                context,
                0,
                Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            views.setOnClickPendingIntent(R.id.widget_root, openIntent)

            if (state.alwaysOn && connected) {
                views.setOnClickPendingIntent(R.id.widget_toggle_area, openIntent)
            } else {
                val toggleIntent = PendingIntent.getBroadcast(
                    context,
                    1,
                    Intent(context, KaisenWidgetProvider::class.java).setAction(ACTION_TOGGLE),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                views.setOnClickPendingIntent(R.id.widget_toggle_area, toggleIntent)
            }

            return views
        }
    }

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        val views = buildViews(context)
        appWidgetIds.forEach { appWidgetManager.updateAppWidget(it, views) }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        if (intent.action != ACTION_TOGGLE) return

        val state = KaisenVpnService.state.value
        if (state.active != null) {
            if (!state.alwaysOn) {
                context.startService(Intent(context, KaisenVpnService::class.java).setAction(KaisenVpnService.STOP))
            }
        } else {
            val prepare = VpnService.prepare(context)
            if (prepare == null) {
                context.startForegroundService(Intent(context, KaisenVpnService::class.java))
            } else {
                context.startActivity(
                    Intent(context, MainActivity::class.java)
                        .putExtra(MainActivity.EXTRA_CONNECT, true)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                )
            }
        }
        updateAll(context)
    }
}
