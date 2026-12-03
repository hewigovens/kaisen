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
import dev.hewig.kaisen.data.Settings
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
            val settings = state.active ?: Settings.load(context)
            val proxyName = settings.proxy?.displayName

            val subtitle = when {
                connected && state.alwaysOn -> if (proxyName != null) "Always-On · $proxyName" else "Always-On"
                connected -> if (proxyName != null) "Connected · $proxyName" else "Connected"
                proxyName != null -> "Off · $proxyName"
                else -> "Disconnected"
            }

            val views = RemoteViews(context.packageName, R.layout.widget_kaisen)
            views.setTextViewText(R.id.widget_subtitle, subtitle)
            views.setImageViewResource(
                R.id.widget_status_dot,
                if (connected) R.drawable.widget_dot_connected else R.drawable.widget_dot_disconnected,
            )

            val openIntent = PendingIntent.getActivity(
                context,
                0,
                Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            views.setOnClickPendingIntent(R.id.widget_root, openIntent)

            if (state.alwaysOn && connected) {
                views.setTextViewText(R.id.widget_toggle_button, "Always-On")
                views.setInt(R.id.widget_toggle_button, "setBackgroundResource", R.drawable.widget_button_disconnect)
                views.setTextColor(R.id.widget_toggle_button, context.getColor(R.color.widget_btn_disconnect_fg))
                views.setOnClickPendingIntent(R.id.widget_toggle_button, openIntent)
            } else {
                views.setTextViewText(R.id.widget_toggle_button, if (connected) "Disconnect" else "Connect")
                views.setInt(
                    R.id.widget_toggle_button,
                    "setBackgroundResource",
                    if (connected) R.drawable.widget_button_disconnect else R.drawable.widget_button_connect,
                )
                views.setTextColor(
                    R.id.widget_toggle_button,
                    context.getColor(if (connected) R.color.widget_btn_disconnect_fg else R.color.widget_btn_connect_fg),
                )
                val toggleIntent = PendingIntent.getBroadcast(
                    context,
                    1,
                    Intent(context, KaisenWidgetProvider::class.java).setAction(ACTION_TOGGLE),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                views.setOnClickPendingIntent(R.id.widget_toggle_button, toggleIntent)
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
