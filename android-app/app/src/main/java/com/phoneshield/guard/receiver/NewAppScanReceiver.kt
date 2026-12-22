package com.phoneshield.guard.receiver

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.phoneshield.guard.MainActivity
import com.phoneshield.guard.R
import com.phoneshield.guard.audit.ApkPrivacyInspector
import com.phoneshield.guard.data.ShieldPrefs

/**
 * Автоматически проверяет права только что установленного приложения.
 * Если приложение запрашивает опасную связку (например: фото/файлы/микрофон + интернет),
 * показывает локальное уведомление с кратким предупреждением.
 */
class NewAppScanReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_PACKAGE_ADDED) return
        // Уважаем переключатель автопроверки в настройках
        if (!ShieldPrefs(context).autoScanNewApps) return
        // Пропускаем обычные обновления уже установленных приложений
        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return

        val pkgName = intent.data?.schemeSpecificPart ?: return
        if (pkgName == context.packageName) return

        val pendingResult = goAsync()
        Thread {
            try {
                val report = ApkPrivacyInspector.inspectInstalledPackage(context, pkgName)
                if (report != null && (report.riskScore >= 45 || report.canExfiltrate)) {
                    val activeCaps = report.capabilities
                        .filter { it.status != "НЕТ" && it.category != "Выход в интернет" }
                        .map { it.category.lowercase() }
                    val capsText = if (activeCaps.isNotEmpty()) {
                        activeCaps.take(3).joinToString(" + ")
                    } else {
                        "повышенные права"
                    }
                    val netText = if (report.hasInternet) " + интернет" else ""
                    showAlert(
                        context = context,
                        pkgName = pkgName,
                        title = "Новое приложение: ${report.appName} (${report.riskScore}/100)",
                        body = "Запрашивает: $capsText$netText"
                    )
                }
            } finally {
                pendingResult.finish()
            }
        }.start()
    }

    private fun showAlert(context: Context, pkgName: String, title: String, body: String) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Оповещения о новых приложениях",
                NotificationManager.IMPORTANCE_HIGH
            )
            nm.createNotificationChannel(channel)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && !nm.areNotificationsEnabled()) {
            return
        }

        val notifId = pkgName.hashCode()
        val openIntent = PendingIntent.getActivity(
            context,
            notifId,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notif = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_lock)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setContentIntent(openIntent)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .build()

        nm.notify(notifId, notif)
    }

    companion object {
        private const val CHANNEL_ID = "phoneshield_new_app_alerts"
    }
}
