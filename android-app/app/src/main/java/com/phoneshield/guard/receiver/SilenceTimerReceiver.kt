package com.phoneshield.guard.receiver

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import androidx.core.content.ContextCompat
import com.phoneshield.guard.data.ShieldPrefs
import com.phoneshield.guard.vpn.LocalShieldVpnService

/**
 * Таймер «Тишины» (15 / 30 / 60 минут):
 * включает полную изоляцию трафика и по истечении времени возвращает прежний режим.
 * Использует безопасный setAndAllowWhileIdle (не требует спецразрешения SCHEDULE_EXACT_ALARM).
 */
class SilenceTimerReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_EXPIRE) return
        restorePreviousState(context)
    }

    companion object {
        const val ACTION_EXPIRE = "com.phoneshield.guard.SILENCE_TIMER_EXPIRE"
        private const val REQUEST_CODE = 3015

        fun isActive(context: Context): Boolean {
            return ShieldPrefs(context).silenceUntilMillis > System.currentTimeMillis()
        }

        fun remainingMillis(context: Context): Long {
            val left = ShieldPrefs(context).silenceUntilMillis - System.currentTimeMillis()
            return if (left > 0L) left else 0L
        }

        fun schedule(context: Context, minutes: Int) {
            val prefs = ShieldPrefs(context)
            // Сохраняем исходный режим только если таймер ещё не идёт
            if (prefs.silenceUntilMillis <= System.currentTimeMillis()) {
                prefs.timerPreviousMode = prefs.mode
                prefs.timerPreviousRunning = LocalShieldVpnService.isRunning
            }
            val triggerAt = System.currentTimeMillis() + minutes * 60_000L
            prefs.silenceUntilMillis = triggerAt
            prefs.mode = ShieldPrefs.MODE_ISOLATION
            prefs.protectionEnabled = true

            val am = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
            val pi = buildPendingIntent(context)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, triggerAt, pi)
            } else {
                am.set(AlarmManager.RTC_WAKEUP, triggerAt, pi)
            }
        }

        fun cancel(context: Context) {
            val am = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
            am.cancel(buildPendingIntent(context))
            ShieldPrefs(context).clearSilenceTimer()
        }

        fun cancelAndRestore(context: Context) {
            val am = context.getSystemService(Context.ALARM_SERVICE) as AlarmManager
            am.cancel(buildPendingIntent(context))
            restorePreviousState(context)
        }

        private fun restorePreviousState(context: Context) {
            val prefs = ShieldPrefs(context)
            val prevMode = prefs.timerPreviousMode
            val prevRunning = prefs.timerPreviousRunning

            prefs.clearSilenceTimer()
            prefs.mode = prevMode

            if (prevRunning && VpnService.prepare(context) == null) {
                prefs.protectionEnabled = true
                val restart = Intent(context, LocalShieldVpnService::class.java).apply {
                    action = LocalShieldVpnService.ACTION_START
                }
                ContextCompat.startForegroundService(context, restart)
            } else {
                prefs.protectionEnabled = false
                // Безопасная остановка из фона на Android 8+ (не бросает IllegalStateException)
                context.stopService(Intent(context, LocalShieldVpnService::class.java))
            }
        }

        private fun buildPendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, SilenceTimerReceiver::class.java).apply {
                action = ACTION_EXPIRE
            }
            return PendingIntent.getBroadcast(
                context,
                REQUEST_CODE,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }
    }
}
