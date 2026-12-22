package com.phoneshield.guard.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.phoneshield.guard.data.ShieldPrefs
import com.phoneshield.guard.vpn.LocalShieldVpnService

/**
 * Автоматически восстанавливает локальную защиту после перезагрузки телефона,
 * если защита была включена пользователем ранее.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        val prefs = ShieldPrefs(context)
        if (!prefs.protectionEnabled || !prefs.autoStartOnBoot) return
        // Проверяем, что системное VPN-разрешение уже выдано
        if (VpnService.prepare(context) == null) {
            val startIntent = Intent(context, LocalShieldVpnService::class.java).apply {
                action = LocalShieldVpnService.ACTION_START
            }
            ContextCompat.startForegroundService(context, startIntent)
        }
    }
}
