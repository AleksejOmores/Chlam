package com.phoneshield.guard.tile

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import com.phoneshield.guard.data.ShieldPrefs
import com.phoneshield.guard.receiver.SilenceTimerReceiver
import com.phoneshield.guard.vpn.LocalShieldVpnService

/**
 * Плитка «Изоляция сети» в шторке уведомлений Android.
 * Поддерживает Android 14+ (PendingIntent) и показывает счётчик в подзаголовке (Android 10+).
 */
@RequiresApi(Build.VERSION_CODES.N)
class PanicTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        val prefs = ShieldPrefs(this)
        val panicActive = LocalShieldVpnService.isRunning && prefs.mode == ShieldPrefs.MODE_ISOLATION
        applyTileState(panicActive)
    }

    override fun onClick() {
        super.onClick()
        val prefs = ShieldPrefs(this)

        if (LocalShieldVpnService.isRunning && prefs.mode == ShieldPrefs.MODE_ISOLATION) {
            SilenceTimerReceiver.cancel(this)
            val stopIntent = Intent(this, LocalShieldVpnService::class.java).apply {
                action = LocalShieldVpnService.ACTION_STOP
            }
            startService(stopIntent)
            prefs.protectionEnabled = false
            applyTileState(false)
        } else {
            if (VpnService.prepare(this) != null) {
                val launch = packageManager.getLaunchIntentForPackage(packageName)
                if (launch != null) {
                    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        val pi = PendingIntent.getActivity(
                            this,
                            0,
                            launch,
                            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                        )
                        startActivityAndCollapse(pi)
                    } else {
                        @Suppress("DEPRECATION")
                        startActivityAndCollapse(launch)
                    }
                }
                return
            }
            prefs.mode = ShieldPrefs.MODE_ISOLATION
            prefs.protectionEnabled = true
            val startIntent = Intent(this, LocalShieldVpnService::class.java).apply {
                action = LocalShieldVpnService.ACTION_START
            }
            ContextCompat.startForegroundService(this, startIntent)
            applyTileState(true)
        }
    }

    private fun applyTileState(active: Boolean) {
        val tile = qsTile ?: return
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = if (active) "Изоляция ВКЛ" else "Изоляция ВЫКЛ"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val blocked = LocalShieldVpnService.blockedPackets.get()
            tile.subtitle = if (active) "Блок: $blocked" else "Выкл"
        }
        tile.updateTile()
    }
}
