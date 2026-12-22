package com.phoneshield.guard.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import com.phoneshield.guard.MainActivity
import com.phoneshield.guard.R
import com.phoneshield.guard.data.ShieldPrefs
import java.io.FileInputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Автономная локальная ловушка трафика (Sinkhole) с разбором IPv4/TCP/UDP/DNS.
 * Не имеет доступа в интернет: все перехваченные пакеты уничтожаются внутри устройства.
 */
class LocalShieldVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var drainThread: Thread? = null
    private val active = AtomicBoolean(false)
    private lateinit var prefs: ShieldPrefs

    override fun onCreate() {
        super.onCreate()
        prefs = ShieldPrefs(this)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            prefs.protectionEnabled = false
            stopShield()
            return START_NOT_STICKY
        }

        prefs.protectionEnabled = true
        val modeLabel = if (prefs.mode == ShieldPrefs.MODE_ISOLATION) {
            "Полная изоляция"
        } else {
            "Выборочная блокировка"
        }
        startForeground(NOTIF_ID, buildNotification("Защита активна: $modeLabel"))
        startShield()
        return START_STICKY
    }

    override fun onRevoke() {
        // Пользователь включил другой VPN или отключил защиту в настройках Android
        prefs.protectionEnabled = false
        stopShield()
        super.onRevoke()
    }

    private fun startShield() {
        stopTunOnly()

        val builder = Builder()
            .setSession("PhoneShield Guard (Offline)")
            .addAddress("10.255.255.1", 32)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("10.255.255.2")
            .setMtu(1500)

        if (prefs.mode == ShieldPrefs.MODE_SELECTIVE) {
            val blocked = prefs.getEffectiveBlockedPackages()
            var applied = 0
            for (pkg in blocked) {
                try {
                    builder.addAllowedApplication(pkg)
                    applied++
                } catch (_: Exception) {
                    Log.d(TAG, "Пакет $pkg не установлен — пропущен")
                }
            }
            if (applied == 0) {
                try {
                    builder.addAllowedApplication(packageName)
                } catch (_: Exception) {
                }
            }
        }

        try {
            val fd = builder.establish() ?: run {
                stopShield()
                return
            }
            tunInterface = fd
            active.set(true)
            isRunning = true

            drainThread = Thread {
                val input = FileInputStream(fd.fileDescriptor)
                val buffer = ByteArray(32767)
                while (active.get()) {
                    val read = try {
                        input.read(buffer)
                    } catch (_: Exception) {
                        -1
                    }
                    if (read > 0) {
                        blockedPackets.incrementAndGet()
                        blockedBytes.addAndGet(read.toLong())
                        val parsed = PacketParser.parse(buffer, read)
                        if (parsed != null) {
                            BlockedEventLog.record(parsed)
                        }
                    } else if (read < 0) {
                        break
                    }
                }
            }.apply {
                isDaemon = true
                name = "PhoneShield-Sinkhole"
                start()
            }
        } catch (e: Exception) {
            Log.e(TAG, "Ошибка запуска локального щита", e)
            stopShield()
        }
    }

    private fun stopTunOnly() {
        active.set(false)
        drainThread?.interrupt()
        drainThread = null
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
    }

    private fun stopShield() {
        isRunning = false
        stopTunOnly()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopShield()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel),
                NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, LocalShieldVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("PhoneShield Guard")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_shield_check)
            .setContentIntent(openIntent)
            .addAction(0, "Остановить", stopIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val TAG = "LocalShieldVpn"
        private const val CHANNEL_ID = "phoneshield_channel"
        private const val NOTIF_ID = 2001

        const val ACTION_START = "com.phoneshield.guard.START"
        const val ACTION_STOP = "com.phoneshield.guard.STOP"

        @Volatile
        var isRunning: Boolean = false

        val blockedPackets = AtomicLong(0L)
        val blockedBytes = AtomicLong(0L)
    }
}
