package com.phoneshield.guard.audit

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import com.phoneshield.guard.admin.ShieldDeviceAdminReceiver
import com.phoneshield.guard.data.ShieldPrefs

data class ThreatFinding(
    val title: String,
    val risky: Boolean,
    val details: String
)

/**
 * Проверяет каналы удалённого подключения, энергосбережение и статус Device Owner.
 */
object ThreatAuditor {

    fun scan(context: Context): List<ThreatFinding> {
        val findings = mutableListOf<ThreatFinding>()

        val adbOn = Settings.Global.getInt(
            context.contentResolver,
            Settings.Global.ADB_ENABLED,
            0
        ) == 1
        findings.add(
            ThreatFinding(
                "Отладка по USB (ADB)",
                adbOn,
                if (adbOn) "Включена — отключите в настройках разработчика" else "Отключена"
            )
        )

        val wifiAdbOn = try {
            Settings.Global.getInt(context.contentResolver, "adb_wifi_enabled", 0) == 1
        } catch (_: Exception) {
            false
        }
        findings.add(
            ThreatFinding(
                "Отладка по Wi-Fi",
                wifiAdbOn,
                if (wifiAdbOn) "Включена — возможно удалённое подключение по сети" else "Отключена"
            )
        )

        val acc = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ).orEmpty()
        findings.add(
            ThreatFinding(
                "Спецвозможности (Accessibility)",
                acc.isNotBlank(),
                if (acc.isNotBlank()) "Активны: $acc" else "Сторонних сервисов нет"
            )
        )

        val pm = context.packageManager
        val installedRemote = ShieldPrefs.REMOTE_ACCESS_PACKAGES.filter { pkg ->
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0)
                }
                true
            } catch (_: Exception) {
                false
            }
        }
        findings.add(
            ThreatFinding(
                "Приложения удалённого доступа",
                installedRemote.isNotEmpty(),
                if (installedRemote.isNotEmpty())
                    "Найдены: ${installedRemote.joinToString()}" else "Не найдены"
            )
        )

        // Проверка оптимизации батареи (чтобы MIUI/OneUI не убивали защиту)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val power = context.getSystemService(Context.POWER_SERVICE) as PowerManager
            val ignoring = power.isIgnoringBatteryOptimizations(context.packageName)
            findings.add(
                ThreatFinding(
                    "Работа в фоне (батарея)",
                    !ignoring,
                    if (ignoring) "Ограничений нет — защита не выгружается"
                    else "Включена экономия — отключите ограничение батареи для PhoneShield"
                )
            )
        }

        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val isOwner = dpm.isDeviceOwnerApp(context.packageName)
        val isAdmin = dpm.isAdminActive(ComponentName(context, ShieldDeviceAdminReceiver::class.java))
        findings.add(
            ThreatFinding(
                "Привилегированная защита (Device Owner)",
                !isOwner,
                when {
                    isOwner -> "Активна (доступно скрытие Ассистента и блокировка отладки)"
                    isAdmin -> "Включён только базовый Device Admin"
                    else -> "Не активна (работает локальный файрвол VpnService)"
                }
            )
        )

        return findings
    }
}
