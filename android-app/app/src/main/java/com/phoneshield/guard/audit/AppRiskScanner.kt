package com.phoneshield.guard.audit

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.phoneshield.guard.data.ShieldPrefs

data class AppRiskProfile(
    val appName: String,
    val packageName: String,
    val riskScore: Int,
    val reasons: List<String>,
    val isKnownRemoteOrAssistant: Boolean
)

/**
 * Оценивает риск каждого установленного приложения по шкале 0–100
 * на основе опасных комбинаций разрешений (удалённый доступ, прослушка, автозапуск).
 */
object AppRiskScanner {

    private val permissionWeights = mapOf(
        "android.permission.RECORD_AUDIO" to Pair(18, "Микрофон"),
        "android.permission.CAMERA" to Pair(14, "Камера"),
        "android.permission.SYSTEM_ALERT_WINDOW" to Pair(20, "Поверх окон"),
        "android.permission.READ_SMS" to Pair(16, "Чтение SMS"),
        "android.permission.READ_CALL_LOG" to Pair(14, "Журнал звонков"),
        "android.permission.ACCESS_FINE_LOCATION" to Pair(10, "Точная геолокация"),
        "android.permission.RECEIVE_BOOT_COMPLETED" to Pair(8, "Автозапуск"),
        "android.permission.REQUEST_INSTALL_PACKAGES" to Pair(15, "Установка APK"),
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to Pair(25, "Спецвозможности"),
        "android.permission.BIND_DEVICE_ADMIN" to Pair(25, "Админ устройства")
    )

    fun scanInstalledApps(context: Context, ownPackage: String): List<AppRiskProfile> {
        val pm = context.packageManager
        val packages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }
        val result = mutableListOf<AppRiskProfile>()

        for (pkgInfo in packages) {
            val pkgName = pkgInfo.packageName ?: continue
            if (pkgName == ownPackage) continue

            val reqPerms = pkgInfo.requestedPermissions ?: emptyArray()
            var score = 0
            val reasons = mutableListOf<String>()

            val isKnownRemote = pkgName in ShieldPrefs.REMOTE_ACCESS_PACKAGES
            val isAssistant = pkgName in ShieldPrefs.ASSISTANT_PACKAGES
            if (isKnownRemote) {
                score += 65
                reasons.add("Удалённый доступ")
            }
            if (isAssistant) {
                score += 55
                reasons.add("Голосовой ассистент")
            }

            val hasInternet = reqPerms.contains("android.permission.INTERNET")
            for ((perm, weightAndLabel) in permissionWeights) {
                if (reqPerms.contains(perm)) {
                    score += weightAndLabel.first
                    reasons.add(weightAndLabel.second)
                }
            }
            // Усиливаем риск, если приложение одновременно имеет сеть и опасные права
            if (hasInternet && score >= 25) {
                score += 10
                reasons.add("Выход в интернет")
            }

            val clamped = score.coerceIn(0, 100)
            if (clamped >= 15 || isKnownRemote || isAssistant) {
                val label = try {
                    pkgInfo.applicationInfo?.loadLabel(pm)?.toString() ?: pkgName
                } catch (_: Exception) {
                    pkgName
                }
                result.add(
                    AppRiskProfile(
                        appName = label,
                        packageName = pkgName,
                        riskScore = clamped,
                        reasons = reasons.distinct(),
                        isKnownRemoteOrAssistant = isKnownRemote || isAssistant
                    )
                )
            }
        }

        return result.sortedWith(
            compareByDescending<AppRiskProfile> { it.isKnownRemoteOrAssistant }
                .thenByDescending { it.riskScore }
                .thenBy { it.appName.lowercase() }
        )
    }
}
