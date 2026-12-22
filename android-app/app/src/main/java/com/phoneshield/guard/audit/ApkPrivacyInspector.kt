package com.phoneshield.guard.audit

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import java.io.File
import java.io.FileOutputStream

data class CapabilityItem(
    val category: String,
    val status: String,          // "ВЫДАНО", "ЗАПРОШЕНО", "НЕТ", "ЕСТЬ"
    val level: String,           // "HIGH", "MID", "LOW"
    val description: String
)

data class PrivacyReport(
    val appName: String,
    val packageName: String,
    val sourceLabel: String,
    val hasInternet: Boolean,
    val canExfiltrate: Boolean,
    val riskScore: Int,
    val summaryVerdict: String,
    val capabilities: List<CapabilityItem>
)

/**
 * Локальный инспектор приватности для .apk файлов (ДО установки)
 * и для уже установленных приложений (с учётом Android 13+ PackageInfoFlags).
 */
object ApkPrivacyInspector {

    fun inspectApkUri(context: Context, uri: Uri): PrivacyReport? {
        val tempFile = File(context.cacheDir, "inspect_${System.currentTimeMillis()}.apk")
        return try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempFile).use { output ->
                    input.copyTo(output)
                }
            } ?: return null

            val pm = context.packageManager
            val rawFlags = (PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES).toLong()
            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(tempFile.absolutePath, PackageManager.PackageInfoFlags.of(rawFlags))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(tempFile.absolutePath, rawFlags.toInt())
            } ?: return null

            pkgInfo.applicationInfo?.let { ai ->
                ai.sourceDir = tempFile.absolutePath
                ai.publicSourceDir = tempFile.absolutePath
            }
            buildReport(
                pm = pm,
                pkgInfo = pkgInfo,
                isInstalled = false,
                sourceLabel = "APK-файл (до установки)"
            )
        } catch (_: Exception) {
            null
        } finally {
            if (tempFile.exists()) {
                tempFile.delete()
            }
        }
    }

    fun inspectInstalledPackage(context: Context, packageName: String): PrivacyReport? {
        return try {
            val pm = context.packageManager
            val rawFlags = (PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES).toLong()
            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(rawFlags))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, rawFlags.toInt())
            }
            buildReport(
                pm = pm,
                pkgInfo = pkgInfo,
                isInstalled = true,
                sourceLabel = "Установленное приложение"
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun buildReport(
        pm: PackageManager,
        pkgInfo: PackageInfo,
        isInstalled: Boolean,
        sourceLabel: String
    ): PrivacyReport {
        val reqPerms = pkgInfo.requestedPermissions ?: emptyArray()
        val reqFlags = pkgInfo.requestedPermissionsFlags ?: IntArray(0)

        fun isGranted(perm: String): Boolean {
            if (!isInstalled) return false
            val idx = reqPerms.indexOf(perm)
            if (idx < 0 || idx >= reqFlags.size) return false
            return (reqFlags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
        }

        fun hasAny(vararg perms: String): Boolean = perms.any { reqPerms.contains(it) }
        fun grantedAny(vararg perms: String): Boolean = perms.any { isGranted(it) }

        fun statusLabel(present: Boolean, granted: Boolean): String = when {
            !present -> "НЕТ"
            isInstalled && granted -> "ВЫДАНО"
            else -> "ЗАПРОШЕНО"
        }

        val hasInternet = reqPerms.contains("android.permission.INTERNET")

        val photoPerms = arrayOf(
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_EXTERNAL_STORAGE"
        )
        val modifyFilesPerms = arrayOf(
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.MANAGE_EXTERNAL_STORAGE"
        )
        val cameraPerms = arrayOf("android.permission.CAMERA")
        val micPerms = arrayOf("android.permission.RECORD_AUDIO")
        val personalPerms = arrayOf(
            "android.permission.READ_CONTACTS",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_CALL_LOG",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION"
        )
        val controlPerms = arrayOf(
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.BIND_DEVICE_ADMIN"
        )

        val caps = listOf(
            CapabilityItem(
                "Фото и видео",
                statusLabel(hasAny(*photoPerms), grantedAny(*photoPerms)),
                if (hasAny(*photoPerms)) "HIGH" else "LOW",
                if (hasAny(*photoPerms)) "Может просматривать снимки и видео в галерее" else "Доступа к галерее нет"
            ),
            CapabilityItem(
                "Изменение и удаление файлов",
                statusLabel(hasAny(*modifyFilesPerms), grantedAny(*modifyFilesPerms)),
                if (hasAny(*modifyFilesPerms)) "HIGH" else "LOW",
                if (hasAny(*modifyFilesPerms)) "Может менять, перезаписывать или удалять файлы" else "Изменять общие файлы не может"
            ),
            CapabilityItem(
                "Камера",
                statusLabel(hasAny(*cameraPerms), grantedAny(*cameraPerms)),
                if (hasAny(*cameraPerms)) "MID" else "LOW",
                if (hasAny(*cameraPerms)) "Может использовать камеру для фото и видео" else "Доступа к камере нет"
            ),
            CapabilityItem(
                "Микрофон",
                statusLabel(hasAny(*micPerms), grantedAny(*micPerms)),
                if (hasAny(*micPerms)) "HIGH" else "LOW",
                if (hasAny(*micPerms)) "Может записывать звук и слушать окружение" else "Доступа к микрофону нет"
            ),
            CapabilityItem(
                "Контакты, SMS, геолокация",
                statusLabel(hasAny(*personalPerms), grantedAny(*personalPerms)),
                if (hasAny(*personalPerms)) "HIGH" else "LOW",
                if (hasAny(*personalPerms)) "Запрашивает контакты, сообщения или координаты" else "Личные данные не запрашивает"
            ),
            CapabilityItem(
                "Удалённое управление и окна",
                statusLabel(hasAny(*controlPerms), grantedAny(*controlPerms)),
                if (hasAny(*controlPerms)) "HIGH" else "LOW",
                if (hasAny(*controlPerms)) "Окна поверх программ, чтение экрана или установка APK" else "Скрытого управления нет"
            ),
            CapabilityItem(
                "Выход в интернет",
                if (hasInternet) "ЕСТЬ" else "НЕТ",
                if (hasInternet) "MID" else "LOW",
                if (hasInternet) "Может отправлять и получать данные по сети" else "Полностью оффлайн — наружу не отправит"
            )
        )

        val sensitivePresent = caps.dropLast(1).count { it.status != "НЕТ" }
        val canExfiltrate = hasInternet && sensitivePresent > 0

        var score = 0
        if (hasAny(*photoPerms)) score += 18
        if (hasAny(*modifyFilesPerms)) score += 22
        if (hasAny(*cameraPerms)) score += 14
        if (hasAny(*micPerms)) score += 18
        if (hasAny(*personalPerms)) score += 16
        if (hasAny(*controlPerms)) score += 22
        if (canExfiltrate) score += 12
        val clampedScore = score.coerceIn(0, 100)

        val verdict = when {
            !hasInternet -> "Безопасно по утечкам: у приложения нет доступа в интернет."
            canExfiltrate && clampedScore >= 60 ->
                "Внимание: приложение запрашивает личные данные и имеет доступ в интернет — технически может выгружать их наружу."
            canExfiltrate ->
                "Умеренный риск: есть выход в интернет и часть личных разрешений. Выдавайте только нужные."
            else ->
                "Низкий риск: доступ к фото, камере, микрофону и файлам не обнаружен."
        }

        val appName = try {
            pkgInfo.applicationInfo?.loadLabel(pm)?.toString() ?: (pkgInfo.packageName ?: "Неизвестно")
        } catch (_: Exception) {
            pkgInfo.packageName ?: "Неизвестно"
        }

        return PrivacyReport(
            appName = appName,
            packageName = pkgInfo.packageName ?: "",
            sourceLabel = sourceLabel,
            hasInternet = hasInternet,
            canExfiltrate = canExfiltrate,
            riskScore = clampedScore,
            summaryVerdict = verdict,
            capabilities = caps
        )
    }
}
