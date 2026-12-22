package com.phoneshield.guard.data

import android.content.Context
import android.content.SharedPreferences

/**
 * Локальные настройки защиты PhoneShield Guard v6.0 (без серверов и прокси).
 */
class ShieldPrefs(context: Context) {
    private val prefs: SharedPreferences =
        context.getSharedPreferences("phoneshield_prefs", Context.MODE_PRIVATE)

    var mode: String
        get() = prefs.getString(KEY_MODE, MODE_SELECTIVE) ?: MODE_SELECTIVE
        set(value) = prefs.edit().putString(KEY_MODE, value).apply()

    var themeMode: String
        get() = prefs.getString(KEY_THEME_MODE, THEME_SYSTEM) ?: THEME_SYSTEM
        set(value) = prefs.edit().putString(KEY_THEME_MODE, value).apply()

    var protectionEnabled: Boolean
        get() = prefs.getBoolean(KEY_PROTECTION_ENABLED, false)
        set(value) = prefs.edit().putBoolean(KEY_PROTECTION_ENABLED, value).apply()

    var autoStartOnBoot: Boolean
        get() = prefs.getBoolean(KEY_AUTO_BOOT, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_BOOT, value).apply()

    var autoScanNewApps: Boolean
        get() = prefs.getBoolean(KEY_AUTO_SCAN_NEW, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_SCAN_NEW, value).apply()

    var blockAssistant: Boolean
        get() = prefs.getBoolean(KEY_BLOCK_ASSISTANT, true)
        set(value) = prefs.edit().putBoolean(KEY_BLOCK_ASSISTANT, value).apply()

    var blockRemoteApps: Boolean
        get() = prefs.getBoolean(KEY_BLOCK_REMOTE, true)
        set(value) = prefs.edit().putBoolean(KEY_BLOCK_REMOTE, value).apply()

    var customBlockedPackages: Set<String>
        get() = prefs.getStringSet(KEY_CUSTOM_BLOCKED, emptySet()) ?: emptySet()
        set(value) = prefs.edit().putStringSet(KEY_CUSTOM_BLOCKED, value.toSet()).apply()

    var silenceUntilMillis: Long
        get() = prefs.getLong(KEY_SILENCE_UNTIL, 0L)
        set(value) = prefs.edit().putLong(KEY_SILENCE_UNTIL, value).apply()

    var timerPreviousMode: String
        get() = prefs.getString(KEY_TIMER_PREV_MODE, MODE_SELECTIVE) ?: MODE_SELECTIVE
        set(value) = prefs.edit().putString(KEY_TIMER_PREV_MODE, value).apply()

    var timerPreviousRunning: Boolean
        get() = prefs.getBoolean(KEY_TIMER_PREV_RUNNING, false)
        set(value) = prefs.edit().putBoolean(KEY_TIMER_PREV_RUNNING, value).apply()

    fun clearSilenceTimer() {
        prefs.edit().remove(KEY_SILENCE_UNTIL).apply()
    }

    fun getEffectiveBlockedPackages(): Set<String> {
        val result = customBlockedPackages.toMutableSet()
        if (blockAssistant) {
            result.addAll(ASSISTANT_PACKAGES)
        }
        if (blockRemoteApps) {
            result.addAll(REMOTE_ACCESS_PACKAGES)
        }
        return result
    }

    companion object {
        const val MODE_SELECTIVE = "selective"
        const val MODE_ISOLATION = "isolation"

        const val THEME_SYSTEM = "system"
        const val THEME_LIGHT = "light"
        const val THEME_DARK = "dark"

        val ASSISTANT_PACKAGES = setOf(
            "com.google.android.googlequicksearchbox",
            "com.google.android.apps.googleassistant"
        )

        val REMOTE_ACCESS_PACKAGES = setOf(
            "com.teamviewer.quicksupport.market",
            "com.teamviewer.teamviewer.market.mobile",
            "com.anydesk.anydeskandroid",
            "com.google.chromeremotedesktop",
            "com.carriez.flutter_hbb",          // RustDesk
            "com.sand.airdroid",                // AirDroid
            "com.splashtop.remote.pad.v2"       // Splashtop
        )

        private const val KEY_MODE = "mode"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_PROTECTION_ENABLED = "protection_enabled"
        private const val KEY_AUTO_BOOT = "auto_boot"
        private const val KEY_AUTO_SCAN_NEW = "auto_scan_new"
        private const val KEY_BLOCK_ASSISTANT = "block_assistant"
        private const val KEY_BLOCK_REMOTE = "block_remote"
        private const val KEY_CUSTOM_BLOCKED = "custom_blocked"
        private const val KEY_SILENCE_UNTIL = "silence_until"
        private const val KEY_TIMER_PREV_MODE = "timer_prev_mode"
        private const val KEY_TIMER_PREV_RUNNING = "timer_prev_running"
    }
}
