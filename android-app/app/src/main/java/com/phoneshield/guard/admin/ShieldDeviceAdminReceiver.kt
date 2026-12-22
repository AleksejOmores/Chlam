package com.phoneshield.guard.admin

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.os.UserManager

/**
 * Опциональный режим Device Owner (MDM).
 * Активируется на чистом устройстве без Google-аккаунтов командой:
 * adb shell dpm set-device-owner com.phoneshield.guard/.admin.ShieldDeviceAdminReceiver
 */
class ShieldDeviceAdminReceiver : DeviceAdminReceiver() {

    companion object {
        fun setPackagesHidden(context: Context, packages: Set<String>, hidden: Boolean): Int {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            if (!dpm.isDeviceOwnerApp(context.packageName)) return -1
            val admin = ComponentName(context, ShieldDeviceAdminReceiver::class.java)
            var count = 0
            for (pkg in packages) {
                try {
                    if (dpm.setApplicationHidden(admin, pkg, hidden)) count++
                } catch (_: Exception) {
                }
            }
            return count
        }

        fun lockDownDevice(context: Context): Boolean {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            if (!dpm.isDeviceOwnerApp(context.packageName)) return false
            val admin = ComponentName(context, ShieldDeviceAdminReceiver::class.java)
            dpm.addUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES)
            dpm.addUserRestriction(admin, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES)
            return true
        }
    }
}
