# Базовые правила ProGuard / R8 для PhoneShield Guard v5.0
-keepattributes *Annotation*
-keep class com.phoneshield.guard.admin.ShieldDeviceAdminReceiver { *; }
-keep class com.phoneshield.guard.vpn.LocalShieldVpnService { *; }
-keep class com.phoneshield.guard.tile.PanicTileService { *; }
-keep class com.phoneshield.guard.receiver.BootReceiver { *; }
-keep class com.phoneshield.guard.receiver.NewAppScanReceiver { *; }
-keep class com.phoneshield.guard.receiver.SilenceTimerReceiver { *; }
