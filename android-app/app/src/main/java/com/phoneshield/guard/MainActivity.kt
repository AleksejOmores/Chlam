package com.phoneshield.guard

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Typeface
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.content.ContextCompat
import com.google.android.material.card.MaterialCardView
import com.google.android.material.switchmaterial.SwitchMaterial
import com.phoneshield.guard.admin.ShieldDeviceAdminReceiver
import com.phoneshield.guard.audit.ApkPrivacyInspector
import com.phoneshield.guard.audit.AppRiskProfile
import com.phoneshield.guard.audit.AppRiskScanner
import com.phoneshield.guard.audit.PrivacyReport
import com.phoneshield.guard.audit.ThreatAuditor
import com.phoneshield.guard.data.ShieldPrefs
import com.phoneshield.guard.databinding.ActivityMainBinding
import com.phoneshield.guard.receiver.SilenceTimerReceiver
import com.phoneshield.guard.util.ReportExporter
import com.phoneshield.guard.vpn.BlockedEventLog
import com.phoneshield.guard.vpn.LocalShieldVpnService

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var prefs: ShieldPrefs
    private val uiHandler = Handler(Looper.getMainLooper())
    private var cachedApps: List<AppRiskProfile> = emptyList()
    private var restoringUi = false
    private var strictModeSelected = false
    private var pendingExportText: String? = null
    private var pendingTimerMinutes: Int? = null

    private val statsUpdater = object : Runnable {
        override fun run() {
            updateStatus()
            if (LocalShieldVpnService.isRunning || SilenceTimerReceiver.isActive(this@MainActivity)) {
                uiHandler.postDelayed(this, 1000L)
            }
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* Работает в любом случае, уведомление будет видно при разрешении */ }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            val mins = pendingTimerMinutes
            pendingTimerMinutes = null
            if (mins != null) {
                SilenceTimerReceiver.schedule(this, mins)
                restoreUi()
                startShield()
                Toast.makeText(this, "Интернет отключён на $mins мин", Toast.LENGTH_SHORT).show()
            } else {
                startShield()
            }
        } else {
            pendingTimerMinutes = null
            Toast.makeText(this, "Разрешите системе включить локальную защиту", Toast.LENGTH_SHORT).show()
        }
    }

    private val apkPickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            Toast.makeText(this, "Проверяю файл...", Toast.LENGTH_SHORT).show()
            Thread {
                val report = ApkPrivacyInspector.inspectApkUri(this, uri)
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    if (report != null) {
                        showPrivacyReportDialog(report)
                    } else {
                        Toast.makeText(this, "Не удалось открыть этот файл", Toast.LENGTH_LONG).show()
                    }
                }
            }.start()
        }
    }

    private val saveReportLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri ->
        val content = pendingExportText
        pendingExportText = null
        if (uri != null && content != null) {
            Thread {
                val ok = try {
                    contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(content.toByteArray(Charsets.UTF_8))
                    }
                    true
                } catch (_: Exception) {
                    false
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    Toast.makeText(
                        this,
                        if (ok) "Отчёт сохранён в текстовый файл" else "Не удалось сохранить отчёт",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }.start()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        prefs = ShieldPrefs(this)
        applySavedTheme()
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        requestNotificationPermissionIfNeeded()
        updateThemeIcon()
        restoreUi()
        setupTabs()
        setupListeners()
    }

    private fun applySavedTheme() {
        val targetMode = when (prefs.themeMode) {
            ShieldPrefs.THEME_LIGHT -> AppCompatDelegate.MODE_NIGHT_NO
            ShieldPrefs.THEME_DARK -> AppCompatDelegate.MODE_NIGHT_YES
            else -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
        }
        AppCompatDelegate.setDefaultNightMode(targetMode)
    }

    private fun isNightActive(): Boolean {
        return when (prefs.themeMode) {
            ShieldPrefs.THEME_DARK -> true
            ShieldPrefs.THEME_LIGHT -> false
            else -> (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) ==
                Configuration.UI_MODE_NIGHT_YES
        }
    }

    private fun updateThemeIcon() {
        binding.ivThemeIcon.setImageResource(
            if (isNightActive()) R.drawable.ic_theme_sun else R.drawable.ic_theme_moon
        )
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun restoreUi() {
        restoringUi = true
        val isIsolation = prefs.mode == ShieldPrefs.MODE_ISOLATION
        binding.rbModeSilence.isChecked = isIsolation
        binding.rbModeStrict.isChecked = !isIsolation && strictModeSelected
        binding.rbModeNormal.isChecked = !isIsolation && !strictModeSelected

        binding.swAssistant.isChecked = prefs.blockAssistant
        binding.swRemoteApps.isChecked = prefs.blockRemoteApps
        binding.swAutoBoot.isChecked = prefs.autoStartOnBoot
        binding.swAutoScanNewApps.isChecked = prefs.autoScanNewApps
        restoringUi = false
        updateStatus()
    }

    private fun setupTabs() {
        val activeColor = ContextCompat.getColor(this, R.color.accent_blue)
        val idleColor = ContextCompat.getColor(this, R.color.text_secondary)
        val activeTint = ColorStateList.valueOf(activeColor)
        val idleTint = ColorStateList.valueOf(idleColor)

        fun selectTab(index: Int) {
            binding.panelHome.visibility = if (index == 0) View.VISIBLE else View.GONE
            binding.panelApps.visibility = if (index == 1) View.VISIBLE else View.GONE
            binding.panelLog.visibility = if (index == 2) View.VISIBLE else View.GONE
            binding.panelDevice.visibility = if (index == 3) View.VISIBLE else View.GONE

            val pills = listOf(binding.navHomePill, binding.navAppsPill, binding.navLogPill, binding.navDevicePill)
            val icons = listOf(binding.ivNavHome, binding.ivNavApps, binding.ivNavLog, binding.ivNavDevice)
            val labels = listOf(binding.tvNavHome, binding.tvNavApps, binding.tvNavLog, binding.tvNavDevice)

            for (i in 0..3) {
                val active = i == index
                pills[i].setBackgroundResource(if (active) R.drawable.bg_nav_active_pill else 0)
                icons[i].imageTintList = if (active) activeTint else idleTint
                labels[i].setTextColor(if (active) activeColor else idleColor)
                labels[i].setTypeface(null, if (active) Typeface.BOLD else Typeface.NORMAL)
            }

            binding.tvHeaderTitle.text = when (index) {
                1 -> "Приложения"
                2 -> "Журнал"
                3 -> "Проверка"
                else -> "Защита"
            }

            if (index == 1 && cachedApps.isEmpty()) {
                refreshInstalledApps()
            }
            if (index == 2) {
                renderLogCards()
            }
        }

        binding.navHome.setOnClickListener { selectTab(0) }
        binding.navApps.setOnClickListener { selectTab(1) }
        binding.navLog.setOnClickListener { selectTab(2) }
        binding.navDevice.setOnClickListener { selectTab(3) }
        selectTab(0)
    }

    private fun setupListeners() {
        binding.btnThemeToggle.setOnClickListener {
            val nextDark = !isNightActive()
            prefs.themeMode = if (nextDark) ShieldPrefs.THEME_DARK else ShieldPrefs.THEME_LIGHT
            AppCompatDelegate.setDefaultNightMode(
                if (nextDark) AppCompatDelegate.MODE_NIGHT_YES else AppCompatDelegate.MODE_NIGHT_NO
            )
            updateThemeIcon()
        }

        binding.btnToggle.setOnClickListener {
            saveSettings()
            if (LocalShieldVpnService.isRunning) {
                SilenceTimerReceiver.cancel(this)
                val stopIntent = Intent(this, LocalShieldVpnService::class.java).apply {
                    action = LocalShieldVpnService.ACTION_STOP
                }
                startService(stopIntent)
                uiHandler.postDelayed({ updateStatus() }, 300L)
            } else {
                ensureVpnAndStart()
            }
        }

        // Три понятных режима в одной карточке
        binding.modeNormalRow.setOnClickListener {
            SilenceTimerReceiver.cancel(this)
            strictModeSelected = false
            prefs.mode = ShieldPrefs.MODE_SELECTIVE
            restoreUi()
            if (LocalShieldVpnService.isRunning) startShield()
            Toast.makeText(this, "Включена обычная защита", Toast.LENGTH_SHORT).show()
        }

        binding.modeStrictRow.setOnClickListener {
            SilenceTimerReceiver.cancel(this)
            strictModeSelected = true
            Toast.makeText(this, "Проверяю приложения с опасными правами...", Toast.LENGTH_SHORT).show()
            Thread {
                val highRisk = AppRiskScanner.scanInstalledApps(this, packageName)
                    .filter { it.riskScore >= 60 }
                    .map { it.packageName }
                    .toSet()
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    prefs.mode = ShieldPrefs.MODE_SELECTIVE
                    prefs.blockAssistant = true
                    prefs.blockRemoteApps = true
                    prefs.customBlockedPackages = highRisk
                    restoreUi()
                    if (LocalShieldVpnService.isRunning) startShield()
                    Toast.makeText(this, "Строгий режим: закрыто программ — ${highRisk.size}", Toast.LENGTH_SHORT).show()
                }
            }.start()
        }

        binding.modeSilenceRow.setOnClickListener {
            SilenceTimerReceiver.cancel(this)
            strictModeSelected = false
            prefs.mode = ShieldPrefs.MODE_ISOLATION
            restoreUi()
            if (LocalShieldVpnService.isRunning) startShield()
            Toast.makeText(this, "Выбран режим без интернета", Toast.LENGTH_SHORT).show()
        }

        binding.swAssistant.setOnCheckedChangeListener { _, _ ->
            if (restoringUi) return@setOnCheckedChangeListener
            saveSettings()
            if (LocalShieldVpnService.isRunning) startShield()
        }
        binding.swRemoteApps.setOnCheckedChangeListener { _, _ ->
            if (restoringUi) return@setOnCheckedChangeListener
            saveSettings()
            if (LocalShieldVpnService.isRunning) startShield()
        }
        binding.swAutoBoot.setOnCheckedChangeListener { _, _ ->
            if (restoringUi) return@setOnCheckedChangeListener
            saveSettings()
        }
        binding.swAutoScanNewApps.setOnCheckedChangeListener { _, _ ->
            if (restoringUi) return@setOnCheckedChangeListener
            saveSettings()
        }

        binding.btnTimer15.setOnClickListener { startSilenceTimer(15) }
        binding.btnTimer30.setOnClickListener { startSilenceTimer(30) }
        binding.btnTimer60.setOnClickListener { startSilenceTimer(60) }
        binding.btnTimerCancel.setOnClickListener {
            SilenceTimerReceiver.cancelAndRestore(this)
            uiHandler.postDelayed({ restoreUi() }, 250L)
            Toast.makeText(this, "Таймер остановлен, настройки возвращены", Toast.LENGTH_SHORT).show()
        }

        binding.btnInspectApk.setOnClickListener {
            apkPickerLauncher.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
        }

        binding.btnRiskMatrix.setOnClickListener { refreshInstalledApps() }
        binding.etAppSearch.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) {
                renderAppRows(s?.toString().orEmpty())
            }
        })

        binding.btnClearLog.setOnClickListener {
            BlockedEventLog.clear()
            renderLogCards()
            Toast.makeText(this, "Журнал очищен", Toast.LENGTH_SHORT).show()
        }

        binding.btnScan.setOnClickListener {
            val findings = ThreatAuditor.scan(this)
            binding.tvAudit.text = findings.joinToString("\n\n") { f ->
                val mark = if (f.risky) "• Внимание:" else "• В порядке:"
                "$mark ${f.title}\n${f.details}"
            }
        }

        binding.btnHideAssistant.setOnClickListener {
            val count = ShieldDeviceAdminReceiver.setPackagesHidden(
                this,
                ShieldPrefs.ASSISTANT_PACKAGES,
                true
            )
            val msg = if (count >= 0) {
                "Скрыто пакетов Ассистента: $count"
            } else {
                "Сначала включите расширенный режим через компьютер."
            }
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
        }

        binding.btnHarden.setOnClickListener {
            val ok = ShieldDeviceAdminReceiver.lockDownDevice(this)
            val msg = if (ok) {
                "Отладка и установка сторонних файлов отключены."
            } else {
                "Сначала включите расширенный режим через компьютер."
            }
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
        }
    }

    private fun startSilenceTimer(minutes: Int) {
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            pendingTimerMinutes = minutes
            vpnPermissionLauncher.launch(prepare)
            return
        }
        SilenceTimerReceiver.schedule(this, minutes)
        restoreUi()
        startShield()
        Toast.makeText(this, "Интернет отключён на $minutes мин", Toast.LENGTH_SHORT).show()
    }

    private fun showPrivacyReportDialog(report: PrivacyReport) {
        val dp = resources.displayMetrics.density
        val scroll = ScrollView(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((18 * dp).toInt(), (12 * dp).toInt(), (18 * dp).toInt(), (8 * dp).toInt())
        }

        val verdictColor = when {
            !report.hasInternet -> R.color.safe_green
            report.canExfiltrate && report.riskScore >= 60 -> R.color.danger_red
            report.canExfiltrate -> R.color.warn_amber
            else -> R.color.safe_green
        }
        val verdictBg = when {
            !report.hasInternet -> R.drawable.bg_badge_safe
            report.canExfiltrate && report.riskScore >= 60 -> R.drawable.bg_badge_danger
            report.canExfiltrate -> R.drawable.bg_badge_warn
            else -> R.drawable.bg_badge_safe
        }

        root.addView(TextView(this).apply {
            text = "${report.sourceLabel} · Оценка риска: ${report.riskScore} из 100"
            textSize = 12f
            setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_secondary))
        })

        root.addView(TextView(this).apply {
            text = report.summaryVerdict
            textSize = 13f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(ContextCompat.getColor(this@MainActivity, verdictColor))
            setBackgroundResource(verdictBg)
            setPadding((12 * dp).toInt(), (10 * dp).toInt(), (12 * dp).toInt(), (10 * dp).toInt())
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = (8 * dp).toInt()
                bottomMargin = (10 * dp).toInt()
            }
        })

        for (item in report.capabilities) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, (7 * dp).toInt(), 0, (7 * dp).toInt())
            }
            val texts = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            texts.addView(TextView(this).apply {
                text = item.category
                textSize = 13.5f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_primary))
            })
            texts.addView(TextView(this).apply {
                text = item.description
                textSize = 11.5f
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_secondary))
            })
            val badgeTextColor = when {
                item.status == "НЕТ" -> R.color.safe_green
                item.level == "HIGH" -> R.color.danger_red
                else -> R.color.warn_amber
            }
            val badgeBgRes = when {
                item.status == "НЕТ" -> R.drawable.bg_badge_safe
                item.level == "HIGH" -> R.drawable.bg_badge_danger
                else -> R.drawable.bg_badge_warn
            }
            val badge = TextView(this).apply {
                text = item.status
                textSize = 10f
                setTextColor(ContextCompat.getColor(this@MainActivity, badgeTextColor))
                setBackgroundResource(badgeBgRes)
                setPadding((9 * dp).toInt(), (4 * dp).toInt(), (9 * dp).toInt(), (4 * dp).toInt())
            }
            row.addView(texts)
            row.addView(badge)
            root.addView(row)
        }

        scroll.addView(root)
        AlertDialog.Builder(this)
            .setTitle(report.appName)
            .setView(scroll)
            .setNeutralButton("Сохранить .txt") { _, _ ->
                pendingExportText = ReportExporter.formatReport(report)
                saveReportLauncher.launch(ReportExporter.suggestedFileName(report))
            }
            .setPositiveButton("Закрыть", null)
            .show()
    }

    private fun refreshInstalledApps() {
        Thread {
            val scanned = AppRiskScanner.scanInstalledApps(this, packageName)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                cachedApps = scanned
                renderAppRows(binding.etAppSearch.text?.toString().orEmpty())
            }
        }.start()
    }

    private fun renderAppRows(query: String) {
        val container = binding.llAppsContainer
        container.removeAllViews()
        val q = query.trim().lowercase()
        val filtered = if (q.isEmpty()) cachedApps else cachedApps.filter {
            it.appName.lowercase().contains(q) || it.reasons.any { r -> r.lowercase().contains(q) }
        }
        val blockedSet = prefs.customBlockedPackages.toMutableSet()

        if (filtered.isEmpty()) {
            val empty = TextView(this).apply {
                text = "Ничего не найдено."
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_secondary))
                gravity = Gravity.CENTER
                setPadding(16, 40, 16, 40)
            }
            container.addView(empty)
            return
        }

        val dp = resources.displayMetrics.density
        val thumbColors = ContextCompat.getColorStateList(this, R.color.switch_thumb)
        val trackColors = ContextCompat.getColorStateList(this, R.color.switch_track)

        for (app in filtered.take(40)) {
            val card = MaterialCardView(this).apply {
                radius = 16 * dp
                cardElevation = 0f
                strokeWidth = (1 * dp).toInt()
                strokeColor = ContextCompat.getColor(this@MainActivity, R.color.border_subtle)
                setCardBackgroundColor(ContextCompat.getColor(this@MainActivity, R.color.surface))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = (8 * dp).toInt() }
            }

            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding((12 * dp).toInt(), (10 * dp).toInt(), (12 * dp).toInt(), (10 * dp).toInt())
            }

            val iconView = ImageView(this).apply {
                val size = (40 * dp).toInt()
                layoutParams = LinearLayout.LayoutParams(size, size).apply {
                    marginEnd = (12 * dp).toInt()
                }
                scaleType = ImageView.ScaleType.FIT_CENTER
                val drawable = try {
                    packageManager.getApplicationIcon(app.packageName)
                } catch (_: Exception) {
                    ContextCompat.getDrawable(this@MainActivity, R.drawable.ic_shield)
                }
                setImageDrawable(drawable)
                contentDescription = app.appName
            }

            val texts = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = (8 * dp).toInt()
                }
                setOnClickListener {
                    Thread {
                        val report = ApkPrivacyInspector.inspectInstalledPackage(this@MainActivity, app.packageName)
                        runOnUiThread {
                            if (isFinishing || isDestroyed) return@runOnUiThread
                            if (report != null) {
                                showPrivacyReportDialog(report)
                            }
                        }
                    }.start()
                }
            }

            val titleRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }

            val title = TextView(this).apply {
                text = app.appName
                textSize = 14f
                maxLines = 1
                ellipsize = android.text.TextUtils.TruncateAt.END
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_primary))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = (6 * dp).toInt()
                }
            }

            val riskLabel = when {
                app.riskScore >= 65 -> "Высокий"
                app.riskScore >= 35 -> "Средний"
                else -> "Низкий"
            }
            val riskBg = when {
                app.riskScore >= 65 -> R.drawable.bg_badge_danger
                app.riskScore >= 35 -> R.drawable.bg_badge_warn
                else -> R.drawable.bg_badge_safe
            }
            val riskFg = when {
                app.riskScore >= 65 -> R.color.danger_red
                app.riskScore >= 35 -> R.color.warn_amber
                else -> R.color.safe_green
            }
            val riskBadge = TextView(this).apply {
                text = riskLabel
                textSize = 10f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(ContextCompat.getColor(this@MainActivity, riskFg))
                setBackgroundResource(riskBg)
                setPadding((7 * dp).toInt(), (2 * dp).toInt(), (7 * dp).toInt(), (2 * dp).toInt())
            }
            titleRow.addView(title)
            titleRow.addView(riskBadge)

            val sub = TextView(this).apply {
                text = app.reasons.take(3).joinToString(", ")
                textSize = 11.5f
                maxLines = 2
                ellipsize = android.text.TextUtils.TruncateAt.END
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_secondary))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = (2 * dp).toInt() }
            }
            texts.addView(titleRow)
            texts.addView(sub)

            val sw = SwitchMaterial(this).apply {
                isChecked = blockedSet.contains(app.packageName)
                thumbTintList = thumbColors
                trackTintList = trackColors
                setOnCheckedChangeListener { _, isChecked ->
                    val current = prefs.customBlockedPackages.toMutableSet()
                    if (isChecked) current.add(app.packageName) else current.remove(app.packageName)
                    prefs.customBlockedPackages = current
                    if (LocalShieldVpnService.isRunning) startShield()
                }
            }

            row.addView(iconView)
            row.addView(texts)
            row.addView(sw)
            card.addView(row)
            container.addView(card)
        }
    }

    private fun renderLogCards() {
        val container = binding.llLogContainer
        container.removeAllViews()
        val events = BlockedEventLog.snapshotList(15)
        if (events.isEmpty()) {
            binding.tvLiveLog.visibility = View.VISIBLE
            return
        }
        binding.tvLiveLog.visibility = View.GONE
        val dp = resources.displayMetrics.density
        for (ev in events) {
            val card = MaterialCardView(this).apply {
                radius = 14 * dp
                cardElevation = 0f
                strokeWidth = (1 * dp).toInt()
                strokeColor = ContextCompat.getColor(this@MainActivity, R.color.border_subtle)
                setCardBackgroundColor(ContextCompat.getColor(this@MainActivity, R.color.surface))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = (7 * dp).toInt() }
            }
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding((14 * dp).toInt(), (10 * dp).toInt(), (14 * dp).toInt(), (10 * dp).toInt())
            }
            val col = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            col.addView(TextView(this).apply {
                text = ev.target
                textSize = 13f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_primary))
            })
            col.addView(TextView(this).apply {
                text = "${ev.time} · ${ev.detail}"
                textSize = 11.5f
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_secondary))
            })
            val tag = TextView(this).apply {
                text = "Закрыто"
                textSize = 10.5f
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.danger_red))
                setBackgroundResource(R.drawable.bg_badge_danger)
                setPadding((9 * dp).toInt(), (4 * dp).toInt(), (9 * dp).toInt(), (4 * dp).toInt())
            }
            row.addView(col)
            row.addView(tag)
            card.addView(row)
            container.addView(card)
        }
    }

    private fun ensureVpnAndStart() {
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            vpnPermissionLauncher.launch(prepare)
        } else {
            startShield()
        }
    }

    private fun saveSettings() {
        prefs.blockAssistant = binding.swAssistant.isChecked
        prefs.blockRemoteApps = binding.swRemoteApps.isChecked
        prefs.autoStartOnBoot = binding.swAutoBoot.isChecked
        prefs.autoScanNewApps = binding.swAutoScanNewApps.isChecked
    }

    private fun startShield() {
        val intent = Intent(this, LocalShieldVpnService::class.java).apply {
            action = LocalShieldVpnService.ACTION_START
        }
        ContextCompat.startForegroundService(this, intent)
        uiHandler.removeCallbacks(statsUpdater)
        uiHandler.postDelayed(statsUpdater, 350L)
    }

    private fun updateStatus() {
        val active = LocalShieldVpnService.isRunning
        if (active) {
            val isIsolation = prefs.mode == ShieldPrefs.MODE_ISOLATION
            binding.tvStatus.text = if (isIsolation) "Интернет отключён" else "Защита работает"
            binding.tvHeroDesc.text = if (isIsolation) {
                "Ни одно приложение не может выйти в сеть."
            } else {
                "Нежелательные подключения и удалённый доступ заблокированы."
            }
            binding.shieldCircle.setBackgroundResource(
                if (isIsolation) R.drawable.bg_shield_isolation else R.drawable.bg_shield_active
            )
            binding.ivHeroShield.setImageResource(
                if (isIsolation) R.drawable.ic_shield_lock else R.drawable.ic_shield_check
            )
            binding.cardHero.strokeColor = ContextCompat.getColor(
                this,
                if (isIsolation) R.color.danger_red_border else R.color.safe_green_border
            )
            binding.btnToggle.text = getString(R.string.btn_disable)
        } else {
            binding.tvStatus.text = "Защита выключена"
            binding.tvHeroDesc.text = "Нажмите кнопку ниже — приложение заблокирует нежелательные подключения."
            binding.shieldCircle.setBackgroundResource(R.drawable.bg_shield_idle)
            binding.ivHeroShield.setImageResource(R.drawable.ic_shield)
            binding.cardHero.strokeColor = ContextCompat.getColor(this, R.color.border_subtle)
            binding.btnToggle.text = getString(R.string.btn_enable)
        }

        val leftMs = SilenceTimerReceiver.remainingMillis(this)
        if (leftMs > 0L) {
            val totalSec = leftMs / 1000L
            val mm = totalSec / 60L
            val ss = totalSec % 60L
            binding.tvTimerStatus.text = String.format("Интернет вернётся через %02d:%02d", mm, ss)
            binding.btnTimerCancel.visibility = View.VISIBLE
        } else {
            binding.tvTimerStatus.text = "Отключить весь интернет на время:"
            binding.btnTimerCancel.visibility = View.GONE
        }

        val pkts = LocalShieldVpnService.blockedPackets.get()
        binding.tvStats.text = "Остановлено попыток: $pkts"
        if (binding.panelLog.visibility == View.VISIBLE) {
            renderLogCards()
        }
    }

    override fun onResume() {
        super.onResume()
        updateStatus()
        if (LocalShieldVpnService.isRunning || SilenceTimerReceiver.isActive(this)) {
            uiHandler.postDelayed(statsUpdater, 1000L)
        }
    }

    override fun onPause() {
        uiHandler.removeCallbacks(statsUpdater)
        super.onPause()
    }
}
