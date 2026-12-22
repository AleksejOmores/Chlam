package com.phoneshield.guard.util

import com.phoneshield.guard.audit.PrivacyReport
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Форматирует отчёт проверки APK / приложения в читаемый текстовый файл (.txt).
 */
object ReportExporter {

    fun formatReport(report: PrivacyReport): String {
        val dateStr = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()).format(Date())
        val sb = StringBuilder()
        sb.appendLine("PhoneShield Guard — Отчёт проверки приватности")
        sb.appendLine("Дата: $dateStr")
        sb.appendLine("================================================")
        sb.appendLine("Приложение: ${report.appName}")
        sb.appendLine("Пакет: ${report.packageName}")
        sb.appendLine("Источник: ${report.sourceLabel}")
        sb.appendLine("Индекс риска: ${report.riskScore}/100")
        sb.appendLine("Выход в интернет: ${if (report.hasInternet) "Есть" else "Нет (оффлайн)"}")
        sb.appendLine("Риск утечки данных: ${if (report.canExfiltrate) "Да" else "Нет"}")
        sb.appendLine()
        sb.appendLine("Вердикт:")
        sb.appendLine(report.summaryVerdict)
        sb.appendLine()
        sb.appendLine("Проверенные разрешения:")
        for (item in report.capabilities) {
            sb.appendLine("- [${item.status}] ${item.category}: ${item.description}")
        }
        sb.appendLine("================================================")
        sb.appendLine("Отчёт сформирован локально в PhoneShield Guard (оффлайн).")
        return sb.toString()
    }

    fun suggestedFileName(report: PrivacyReport): String {
        val safeName = report.appName
            .replace(Regex("[^A-Za-zА-Яа-яЁё0-9._-]"), "_")
            .trim('_')
            .ifBlank { "app" }
            .take(32)
        return "PhoneShield_${safeName}_report.txt"
    }
}
