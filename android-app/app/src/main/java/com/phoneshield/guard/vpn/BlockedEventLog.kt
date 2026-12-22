package com.phoneshield.guard.vpn

import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale

data class BlockedEvent(
    val time: String,
    val target: String,
    val protocol: String,
    val detail: String
)

/**
 * Потокобезопасный кольцевой журнал перехваченных попыток соединения.
 * Хранит последние 40 записей в оперативной памяти (100% локально).
 */
object BlockedEventLog {
    private const val MAX_ENTRIES = 40
    private val entries = ArrayDeque<BlockedEvent>(MAX_ENTRIES)
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.getDefault())

    @Synchronized
    fun record(packet: ParsedPacket) {
        val ts = timeFmt.format(Date())
        val event = if (!packet.domain.isNullOrBlank()) {
            BlockedEvent(
                time = ts,
                target = packet.domain,
                protocol = "DNS",
                detail = "${packet.destIp}:${packet.destPort}"
            )
        } else if (packet.destPort > 0) {
            BlockedEvent(
                time = ts,
                target = "${packet.destIp}:${packet.destPort}",
                protocol = packet.protocol,
                detail = "Исходящее соединение"
            )
        } else {
            BlockedEvent(
                time = ts,
                target = packet.destIp,
                protocol = packet.protocol,
                detail = "Сетевой пакет"
            )
        }
        if (entries.size >= MAX_ENTRIES) {
            entries.removeLast()
        }
        entries.addFirst(event)
    }

    @Synchronized
    fun snapshotList(limit: Int = 15): List<BlockedEvent> = entries.take(limit)

    @Synchronized
    fun snapshot(limit: Int = 12): String {
        if (entries.isEmpty()) return "Пока перехваченных попыток нет."
        return entries.take(limit).joinToString("\n") {
            "${it.time} · ${it.protocol} · ${it.target}"
        }
    }

    @Synchronized
    fun clear() {
        entries.clear()
    }
}
