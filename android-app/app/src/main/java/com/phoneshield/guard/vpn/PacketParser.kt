package com.phoneshield.guard.vpn

import java.nio.ByteBuffer

data class ParsedPacket(
    val protocol: String,
    val destIp: String,
    val destPort: Int,
    val domain: String? = null
)

/**
 * Лёгкий локальный парсер заголовков IPv4 / TCP / UDP / DNS.
 * Позволяет видеть в живом журнале, куда именно пыталось подключиться
 * заблокированное приложение (IP, порт, DNS-домен), без отправки данных наружу.
 */
object PacketParser {

    fun parse(buffer: ByteArray, length: Int): ParsedPacket? {
        if (length < 20) return null
        val version = (buffer[0].toInt() ushr 4) and 0x0F
        if (version != 4) {
            return ParsedPacket(
                protocol = "IPv$version",
                destIp = "IPv6",
                destPort = 0
            )
        }

        val ihl = (buffer[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null

        val protoNum = buffer[9].toInt() and 0xFF
        val destIp = "${buffer[16].toInt() and 0xFF}.${buffer[17].toInt() and 0xFF}." +
            "${buffer[18].toInt() and 0xFF}.${buffer[19].toInt() and 0xFF}"

        return when (protoNum) {
            6 -> { // TCP
                if (length < ihl + 4) return ParsedPacket("TCP", destIp, 0)
                val destPort = readUInt16(buffer, ihl + 2)
                ParsedPacket("TCP", destIp, destPort)
            }
            17 -> { // UDP
                if (length < ihl + 8) return ParsedPacket("UDP", destIp, 0)
                val destPort = readUInt16(buffer, ihl + 2)
                val domain = if (destPort == 53) parseDnsQueryDomain(buffer, ihl + 8, length) else null
                ParsedPacket(if (domain != null) "DNS" else "UDP", destIp, destPort, domain)
            }
            1 -> ParsedPacket("ICMP", destIp, 0)
            else -> ParsedPacket("P$protoNum", destIp, 0)
        }
    }

    private fun readUInt16(buf: ByteArray, offset: Int): Int {
        return ByteBuffer.wrap(buf, offset, 2).short.toInt() and 0xFFFF
    }

    private fun parseDnsQueryDomain(buf: ByteArray, start: Int, limit: Int): String? {
        // DNS-заголовок занимает 12 байт
        val qStart = start + 12
        if (qStart >= limit) return null
        val sb = StringBuilder()
        var pos = qStart
        var safety = 0
        while (pos < limit && safety++ < 64) {
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) break
            // Сжатые указатели (0xC0) в вопросе не разбираем
            if ((len and 0xC0) == 0xC0) break
            pos++
            if (pos + len > limit) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) {
                sb.append((buf[pos + i].toInt() and 0xFF).toChar())
            }
            pos += len
        }
        return if (sb.isNotEmpty()) sb.toString() else null
    }
}
