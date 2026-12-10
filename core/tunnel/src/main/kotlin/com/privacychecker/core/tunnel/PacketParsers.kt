package com.privacychecker.core.tunnel

import java.net.InetAddress
import java.nio.ByteBuffer

/**
 * Bounds-checked pure-Kotlin parser for TLS ClientHello SNI and DNS queries/answers.
 * Returns null whenever SNI is absent, encrypted (ECH), fragmented, or malformed.
 */
object TlsClientHelloParser {
    private const val CONTENT_TYPE_HANDSHAKE = 0x16
    private const val HANDSHAKE_CLIENT_HELLO = 0x01
    private const val EXT_SERVER_NAME = 0x0000
    private const val EXT_ENCRYPTED_CLIENT_HELLO = 0xfe0d

    data class TlsInspectionResult(
        val serverName: String?,
        val echExtensionObserved: Boolean
    )

    fun extractSni(payload: ByteArray, offset: Int = 0, length: Int = payload.size - offset): TlsInspectionResult? {
        if (offset < 0 || length < 5 || offset + length > payload.size) return null
        if ((payload[offset].toInt() and 0xFF) != CONTENT_TYPE_HANDSHAKE) return null

        val recordLen = ((payload[offset + 3].toInt() and 0xFF) shl 8) or (payload[offset + 4].toInt() and 0xFF)
        val recordEnd = minOf(offset + length, offset + 5 + recordLen)
        var pos = offset + 5
        if (pos + 4 > recordEnd) return null
        if ((payload[pos].toInt() and 0xFF) != HANDSHAKE_CLIENT_HELLO) return null

        pos += 4 // handshake header (type + 3-byte length)
        if (pos + 34 > recordEnd) return null
        pos += 2 // client_version
        pos += 32 // random

        // session_id
        val sessionIdLen = payload[pos++].toInt() and 0xFF
        pos += sessionIdLen
        if (pos + 2 > recordEnd) return null

        // cipher_suites
        val cipherSuitesLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
        pos += 2 + cipherSuitesLen
        if (pos + 1 > recordEnd) return null

        // compression_methods
        val compressionLen = payload[pos++].toInt() and 0xFF
        pos += compressionLen
        if (pos + 2 > recordEnd) return TlsInspectionResult(null, false)

        val extensionsLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
        pos += 2
        val extensionsEnd = minOf(recordEnd, pos + extensionsLen)

        var serverName: String? = null
        var echSeen = false
        while (pos + 4 <= extensionsEnd) {
            val extType = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
            val extLen = ((payload[pos + 2].toInt() and 0xFF) shl 8) or (payload[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + extLen > extensionsEnd) break

            if (extType == EXT_ENCRYPTED_CLIENT_HELLO) {
                echSeen = true
            } else if (extType == EXT_SERVER_NAME && extLen >= 5) {
                val listLen = ((payload[pos].toInt() and 0xFF) shl 8) or (payload[pos + 1].toInt() and 0xFF)
                var sPos = pos + 2
                val listEnd = minOf(pos + extLen, sPos + listLen)
                while (sPos + 3 <= listEnd) {
                    val nameType = payload[sPos].toInt() and 0xFF
                    val nameLen = ((payload[sPos + 1].toInt() and 0xFF) shl 8) or (payload[sPos + 2].toInt() and 0xFF)
                    sPos += 3
                    if (sPos + nameLen > listEnd) break
                    if (nameType == 0 && nameLen > 0) {
                        val candidate = String(payload, sPos, nameLen, Charsets.US_ASCII)
                        if (isValidHostToken(candidate)) {
                            serverName = candidate.lowercase()
                        }
                    }
                    sPos += nameLen
                }
            }
            pos += extLen
        }
        return TlsInspectionResult(serverName = serverName, echExtensionObserved = echSeen)
    }

    private fun isValidHostToken(host: String): Boolean =
        host.length in 1..253 && host.all { it.isLetterOrDigit() || it == '.' || it == '-' || it == '_' }
}

data class DnsAnswerRecord(
    val qname: String,
    val resolvedIps: List<String>,
    val ttlSeconds: Long
)

object DnsPacketParser {
    private const val TYPE_A = 1
    private const val TYPE_AAAA = 28

    fun parseQueryName(packet: ByteArray, offset: Int = 0, length: Int = packet.size - offset): String? {
        if (offset < 0 || length < 12 || offset + length > packet.size) return null
        val qdCount = ((packet[offset + 4].toInt() and 0xFF) shl 8) or (packet[offset + 5].toInt() and 0xFF)
        if (qdCount <= 0) return null
        return readDnsName(packet, offset, offset + length, offset + 12)?.first
    }

    fun parseResponseAnswers(packet: ByteArray, offset: Int = 0, length: Int = packet.size - offset): DnsAnswerRecord? {
        if (offset < 0 || length < 12 || offset + length > packet.size) return null
        val limit = offset + length
        val flags = ((packet[offset + 2].toInt() and 0xFF) shl 8) or (packet[offset + 3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        if (!isResponse) return null

        val qdCount = ((packet[offset + 4].toInt() and 0xFF) shl 8) or (packet[offset + 5].toInt() and 0xFF)
        val anCount = ((packet[offset + 6].toInt() and 0xFF) shl 8) or (packet[offset + 7].toInt() and 0xFF)
        if (anCount <= 0 || qdCount > 16 || anCount > 64) return null

        var pos = offset + 12
        var firstQname: String? = null
        repeat(qdCount) {
            val res = readDnsName(packet, offset, limit, pos) ?: return null
            if (firstQname == null) firstQname = res.first
            pos = res.second + 4 // QTYPE + QCLASS
            if (pos > limit) return null
        }

        val ips = mutableListOf<String>()
        var minTtl = Long.MAX_VALUE
        repeat(anCount) {
            val nameRes = readDnsName(packet, offset, limit, pos) ?: return@repeat
            pos = nameRes.second
            if (pos + 10 > limit) return@repeat
            val rType = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            val ttl = ByteBuffer.wrap(packet, pos + 4, 4).int.toLong() and 0xFFFFFFFFL
            val rdLength = ((packet[pos + 8].toInt() and 0xFF) shl 8) or (packet[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdLength > limit) return@repeat
            if (rType == TYPE_A && rdLength == 4) {
                val ip = InetAddress.getByAddress(packet.copyOfRange(pos, pos + 4)).hostAddress
                if (ip != null) ips += ip
                minTtl = minOf(minTtl, ttl)
            } else if (rType == TYPE_AAAA && rdLength == 16) {
                val ip = InetAddress.getByAddress(packet.copyOfRange(pos, pos + 16)).hostAddress
                if (ip != null) ips += ip
                minTtl = minOf(minTtl, ttl)
            }
            pos += rdLength
        }
        val qname = firstQname ?: return null
        if (ips.isEmpty()) return null
        return DnsAnswerRecord(qname = qname.lowercase(), resolvedIps = ips, ttlSeconds = minTtl.coerceAtLeast(1L))
    }

    private fun readDnsName(packet: ByteArray, base: Int, limit: Int, startPos: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var pos = startPos
        var jumped = false
        var nextPosAfterName = -1
        var guard = 0
        while (pos < limit && guard++ < 64) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) nextPosAfterName = pos + 1
                return labels.joinToString(".") to nextPosAfterName
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= limit) return null
                val ptr = ((len and 0x3F) shl 8) or (packet[pos + 1].toInt() and 0xFF)
                if (!jumped) nextPosAfterName = pos + 2
                jumped = true
                pos = base + ptr
            } else {
                pos++
                if (pos + len > limit) return null
                labels += String(packet, pos, len, Charsets.US_ASCII)
                pos += len
            }
        }
        return null
    }
}
