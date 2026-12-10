package com.privacychecker.core.tunnel

import com.privacychecker.core.model.IpFamily
import com.privacychecker.core.model.TransportProtocol
import java.net.InetAddress
import java.nio.ByteBuffer

data class ParsedIpTransportPacket(
    val ipFamily: IpFamily,
    val protocol: TransportProtocol,
    val protocolNumber: Int,
    val srcIpBytes: ByteArray,
    val dstIpBytes: ByteArray,
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,
    val dstPort: Int,
    val tcpFlags: Int,
    val tcpSeq: Long,
    val tcpAck: Long,
    val payloadOffset: Int,
    val payloadLength: Int
)

/**
 * Bounds-checked IPv4/IPv6 + TCP/UDP packet parser and builder with RFC-compliant pseudo-header checksums.
 */
object PacketCodec {
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    fun parse(packet: ByteArray, length: Int = packet.size): ParsedIpTransportPacket? {
        if (length <= 0 || length > packet.size) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4(packet, length)
            6 -> parseIpv6(packet, length)
            else -> null
        }
    }

    private fun parseIpv4(packet: ByteArray, length: Int): ParsedIpTransportPacket? {
        if (length < 20) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        val totalLen = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        val packetEnd = minOf(length, if (totalLen >= ihl) totalLen else length)
        if (ihl < 20 || packetEnd < ihl) return null

        val protoNum = packet[9].toInt() and 0xFF
        if (protoNum != PROTO_TCP && protoNum != PROTO_UDP) return null

        val srcBytes = packet.copyOfRange(12, 16)
        val dstBytes = packet.copyOfRange(16, 20)
        val srcIp = InetAddress.getByAddress(srcBytes).hostAddress ?: return null
        val dstIp = InetAddress.getByAddress(dstBytes).hostAddress ?: return null

        return parseTransport(
            ipFamily = IpFamily.IPV4,
            protoNum = protoNum,
            srcIpBytes = srcBytes,
            dstIpBytes = dstBytes,
            srcIp = srcIp,
            dstIp = dstIp,
            packet = packet,
            transportOff = ihl,
            packetEnd = packetEnd
        )
    }

    private fun parseIpv6(packet: ByteArray, length: Int): ParsedIpTransportPacket? {
        if (length < 40) return null
        val payloadLen = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
        val packetEnd = minOf(length, 40 + payloadLen)
        var nextHeader = packet[6].toInt() and 0xFF
        var offset = 40

        // Skip standard hop-by-hop (0), routing (43), destination options (60) extension headers safely.
        var extGuard = 0
        while ((nextHeader == 0 || nextHeader == 43 || nextHeader == 60) && extGuard++ < 4) {
            if (offset + 2 > packetEnd) return null
            val hdrNext = packet[offset].toInt() and 0xFF
            val hdrLen = ((packet[offset + 1].toInt() and 0xFF) + 1) * 8
            if (offset + hdrLen > packetEnd) return null
            nextHeader = hdrNext
            offset += hdrLen
        }

        if (nextHeader != PROTO_TCP && nextHeader != PROTO_UDP) return null
        val srcBytes = packet.copyOfRange(8, 24)
        val dstBytes = packet.copyOfRange(24, 40)
        val srcIp = InetAddress.getByAddress(srcBytes).hostAddress ?: return null
        val dstIp = InetAddress.getByAddress(dstBytes).hostAddress ?: return null

        return parseTransport(
            ipFamily = IpFamily.IPV6,
            protoNum = nextHeader,
            srcIpBytes = srcBytes,
            dstIpBytes = dstBytes,
            srcIp = srcIp,
            dstIp = dstIp,
            packet = packet,
            transportOff = offset,
            packetEnd = packetEnd
        )
    }

    private fun parseTransport(
        ipFamily: IpFamily,
        protoNum: Int,
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        srcIp: String,
        dstIp: String,
        packet: ByteArray,
        transportOff: Int,
        packetEnd: Int
    ): ParsedIpTransportPacket? {
        if (packetEnd < transportOff + 8) return null
        val srcPort = ((packet[transportOff].toInt() and 0xFF) shl 8) or (packet[transportOff + 1].toInt() and 0xFF)
        val dstPort = ((packet[transportOff + 2].toInt() and 0xFF) shl 8) or (packet[transportOff + 3].toInt() and 0xFF)

        return if (protoNum == PROTO_TCP) {
            if (packetEnd < transportOff + 20) return null
            val dataOff = ((packet[transportOff + 12].toInt() ushr 4) and 0x0F) * 4
            if (dataOff < 20 || transportOff + dataOff > packetEnd) return null
            val flags = packet[transportOff + 13].toInt() and 0xFF
            val buf = ByteBuffer.wrap(packet)
            val seq = buf.getInt(transportOff + 4).toLong() and 0xFFFFFFFFL
            val ack = buf.getInt(transportOff + 8).toLong() and 0xFFFFFFFFL
            val payloadOff = transportOff + dataOff
            ParsedIpTransportPacket(
                ipFamily = ipFamily,
                protocol = TransportProtocol.TCP,
                protocolNumber = PROTO_TCP,
                srcIpBytes = srcIpBytes,
                dstIpBytes = dstIpBytes,
                srcIp = srcIp,
                dstIp = dstIp,
                srcPort = srcPort,
                dstPort = dstPort,
                tcpFlags = flags,
                tcpSeq = seq,
                tcpAck = ack,
                payloadOffset = payloadOff,
                payloadLength = maxOf(0, packetEnd - payloadOff)
            )
        } else {
            val udpLen = ((packet[transportOff + 4].toInt() and 0xFF) shl 8) or (packet[transportOff + 5].toInt() and 0xFF)
            val udpEnd = minOf(packetEnd, transportOff + maxOf(8, udpLen))
            val payloadOff = transportOff + 8
            ParsedIpTransportPacket(
                ipFamily = ipFamily,
                protocol = TransportProtocol.UDP,
                protocolNumber = PROTO_UDP,
                srcIpBytes = srcIpBytes,
                dstIpBytes = dstIpBytes,
                srcIp = srcIp,
                dstIp = dstIp,
                srcPort = srcPort,
                dstPort = dstPort,
                tcpFlags = 0,
                tcpSeq = 0L,
                tcpAck = 0L,
                payloadOffset = payloadOff,
                payloadLength = maxOf(0, udpEnd - payloadOff)
            )
        }
    }

    fun buildUdpPacket(
        ipFamily: IpFamily,
        srcIpBytes: ByteArray,
        srcPort: Int,
        dstIpBytes: ByteArray,
        dstPort: Int,
        payload: ByteArray,
        payloadLength: Int = payload.size,
        ipId: Int = 1
    ): ByteArray {
        val ipHeaderLen = if (ipFamily == IpFamily.IPV4) 20 else 40
        val udpLen = 8 + payloadLength
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out)

        writeIpHeader(
            out = out,
            buf = buf,
            ipFamily = ipFamily,
            protocolNumber = PROTO_UDP,
            transportLen = udpLen,
            srcIpBytes = srcIpBytes,
            dstIpBytes = dstIpBytes,
            ipId = ipId
        )

        buf.putShort(ipHeaderLen, srcPort.toShort())
        buf.putShort(ipHeaderLen + 2, dstPort.toShort())
        buf.putShort(ipHeaderLen + 4, udpLen.toShort())
        buf.putShort(ipHeaderLen + 6, 0)
        if (payloadLength > 0) {
            System.arraycopy(payload, 0, out, ipHeaderLen + 8, payloadLength)
        }

        val csum = computeTransportChecksum(
            ipFamily = ipFamily,
            protocolNumber = PROTO_UDP,
            srcIpBytes = srcIpBytes,
            dstIpBytes = dstIpBytes,
            segment = out,
            segmentOffset = ipHeaderLen,
            segmentLength = udpLen
        )
        buf.putShort(ipHeaderLen + 6, (if (csum == 0) 0xFFFF else csum).toShort())
        return out
    }

    fun buildTcpPacket(
        ipFamily: IpFamily,
        srcIpBytes: ByteArray,
        srcPort: Int,
        dstIpBytes: ByteArray,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        payload: ByteArray = ByteArray(0),
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size,
        mssOption: Int? = null,
        windowSize: Int = 65535,
        ipId: Int = 1
    ): ByteArray {
        val ipHeaderLen = if (ipFamily == IpFamily.IPV4) 20 else 40
        val tcpHeaderLen = if (mssOption != null) 24 else 20
        val tcpTotalLen = tcpHeaderLen + payloadLength
        val totalLen = ipHeaderLen + tcpTotalLen
        val out = ByteArray(totalLen)
        val buf = ByteBuffer.wrap(out)

        writeIpHeader(
            out = out,
            buf = buf,
            ipFamily = ipFamily,
            protocolNumber = PROTO_TCP,
            transportLen = tcpTotalLen,
            srcIpBytes = srcIpBytes,
            dstIpBytes = dstIpBytes,
            ipId = ipId
        )

        buf.putShort(ipHeaderLen, srcPort.toShort())
        buf.putShort(ipHeaderLen + 2, dstPort.toShort())
        buf.putInt(ipHeaderLen + 4, seqNum.toInt())
        buf.putInt(ipHeaderLen + 8, ackNum.toInt())
        out[ipHeaderLen + 12] = ((tcpHeaderLen / 4) shl 4).toByte()
        out[ipHeaderLen + 13] = (flags and 0xFF).toByte()
        buf.putShort(ipHeaderLen + 14, (windowSize and 0xFFFF).toShort())
        buf.putShort(ipHeaderLen + 16, 0)
        buf.putShort(ipHeaderLen + 18, 0)

        if (mssOption != null) {
            out[ipHeaderLen + 20] = 0x02
            out[ipHeaderLen + 21] = 0x04
            buf.putShort(ipHeaderLen + 22, (mssOption and 0xFFFF).toShort())
        }
        if (payloadLength > 0) {
            System.arraycopy(payload, payloadOffset, out, ipHeaderLen + tcpHeaderLen, payloadLength)
        }

        val csum = computeTransportChecksum(
            ipFamily = ipFamily,
            protocolNumber = PROTO_TCP,
            srcIpBytes = srcIpBytes,
            dstIpBytes = dstIpBytes,
            segment = out,
            segmentOffset = ipHeaderLen,
            segmentLength = tcpTotalLen
        )
        buf.putShort(ipHeaderLen + 16, csum.toShort())
        return out
    }

    private fun writeIpHeader(
        out: ByteArray,
        buf: ByteBuffer,
        ipFamily: IpFamily,
        protocolNumber: Int,
        transportLen: Int,
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        ipId: Int
    ) {
        if (ipFamily == IpFamily.IPV4) {
            val totalLen = 20 + transportLen
            out[0] = 0x45
            out[1] = 0x00
            buf.putShort(2, totalLen.toShort())
            buf.putShort(4, (ipId and 0xFFFF).toShort())
            buf.putShort(6, 0x4000.toShort()) // DF
            out[8] = 64
            out[9] = protocolNumber.toByte()
            buf.putShort(10, 0)
            srcIpBytes.copyInto(out, 12, 0, 4)
            dstIpBytes.copyInto(out, 16, 0, 4)
            buf.putShort(10, ipv4HeaderChecksum(out).toShort())
        } else {
            buf.putInt(0, 0x60000000)
            buf.putShort(4, transportLen.toShort())
            out[6] = protocolNumber.toByte()
            out[7] = 64
            srcIpBytes.copyInto(out, 8, 0, 16)
            dstIpBytes.copyInto(out, 24, 0, 16)
        }
    }

    fun ipv4HeaderChecksum(header: ByteArray, offset: Int = 0): Int {
        var sum = 0
        for (i in 0 until 20 step 2) {
            if (i == 10) continue
            val word = ((header[offset + i].toInt() and 0xFF) shl 8) or (header[offset + i + 1].toInt() and 0xFF)
            sum += word
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    fun computeTransportChecksum(
        ipFamily: IpFamily,
        protocolNumber: Int,
        srcIpBytes: ByteArray,
        dstIpBytes: ByteArray,
        segment: ByteArray,
        segmentOffset: Int,
        segmentLength: Int
    ): Int {
        var sum = 0L

        fun addWords(bytes: ByteArray, off: Int, len: Int) {
            var i = 0
            while (i + 1 < len) {
                sum += ((bytes[off + i].toInt() and 0xFF) shl 8) or (bytes[off + i + 1].toInt() and 0xFF)
                i += 2
            }
            if (i < len) {
                sum += (bytes[off + i].toInt() and 0xFF) shl 8
            }
        }

        if (ipFamily == IpFamily.IPV4) {
            addWords(srcIpBytes, 0, 4)
            addWords(dstIpBytes, 0, 4)
            sum += (protocolNumber and 0xFF).toLong()
            sum += (segmentLength and 0xFFFF).toLong()
        } else {
            addWords(srcIpBytes, 0, 16)
            addWords(dstIpBytes, 0, 16)
            sum += ((segmentLength ushr 16) and 0xFFFF).toLong()
            sum += (segmentLength and 0xFFFF).toLong()
            sum += (protocolNumber and 0xFF).toLong()
        }

        addWords(segment, segmentOffset, segmentLength)

        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }
}
