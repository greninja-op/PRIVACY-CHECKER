package com.privacychecker.core.tunnel

import com.privacychecker.core.model.IpFamily
import com.privacychecker.core.model.TransportProtocol
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress

class PacketParsersTest {

    @Test
    fun `extracts visible SNI from synthetic TLS ClientHello`() {
        val host = "api.privacy-test.example"
        val sniHostBytes = host.toByteArray(Charsets.US_ASCII)

        // SNI extension payload: listLen(2) + type(1)=0 + nameLen(2) + host
        val sniExtData = ByteArrayOutputStream().apply {
            val entryLen = 3 + sniHostBytes.size
            write((entryLen ushr 8) and 0xFF)
            write(entryLen and 0xFF)
            write(0)
            write((sniHostBytes.size ushr 8) and 0xFF)
            write(sniHostBytes.size and 0xFF)
            write(sniHostBytes)
        }.toByteArray()

        // Extension block: type(2)=0x0000 + len(2) + sniExtData
        val extensions = ByteArrayOutputStream().apply {
            write(0x00); write(0x00)
            write((sniExtData.size ushr 8) and 0xFF)
            write(sniExtData.size and 0xFF)
            write(sniExtData)
        }.toByteArray()

        // ClientHello body: version(2) + random(32) + sidLen(1)=0 + csLen(2)=2 + cs(2) + compLen(1)=1 + comp(1)=0 + extTotalLen(2) + extensions
        val chBody = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // TLS 1.2
            write(ByteArray(32)) // random
            write(0) // session_id_len
            write(0); write(2); write(0x13); write(0x01) // cipher suites
            write(1); write(0) // compression
            write((extensions.size ushr 8) and 0xFF)
            write(extensions.size and 0xFF)
            write(extensions)
        }.toByteArray()

        val handshake = ByteArrayOutputStream().apply {
            write(0x01) // ClientHello
            write((chBody.size ushr 16) and 0xFF)
            write((chBody.size ushr 8) and 0xFF)
            write(chBody.size and 0xFF)
            write(chBody)
        }.toByteArray()

        val record = ByteArrayOutputStream().apply {
            write(0x16) // Handshake
            write(0x03); write(0x01)
            write((handshake.size ushr 8) and 0xFF)
            write(handshake.size and 0xFF)
            write(handshake)
        }.toByteArray()

        val parsed = TlsClientHelloParser.extractSni(record)
        assertNotNull(parsed)
        assertEquals(host, parsed?.serverName)
        assertFalse(parsed?.echExtensionObserved == true)
    }

    @Test
    fun `malformed or truncated TLS packets return null safely`() {
        assertNull(TlsClientHelloParser.extractSni(byteArrayOf(0x16, 0x03)))
        assertNull(TlsClientHelloParser.extractSni(byteArrayOf(0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5)))
    }

    @Test
    fun `parses DNS query name and A record response`() {
        // Minimal DNS response for "a.test" -> 203.0.113.5 TTL 60
        val dns = ByteArrayOutputStream().apply {
            // Header: id(2), flags(2)=0x8180, qd=1, an=1, ns=0, ar=0
            write(0x12); write(0x34)
            write(0x81); write(0x80)
            write(0x00); write(0x01)
            write(0x00); write(0x01)
            write(0x00); write(0x00)
            write(0x00); write(0x00)
            // QNAME: 1 'a' 4 't','e','s','t' 0
            write(1); write('a'.code)
            write(4); write("test".toByteArray())
            write(0)
            // QTYPE=A(1), QCLASS=IN(1)
            write(0); write(1); write(0); write(1)
            // Answer NAME pointer 0xC00C
            write(0xC0); write(0x0C)
            // TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, RDATA=203.0.113.5
            write(0); write(1); write(0); write(1)
            write(0); write(0); write(0); write(60)
            write(0); write(4)
            write(203); write(0); write(113); write(5)
        }.toByteArray()

        assertEquals("a.test", DnsPacketParser.parseQueryName(dns))
        val parsed = DnsPacketParser.parseResponseAnswers(dns)
        assertNotNull(parsed)
        assertEquals("a.test", parsed?.qname)
        assertEquals(listOf("203.0.113.5"), parsed?.resolvedIps)
        assertEquals(60L, parsed?.ttlSeconds)
    }

    @Test
    fun `builds and round-trip parses IPv4 TCP and IPv6 UDP packets with valid checksums`() {
        val src4 = InetAddress.getByName("10.215.0.2").address
        val dst4 = InetAddress.getByName("93.184.216.34").address
        val payload = "GET / HTTP/1.1\r\n\r\n".toByteArray()

        val tcp4 = PacketCodec.buildTcpPacket(
            ipFamily = IpFamily.IPV4,
            srcIpBytes = src4,
            srcPort = 54321,
            dstIpBytes = dst4,
            dstPort = 443,
            seqNum = 0x12345678L,
            ackNum = 0x9ABCDEF0L,
            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
            payload = payload
        )
        val parsedTcp = PacketCodec.parse(tcp4)
        assertNotNull(parsedTcp)
        assertEquals(IpFamily.IPV4, parsedTcp?.ipFamily)
        assertEquals(TransportProtocol.TCP, parsedTcp?.protocol)
        assertEquals(54321, parsedTcp?.srcPort)
        assertEquals(443, parsedTcp?.dstPort)
        assertEquals(0x12345678L, parsedTcp?.tcpSeq)
        assertEquals(0x9ABCDEF0L, parsedTcp?.tcpAck)
        assertEquals(payload.size, parsedTcp?.payloadLength)
        // IPv4 header checksum over full header including checksum field must be 0 in 1's complement;
        // verify transport checksum over full segment equals 0 when re-computed including checksum field.
        val tcpVerify = PacketCodec.computeTransportChecksum(
            IpFamily.IPV4, PacketCodec.PROTO_TCP, src4, dst4, tcp4, 20, tcp4.size - 20
        )
        assertEquals(0, tcpVerify)

        val src6 = InetAddress.getByName("fd00:215::2").address
        val dst6 = InetAddress.getByName("2606:4700:4700::1111").address
        val udpPayload = byteArrayOf(1, 2, 3, 4, 5)
        val udp6 = PacketCodec.buildUdpPacket(
            ipFamily = IpFamily.IPV6,
            srcIpBytes = src6,
            srcPort = 40000,
            dstIpBytes = dst6,
            dstPort = 53,
            payload = udpPayload
        )
        val parsedUdp6 = PacketCodec.parse(udp6)
        assertNotNull(parsedUdp6)
        assertEquals(IpFamily.IPV6, parsedUdp6?.ipFamily)
        assertEquals(TransportProtocol.UDP, parsedUdp6?.protocol)
        assertEquals(40000, parsedUdp6?.srcPort)
        assertEquals(53, parsedUdp6?.dstPort)
        assertEquals(5, parsedUdp6?.payloadLength)
        val udp6Verify = PacketCodec.computeTransportChecksum(
            IpFamily.IPV6, PacketCodec.PROTO_UDP, src6, dst6, udp6, 40, udp6.size - 40
        )
        assertEquals(0, udp6Verify)
    }

    @Test
    fun `detects TLS ECH extension without claiming inner SNI`() {
        // Extension 0xfe0d (ECH) with 4-byte dummy body
        val extensions = ByteArrayOutputStream().apply {
            write(0xFE); write(0x0D)
            write(0x00); write(0x04)
            write(1); write(2); write(3); write(4)
        }.toByteArray()
        val chBody = ByteArrayOutputStream().apply {
            write(0x03); write(0x03)
            write(ByteArray(32))
            write(0)
            write(0); write(2); write(0x13); write(0x01)
            write(1); write(0)
            write((extensions.size ushr 8) and 0xFF)
            write(extensions.size and 0xFF)
            write(extensions)
        }.toByteArray()
        val handshake = ByteArrayOutputStream().apply {
            write(0x01)
            write((chBody.size ushr 16) and 0xFF)
            write((chBody.size ushr 8) and 0xFF)
            write(chBody.size and 0xFF)
            write(chBody)
        }.toByteArray()
        val record = ByteArrayOutputStream().apply {
            write(0x16); write(0x03); write(0x01)
            write((handshake.size ushr 8) and 0xFF)
            write(handshake.size and 0xFF)
            write(handshake)
        }.toByteArray()

        val parsed = TlsClientHelloParser.extractSni(record)
        assertNotNull(parsed)
        assertNull(parsed?.serverName)
        assertTrue(parsed?.echExtensionObserved == true)
    }
}
