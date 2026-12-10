package com.privacychecker.core.database

import com.privacychecker.core.model.*
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RedactedReportExporterTest {

    private fun sampleFlow() = FlowObservation(
        uid = 10245,
        packageName = "com.example.sample",
        attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
        protocol = TransportProtocol.TCP,
        ipFamily = IpFamily.IPV4,
        sourceIp = "10.215.0.2",
        sourcePort = 43210,
        destinationIp = "93.184.216.34",
        destinationPort = 443,
        hostname = "analytics.example.com",
        hostnameEvidence = HostnameEvidenceType.TLS_SNI,
        decision = FlowDecision.ALLOWED,
        decisionReason = "Default allow",
        bytesOut = 512,
        bytesIn = 1024,
        hitCount = 3,
        windowStartEpochMs = 1_700_000_000_000L,
        windowEndEpochMs = 1_700_000_060_000L
    )

    @Test
    fun `default export redacts local ips timestamps and destinations`() {
        val json = RedactedReportExporter.buildReportJson(
            flows = listOf(sampleFlow()),
            options = ExportRedactionOptions(),
            exportedAtEpochMs = 1_700_000_120_000L
        )
        assertFalse(json.contains("10.215.0.2"))
        assertFalse(json.contains("93.184.216.34"))
        assertFalse(json.contains("analytics.example.com"))
        assertFalse(json.contains("1700000000000"))
        assertTrue(json.contains("[REDACTED_LOCAL_IP]"))
        assertTrue(json.contains("[REDACTED_HOST]"))
        assertTrue(json.contains("[REDACTED_TIMESTAMP]"))
        assertTrue(json.contains("93.184.x.x"))
    }

    @Test
    fun `opt-in export reveals selected unredacted fields`() {
        val json = RedactedReportExporter.buildReportJson(
            flows = listOf(sampleFlow()),
            options = ExportRedactionOptions(
                redactLocalIps = true,
                redactTimestamps = false,
                redactDestinations = false
            ),
            exportedAtEpochMs = 1_700_000_120_000L
        )
        assertFalse(json.contains("10.215.0.2"))
        assertTrue(json.contains("93.184.216.34"))
        assertTrue(json.contains("analytics.example.com"))
        assertTrue(json.contains("1700000000000"))
    }

    @Test
    fun `ipv6 destination redaction hides host interface suffix and loopback`() {
        val v6Flow = sampleFlow().copy(
            ipFamily = IpFamily.IPV6,
            sourceIp = "fd00:215::2",
            destinationIp = "2001:0db8:85a3::8a2e:0370:7334"
        )
        val loopbackFlow = sampleFlow().copy(
            ipFamily = IpFamily.IPV6,
            sourceIp = "::1",
            destinationIp = "::1"
        )
        val json = RedactedReportExporter.buildReportJson(
            flows = listOf(v6Flow, loopbackFlow),
            options = ExportRedactionOptions(),
            exportedAtEpochMs = 1_700_000_120_000L
        )
        assertFalse(json.contains("7334"))
        assertFalse(json.contains("85a3"))
        assertTrue(json.contains("2001:0db8::/32[REDACTED]"))
        assertTrue(json.contains("[REDACTED_IPV6]"))
    }
}
