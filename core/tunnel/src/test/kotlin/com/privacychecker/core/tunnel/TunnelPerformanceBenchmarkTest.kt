package com.privacychecker.core.tunnel

import com.privacychecker.core.model.*
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class TunnelPerformanceBenchmarkTest {

    @Test
    fun ruleEvaluationAndPacketCodec_meetHostLatencyAndThroughputBudgets() {
        val rules = (1..25).map { i ->
            FirewallRule(
                id = "r-$i",
                scope = if (i % 5 == 0) RuleScope.DEVICE_WIDE else RuleScope.APP_SPECIFIC,
                targetType = if (i % 2 == 0) RuleTargetType.SUBDOMAIN else RuleTargetType.EXACT_HOST,
                packageName = if (i % 5 == 0) null else "com.example.app$i",
                targetValue = "tracker$i.example.com",
                enabled = true,
                createdAtEpochMs = 1_700_000_000_000L,
                reason = "Bench rule $i"
            )
        }

        // Warmup
        repeat(500) {
            FirewallRuleEngine.evaluate(
                rules = rules,
                packageName = "com.example.app10",
                attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
                destinationIp = "93.184.216.34",
                hostname = "api.tracker10.example.com",
                hostnameEvidence = HostnameEvidenceType.TLS_SNI,
                nowEpochMs = 1_700_000_010_000L,
                nowElapsedMs = 50_000L
            )
        }

        val ruleLatenciesNs = LongArray(5_000)
        for (i in ruleLatenciesNs.indices) {
            val t0 = System.nanoTime()
            val res = FirewallRuleEngine.evaluate(
                rules = rules,
                packageName = "com.example.app10",
                attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
                destinationIp = "93.184.216.34",
                hostname = "api.tracker10.example.com",
                hostnameEvidence = HostnameEvidenceType.TLS_SNI,
                nowEpochMs = 1_700_000_010_000L,
                nowElapsedMs = 50_000L
            )
            ruleLatenciesNs[i] = System.nanoTime() - t0
            assertTrue(res.blocked)
        }
        ruleLatenciesNs.sort()
        val medianUs = ruleLatenciesNs[ruleLatenciesNs.size / 2] / 1_000.0
        val p95Us = ruleLatenciesNs[(ruleLatenciesNs.size * 95) / 100] / 1_000.0

        val srcIp = InetAddress.getByName("10.215.0.2").address
        val dstIp = InetAddress.getByName("93.184.216.34").address
        val payload = ByteArray(1024) { 0x41 }
        val tStart = System.nanoTime()
        var totalBytes = 0L
        repeat(2_000) { idx ->
            val pkt = PacketCodec.buildTcpPacket(
                ipFamily = IpFamily.IPV4,
                srcIpBytes = srcIp,
                srcPort = 40000 + (idx % 1000),
                dstIpBytes = dstIp,
                dstPort = 443,
                seqNum = 1000L + idx,
                ackNum = 1L,
                flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
                payload = payload,
                payloadOffset = 0,
                payloadLength = payload.size
            )
            val parsed = PacketCodec.parse(pkt, pkt.size)
            assertTrue(parsed != null && parsed.payloadLength == 1024)
            totalBytes += pkt.size
        }
        val elapsedSec = (System.nanoTime() - tStart) / 1_000_000_000.0
        val mbPerSec = (totalBytes / (1024.0 * 1024.0)) / elapsedSec.coerceAtLeast(0.0001)

        println("BENCHMARK: rule_eval_median_us=$medianUs rule_eval_p95_us=$p95Us packet_codec_mb_s=$mbPerSec")
        assertTrue("Rule evaluation p95 too high: $p95Us us", p95Us < 5_000.0)
        assertTrue("PacketCodec throughput too low: $mbPerSec MB/s", mbPerSec > 5.0)
    }
}
