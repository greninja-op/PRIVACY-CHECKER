package com.privacychecker.core.database

import com.privacychecker.core.model.*
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticExportAndDeletionTest {

    @Test
    fun diagnosticReport_excludesAppInventoryRawHostsIpsAndTimestampsByDefault() {
        val health = ProtectionHealthSummary(
            headline = "Firewall running. 2 rule(s) active.",
            vpnState = VpnEnforcementState.ACTIVE_ENFORCEMENT,
            engineName = "Firestack (gVisor/netstack)",
            engineAvailable = true,
            configuredRuleRevision = 5L,
            acknowledgedRuleRevision = 5L,
            ruleApplyStatus = RuleApplyStatus.ACTIVE,
            activeRuleCount = 2,
            lockdownStatus = SystemVpnLockdownStatus.DISABLED,
            profileScope = "User 0",
            trafficFamiliesScope = "IPv4/IPv6 TCP/UDP",
            lanScope = "LAN routed",
            attributionGapCount = 1L,
            unresolvedHostCount = 1L,
            droppedDiagnosticsCount = 0L,
            recentFlowCount = 2
        )
        val flows = listOf(
            FlowObservation(
                uid = 10200,
                packageName = "com.secret.inventory.app",
                attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
                protocol = TransportProtocol.TCP,
                ipFamily = IpFamily.IPV4,
                sourceIp = "10.215.0.2",
                sourcePort = 44123,
                destinationIp = "203.0.113.77",
                destinationPort = 443,
                hostname = "private-telemetry.example.net",
                hostnameEvidence = HostnameEvidenceType.TLS_SNI,
                decision = FlowDecision.BLOCKED_HOST_RULE,
                decisionReason = "Blocked",
                bytesOut = 200L,
                bytesIn = 0L,
                hitCount = 3L,
                windowStartEpochMs = 1_765_432_100_000L,
                windowEndEpochMs = 1_765_432_199_000L
            )
        )
        val transitions = listOf(
            HealthTransitionEvent(
                id = 1L,
                reasonCode = HealthReasonCode.VPN_STARTED,
                vpnState = VpnEnforcementState.ACTIVE_ENFORCEMENT,
                detail = "Started cleanly",
                occurrenceCount = 2L,
                firstObservedEpochMs = 1_765_432_000_000L,
                lastObservedEpochMs = 1_765_432_100_000L
            )
        )

        val json = RedactedReportExporter.buildDiagnosticReportJson(
            appVersionName = "0.1.0-alpha",
            appVersionCode = 1L,
            osMajorVersion = 14,
            sdkInt = 34,
            buildVariant = "Sideload",
            health = health,
            flows = flows,
            transitions = transitions
        )

        assertTrue(json.contains("VPN_STARTED"))
        assertTrue(json.contains("\"aggregateBlockedFlows\": 3"))
        assertFalse(json.contains("com.secret.inventory.app"))
        assertFalse(json.contains("private-telemetry.example.net"))
        assertFalse(json.contains("203.0.113.77"))
        assertFalse(json.contains("10.215.0.2"))
        assertFalse(json.contains("1765432"))
    }
}
