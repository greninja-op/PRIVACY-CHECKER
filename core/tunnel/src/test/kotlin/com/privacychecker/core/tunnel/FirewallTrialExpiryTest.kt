package com.privacychecker.core.tunnel

import com.privacychecker.core.model.*
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FirewallTrialExpiryTest {

    private fun trialRule(
        createdWall: Long = 1_700_000_000_000L,
        expiresWall: Long = 1_700_000_600_000L,
        monoCreated: Long = 100_000L,
        monoExpires: Long = 700_000L
    ) = FirewallRule(
        id = "trial-1",
        scope = RuleScope.APP_SPECIFIC,
        targetType = RuleTargetType.APP_OFFLINE,
        packageName = "com.example.app",
        targetValue = "com.example.app",
        enabled = true,
        createdAtEpochMs = createdWall,
        expiresAtEpochMs = expiresWall,
        reason = "10m guided trial",
        revision = 2L,
        trialId = "sess-1",
        monotonicCreatedElapsedMs = monoCreated,
        monotonicExpiresElapsedMs = monoExpires
    )

    @Test
    fun monotonicExpiry_disablesEnforcementEvenIfWallClockDidNotAdvance() {
        val rule = trialRule()
        val res = FirewallRuleEngine.evaluate(
            rules = listOf(rule),
            packageName = "com.example.app",
            attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
            destinationIp = "93.184.216.34",
            hostname = "example.com",
            hostnameEvidence = HostnameEvidenceType.TLS_SNI,
            nowEpochMs = 1_700_000_050_000L,
            nowElapsedMs = 700_001L
        )
        assertFalse(res.blocked)
    }

    @Test
    fun backwardWallClockSkew_expiresUncertainTrialConservatively() {
        val rule = trialRule()
        val res = FirewallRuleEngine.evaluate(
            rules = listOf(rule),
            packageName = "com.example.app",
            attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
            destinationIp = "93.184.216.34",
            hostname = "example.com",
            hostnameEvidence = HostnameEvidenceType.TLS_SNI,
            nowEpochMs = 1_699_999_000_000L, // jumped backwards before creation
            nowElapsedMs = 200_000L
        )
        assertFalse(res.blocked)
    }

    @Test
    fun monotonicResetAcrossReboot_expiresUncertainTrialConservatively() {
        val rule = trialRule(monoCreated = 500_000L, monoExpires = 1_100_000L)
        val res = FirewallRuleEngine.evaluate(
            rules = listOf(rule),
            packageName = "com.example.app",
            attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
            destinationIp = "93.184.216.34",
            hostname = "example.com",
            hostnameEvidence = HostnameEvidenceType.TLS_SNI,
            nowEpochMs = 1_700_000_100_000L,
            nowElapsedMs = 25_000L // smaller than monoCreated => reboot occurred
        )
        assertFalse(res.blocked)
    }

    @Test
    fun guidedSessionReceipt_rendersOnlyEvidenceBackedClauses() {
        val session = GuidedSession(
            sessionId = "s1",
            packageName = "com.example.msg",
            appLabel = "Messenger",
            actionLabel = "send a test message",
            phase = GuidedSessionPhase.COMPLETED,
            changeKind = GuidedChangeKind.ANDROID_SETTINGS,
            baselineWindowStartMs = 1000L,
            baselineAppVersion = "1.0",
            baselineNetworkTransport = "Wi-Fi",
            baselineCoverageLabel = "Active enforcement",
            baselinePermissionStates = mapOf("android.permission.READ_CONTACTS" to GrantState.GRANTED),
            repeatPermissionStates = mapOf("android.permission.READ_CONTACTS" to GrantState.DENIED),
            userFeatureOutcome = FeatureOutcomeStatus.WORKING,
            createdAtEpochMs = 1000L,
            updatedAtEpochMs = 2000L
        )
        val text = session.buildPlainLanguageReceipt()
        assertTrue(text.contains("READ_CONTACTS access changed from Granted to Denied"))
        assertTrue(text.contains("'send a test message' worked in your test"))
        assertFalse(text.contains("No matching attempt observed"))
    }
}
