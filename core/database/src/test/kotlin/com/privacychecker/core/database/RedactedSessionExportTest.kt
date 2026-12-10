package com.privacychecker.core.database

import com.privacychecker.core.model.*
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RedactedSessionExportTest {

    @Test
    fun buildGuidedSessionReportJson_redactsTargetAndTimestampsByDefault() {
        val session = GuidedSession(
            sessionId = "sess-42",
            packageName = "com.example.app",
            appLabel = "Example App",
            actionLabel = "load feed",
            phase = GuidedSessionPhase.COMPLETED,
            changeKind = GuidedChangeKind.FIREWALL_RULE,
            intendedChangeDescription = "Temporary 10m EXACT_HOST rule (target=secret.example.com, rev=3)",
            actualChangeResult = "Rule rev 3 active",
            baselineWindowStartMs = 1_700_000_000_000L,
            baselineAppVersion = "1.2",
            baselineNetworkTransport = "Wi-Fi",
            baselineCoverageLabel = "Active enforcement",
            repeatMatchedBlockedCount = 0,
            userFeatureOutcome = FeatureOutcomeStatus.WORKING,
            createdAtEpochMs = 1_700_000_000_000L,
            updatedAtEpochMs = 1_700_000_060_000L
        )

        val json = RedactedReportExporter.buildGuidedSessionReportJson(session)
        assertTrue(json.contains("[REDACTED_TARGET]"))
        assertTrue(json.contains("[REDACTED_TIMESTAMP]"))
        assertTrue(json.contains("No matching attempt observed by the VPN during the trial"))
        assertFalse(json.contains("secret.example.com"))
    }
}
