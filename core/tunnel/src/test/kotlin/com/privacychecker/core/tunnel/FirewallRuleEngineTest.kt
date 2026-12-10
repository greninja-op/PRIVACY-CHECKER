package com.privacychecker.core.tunnel

import com.privacychecker.core.model.*
import org.junit.Assert.*
import org.junit.Test

class FirewallRuleEngineTest {

    private fun rule(
        id: String,
        scope: RuleScope = RuleScope.APP_SPECIFIC,
        type: RuleTargetType,
        pkg: String? = "com.example.alpha",
        target: String,
        expiresAt: Long? = null,
        requiresReconfirm: Boolean = false
    ) = FirewallRule(
        id = id,
        scope = scope,
        targetType = type,
        packageName = pkg,
        targetValue = target,
        enabled = true,
        createdAtEpochMs = 1_000L,
        expiresAtEpochMs = expiresAt,
        reason = "Test rule $id",
        requiresSignerReconfirmation = requiresReconfirm
    )

    @Test
    fun `app offline rule takes priority over destination allow or host rules`() {
        val rules = listOf(
            rule("host-1", type = RuleTargetType.EXACT_HOST, target = "tracker.example.com"),
            rule("offline-1", type = RuleTargetType.APP_OFFLINE, target = "com.example.alpha")
        )
        val res = FirewallRuleEngine.evaluate(
            rules = rules,
            packageName = "com.example.alpha",
            attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
            destinationIp = "93.184.216.34",
            hostname = "tracker.example.com",
            hostnameEvidence = HostnameEvidenceType.TLS_SNI,
            nowEpochMs = 2_000L
        )
        assertTrue(res.blocked)
        assertEquals(FlowDecision.BLOCKED_APP_OFFLINE, res.decision)
        assertEquals("offline-1", res.matchedRuleId)
    }

    @Test
    fun `subdomain rule respects exact domain boundaries`() {
        val rules = listOf(
            rule("sub-1", type = RuleTargetType.SUBDOMAIN, target = "example.com")
        )
        val matchRoot = FirewallRuleEngine.evaluate(
            rules, "com.example.alpha", UidAttributionStatus.UNIQUE_OWNER,
            "1.2.3.4", "example.com", HostnameEvidenceType.TLS_SNI, 2_000L
        )
        val matchChild = FirewallRuleEngine.evaluate(
            rules, "com.example.alpha", UidAttributionStatus.UNIQUE_OWNER,
            "1.2.3.4", "metrics.sub.example.com", HostnameEvidenceType.TLS_SNI, 2_000L
        )
        val noMatchSuffixAttack = FirewallRuleEngine.evaluate(
            rules, "com.example.alpha", UidAttributionStatus.UNIQUE_OWNER,
            "1.2.3.4", "badexample.com", HostnameEvidenceType.TLS_SNI, 2_000L
        )
        assertTrue(matchRoot.blocked)
        assertTrue(matchChild.blocked)
        assertFalse(noMatchSuffixAttack.blocked)
    }

    @Test
    fun `unresolved hostname prevents domain rule evaluation and reports explicit gap`() {
        val rules = listOf(
            rule("host-1", type = RuleTargetType.EXACT_HOST, target = "metrics.example.com")
        )
        val res = FirewallRuleEngine.evaluate(
            rules = rules,
            packageName = "com.example.alpha",
            attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
            destinationIp = "198.51.100.10",
            hostname = null,
            hostnameEvidence = HostnameEvidenceType.NONE,
            nowEpochMs = 2_000L
        )
        assertFalse(res.blocked)
        assertEquals(FlowDecision.ALLOWED_UNRESOLVED_HOST, res.decision)
        assertTrue(res.unresolvedHostnameForDomainRule)
    }

    @Test
    fun `unknown uid owner does not trigger app specific block and reports gap`() {
        val rules = listOf(
            rule("offline-1", type = RuleTargetType.APP_OFFLINE, target = "com.example.alpha")
        )
        val res = FirewallRuleEngine.evaluate(
            rules = rules,
            packageName = null,
            attributionStatus = UidAttributionStatus.UNKNOWN_OWNER,
            destinationIp = "198.51.100.10",
            hostname = "api.example.com",
            hostnameEvidence = HostnameEvidenceType.TLS_SNI,
            nowEpochMs = 2_000L
        )
        assertFalse(res.blocked)
        assertEquals(FlowDecision.ALLOWED_UNKNOWN_OWNER_GAP, res.decision)
        assertTrue(res.unknownUidGap)
    }

    @Test
    fun `expired rule or rule awaiting signer reconfirmation does not block`() {
        val expired = rule("exp", type = RuleTargetType.EXACT_IP, target = "198.51.100.10", expiresAt = 1_500L)
        val reconfirm = rule("sig", type = RuleTargetType.EXACT_IP, target = "198.51.100.10", requiresReconfirm = true)

        val res = FirewallRuleEngine.evaluate(
            rules = listOf(expired, reconfirm),
            packageName = "com.example.alpha",
            attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
            destinationIp = "198.51.100.10",
            hostname = null,
            hostnameEvidence = HostnameEvidenceType.NONE,
            nowEpochMs = 2_000L
        )
        assertFalse(res.blocked)
        assertEquals(FlowDecision.ALLOWED, res.decision)
    }

    @Test
    fun `other app traffic remains allowed when sibling app is blocked`() {
        val rules = listOf(
            rule("offline-alpha", pkg = "com.example.alpha", type = RuleTargetType.APP_OFFLINE, target = "com.example.alpha")
        )
        val betaRes = FirewallRuleEngine.evaluate(
            rules = rules,
            packageName = "com.example.beta",
            attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
            destinationIp = "198.51.100.10",
            hostname = "endpoint.test",
            hostnameEvidence = HostnameEvidenceType.TLS_SNI,
            nowEpochMs = 2_000L
        )
        assertFalse(betaRes.blocked)
        assertEquals(FlowDecision.ALLOWED, betaRes.decision)
    }
}
