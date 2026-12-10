package com.privacychecker.core.tunnel

import com.privacychecker.core.model.*
import org.junit.Assert.*
import org.junit.Test

class HostnameCertaintyAndDnsScopeTest {

    private fun hostRule(target: String, pkg: String = "com.example.alpha") = FirewallRule(
        id = "host-$target",
        scope = RuleScope.APP_SPECIFIC,
        targetType = RuleTargetType.EXACT_HOST,
        packageName = pkg,
        targetValue = target,
        enabled = true,
        createdAtEpochMs = 1_000L,
        reason = "Certainty test"
    )

    @Test
    fun `tentative dns candidate never enforces verified host rule`() {
        val res = FirewallRuleEngine.evaluate(
            rules = listOf(hostRule("tracker.example.com")),
            packageName = "com.example.alpha",
            attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
            destinationIp = "93.184.216.34",
            hostname = "tracker.example.com",
            hostnameEvidence = HostnameEvidenceType.DNS_CANDIDATE,
            nowEpochMs = 2_000L
        )
        assertFalse(res.blocked)
        assertEquals(FlowDecision.ALLOWED_UNRESOLVED_HOST, res.decision)
        assertTrue(res.unresolvedHostnameForDomainRule)
    }

    @Test
    fun `attributed dns query enforces scoped dns deny while unknown owner does not`() {
        val attributed = FirewallRuleEngine.evaluate(
            rules = listOf(hostRule("tracker.example.com")),
            packageName = "com.example.alpha",
            attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
            destinationIp = "0.0.0.0",
            hostname = "tracker.example.com",
            hostnameEvidence = HostnameEvidenceType.DNS_QUERY_ATTRIBUTED,
            nowEpochMs = 2_000L
        )
        assertTrue(attributed.blocked)
        assertEquals(FlowDecision.BLOCKED_HOST_RULE, attributed.decision)

        val unknownOwner = FirewallRuleEngine.evaluate(
            rules = listOf(hostRule("tracker.example.com")),
            packageName = null,
            attributionStatus = UidAttributionStatus.UNKNOWN_OWNER,
            destinationIp = "0.0.0.0",
            hostname = "tracker.example.com",
            hostnameEvidence = HostnameEvidenceType.DNS_CANDIDATE,
            nowEpochMs = 2_000L
        )
        assertFalse(unknownOwner.blocked)
        assertEquals(FlowDecision.ALLOWED_UNKNOWN_OWNER_GAP, unknownOwner.decision)
    }

    @Test
    fun `ech outer sni never enforces inner host block`() {
        val res = FirewallRuleEngine.evaluate(
            rules = listOf(hostRule("public-outer.example.com")),
            packageName = "com.example.alpha",
            attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
            destinationIp = "203.0.113.10",
            hostname = "public-outer.example.com",
            hostnameEvidence = HostnameEvidenceType.TLS_OUTER_SNI_WITH_ECH,
            nowEpochMs = 2_000L
        )
        assertFalse(res.blocked)
        assertEquals(FlowDecision.ALLOWED_UNRESOLVED_HOST, res.decision)
    }

    @Test
    fun `scoped dns cache detects competing shared ip names and isolates uids and epochs`() {
        var now = 10_000L
        val cache = ScopedDnsAssociationCache(clockMs = { now })

        cache.record(ownerUid = 1001, ip = "203.0.113.50", qname = "useful.example.com", ttlSeconds = 60L)
        val single = cache.lookup(ownerUid = 1001, ip = "203.0.113.50")
        assertEquals("useful.example.com", single.hostname)
        assertEquals(HostnameEvidenceType.DNS_CANDIDATE, single.evidence)

        // Different UID on same IP remains isolated
        assertEquals(HostnameEvidenceType.NONE, cache.lookup(ownerUid = 1002, ip = "203.0.113.50").evidence)

        // Competing answer on same (epoch, uid, ip) becomes DNS_AMBIGUOUS
        cache.record(ownerUid = 1001, ip = "203.0.113.50", qname = "tracker.example.com", ttlSeconds = 60L)
        val ambiguous = cache.lookup(ownerUid = 1001, ip = "203.0.113.50")
        assertNull(ambiguous.hostname)
        assertEquals(HostnameEvidenceType.DNS_AMBIGUOUS, ambiguous.evidence)

        // Network transition invalidates prior associations
        cache.onNetworkTransition()
        assertEquals(HostnameEvidenceType.NONE, cache.lookup(ownerUid = 1001, ip = "203.0.113.50").evidence)

        // TTL expiry expires entry
        cache.record(ownerUid = 1001, ip = "203.0.113.51", qname = "ephemeral.example.com", ttlSeconds = 5L)
        now += 6_000L
        assertEquals(HostnameEvidenceType.NONE, cache.lookup(ownerUid = 1001, ip = "203.0.113.51").evidence)
    }
}
