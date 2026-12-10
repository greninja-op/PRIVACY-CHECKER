package com.privacychecker.core.tunnel

import com.privacychecker.core.model.*

/**
 * Deterministic rule evaluation engine with a default-allow policy.
 *
 * Precedence order:
 * 1. App-wide offline rule (highest priority over all destination rules for that app)
 * 2. App-specific IP rule
 * 3. App-specific exact host or subdomain rule (with strict domain boundary check)
 * 4. Device-wide IP or host/subdomain rule
 * 5. Default allow (or explicit gap notice if owner unknown / hostname unresolved)
 */
object FirewallRuleEngine {

    fun evaluate(
        rules: List<FirewallRule>,
        packageName: String?,
        attributionStatus: UidAttributionStatus,
        destinationIp: String,
        hostname: String?,
        hostnameEvidence: HostnameEvidenceType,
        nowEpochMs: Long = System.currentTimeMillis(),
        nowElapsedMs: Long? = null,
        monitorOnly: Boolean = false
    ): RuleEvaluationResult {
        if (monitorOnly) {
            return RuleEvaluationResult(
                blocked = false,
                decision = FlowDecision.LOGGED_MONITOR_ONLY,
                reason = "Monitoring-only mode active; default allow applied without blocking."
            )
        }

        val activeRules = rules.filter { rule ->
            val expiresAt = rule.expiresAtEpochMs
            val monoCreated = rule.monotonicCreatedElapsedMs
            val monoExp = rule.monotonicExpiresElapsedMs
            val isTrial = expiresAt != null || monoExp != null || rule.trialId != null
            val wallExpired = expiresAt != null && nowEpochMs >= expiresAt
            val clockSkewedBack = isTrial && (nowEpochMs + 5_000L < rule.createdAtEpochMs)
            val monoExpired = nowElapsedMs != null && monoExp != null && nowElapsedMs >= monoExp
            val rebootedUncertain = nowElapsedMs != null && monoCreated != null && nowElapsedMs < monoCreated
            rule.enabled &&
                !rule.requiresSignerReconfirmation &&
                !wallExpired &&
                !clockSkewedBack &&
                !monoExpired &&
                !rebootedUncertain
        }

        val normalizedIp = destinationIp.trim().lowercase()
        val normalizedHost = hostname?.trim()?.lowercase()?.trimEnd('.')
        val hasEnforceableHost = !normalizedHost.isNullOrEmpty() &&
            hostnameEvidence.canEnforceHostRule

        val appOwnerKnown = attributionStatus == UidAttributionStatus.UNIQUE_OWNER && !packageName.isNullOrBlank()
        val appRules = if (appOwnerKnown) {
            activeRules.filter { it.scope == RuleScope.APP_SPECIFIC && it.packageName == packageName }
        } else {
            emptyList()
        }

        // 1. App-wide offline rule takes highest priority.
        val offlineRule = appRules.firstOrNull { it.targetType == RuleTargetType.APP_OFFLINE }
        if (offlineRule != null) {
            return RuleEvaluationResult(
                blocked = true,
                decision = FlowDecision.BLOCKED_APP_OFFLINE,
                reason = "Blocked by app-wide offline rule for $packageName (${offlineRule.reason}).",
                matchedRuleId = offlineRule.id
            )
        }

        // 2. App-specific exact IP rule.
        val appIpRule = appRules.firstOrNull {
            it.targetType == RuleTargetType.EXACT_IP && it.targetValue.lowercase() == normalizedIp
        }
        if (appIpRule != null) {
            return RuleEvaluationResult(
                blocked = true,
                decision = FlowDecision.BLOCKED_IP_RULE,
                reason = "Blocked by app IP rule targeting $normalizedIp (${appIpRule.reason}).",
                matchedRuleId = appIpRule.id
            )
        }

        // 3. App-specific exact host or subdomain rule.
        if (hasEnforceableHost) {
            val host = normalizedHost!!
            val appHostRule = appRules.firstOrNull { rule ->
                matchesHostRule(rule, host)
            }
            if (appHostRule != null) {
                return RuleEvaluationResult(
                    blocked = true,
                    decision = FlowDecision.BLOCKED_HOST_RULE,
                    reason = "Blocked by app ${appHostRule.targetType.name.lowercase()} rule for $host (${hostnameEvidence.displayLabel}): ${appHostRule.reason}",
                    matchedRuleId = appHostRule.id
                )
            }
        }

        // 4. Device-wide rules apply regardless of UID attribution.
        val deviceRules = activeRules.filter { it.scope == RuleScope.DEVICE_WIDE }
        val deviceIpRule = deviceRules.firstOrNull {
            it.targetType == RuleTargetType.EXACT_IP && it.targetValue.lowercase() == normalizedIp
        }
        if (deviceIpRule != null) {
            return RuleEvaluationResult(
                blocked = true,
                decision = FlowDecision.BLOCKED_DEVICE_RULE,
                reason = "Blocked by device-wide IP rule targeting $normalizedIp (${deviceIpRule.reason}).",
                matchedRuleId = deviceIpRule.id
            )
        }
        if (hasEnforceableHost) {
            val host = normalizedHost!!
            val deviceHostRule = deviceRules.firstOrNull { rule ->
                matchesHostRule(rule, host)
            }
            if (deviceHostRule != null) {
                return RuleEvaluationResult(
                    blocked = true,
                    decision = FlowDecision.BLOCKED_DEVICE_RULE,
                    reason = "Blocked by device-wide domain rule targeting $host (${deviceHostRule.reason}).",
                    matchedRuleId = deviceHostRule.id
                )
            }
        }

        // 5. Explicit gap reporting: unresolved/unverified hostname when domain rules exist.
        val hasAnyDomainRules = appRules.any {
            it.targetType == RuleTargetType.EXACT_HOST || it.targetType == RuleTargetType.SUBDOMAIN
        } || deviceRules.any {
            it.targetType == RuleTargetType.EXACT_HOST || it.targetType == RuleTargetType.SUBDOMAIN
        }
        if (!hasEnforceableHost && hasAnyDomainRules) {
            val gapDetail = when (hostnameEvidence) {
                HostnameEvidenceType.TLS_OUTER_SNI_WITH_ECH ->
                    "ECH extension present; outer SNI cannot verify inner hostname"
                HostnameEvidenceType.DNS_CANDIDATE ->
                    "tentative DNS association is unverified for connection-level host blocking"
                HostnameEvidenceType.DNS_AMBIGUOUS ->
                    "multiple hostnames share this IP (ambiguous DNS)"
                else ->
                    "hostname unavailable (opaque TLS/ECH/QUIC or direct IP)"
            }
            return RuleEvaluationResult(
                blocked = false,
                decision = FlowDecision.ALLOWED_UNRESOLVED_HOST,
                reason = "Allowed: $gapDetail, so domain rules were not enforced.",
                unresolvedHostnameForDomainRule = true
            )
        }

        // 6. Explicit gap reporting: unknown UID owner when app-specific rules exist.
        val anyAppRulesExist = activeRules.any { it.scope == RuleScope.APP_SPECIFIC }
        if (!appOwnerKnown && anyAppRulesExist) {
            return RuleEvaluationResult(
                blocked = false,
                decision = FlowDecision.ALLOWED_UNKNOWN_OWNER_GAP,
                reason = "Allowed: socket owner UID is ${attributionStatus.displayLabel}; app-specific rules cannot safely block unattributed traffic.",
                unknownUidGap = true
            )
        }

        return RuleEvaluationResult(
            blocked = false,
            decision = FlowDecision.ALLOWED,
            reason = "Allowed by default-allow policy (no matching block rule)."
        )
    }

    fun matchesHostRule(rule: FirewallRule, observedHost: String): Boolean {
        val target = rule.targetValue.trim().lowercase().trimEnd('.')
        val host = observedHost.trim().lowercase().trimEnd('.')
        if (target.isEmpty() || host.isEmpty()) return false
        return when (rule.targetType) {
            RuleTargetType.EXACT_HOST -> host == target
            RuleTargetType.SUBDOMAIN -> host == target || host.endsWith(".$target")
            else -> false
        }
    }
}
