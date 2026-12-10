package com.privacychecker.core.model

import kotlinx.serialization.Serializable

@Serializable
enum class UidAttributionStatus(val displayLabel: String) {
    UNIQUE_OWNER("Unique app owner"),
    SHARED_UID("Shared UID (multiple packages)"),
    UNKNOWN_OWNER("Unknown owner"),
    UNAVAILABLE("Attribution unavailable")
}

@Serializable
enum class HostnameEvidenceType(
    val displayLabel: String,
    val canEnforceHostRule: Boolean
) {
    TLS_SNI("Visible TLS SNI", true),
    TLS_OUTER_SNI_WITH_ECH("Visible outer SNI (ECH extension present; inner hostname unverified)", false),
    DNS_QUERY_ATTRIBUTED("Attributed DNS query", true),
    DNS_CANDIDATE("Tentative DNS association (unverified)", false),
    DNS_AMBIGUOUS("Ambiguous shared-IP DNS (unresolved)", false),
    USER_ENTERED_RULE("Rule target", true),
    NONE("No hostname observed", false)
}

@Serializable
enum class TransportProtocol {
    TCP,
    UDP,
    ICMP,
    OTHER
}

@Serializable
enum class IpFamily {
    IPV4,
    IPV6
}

@Serializable
enum class FlowDecision(val displayLabel: String) {
    ALLOWED("Allowed"),
    BLOCKED_APP_OFFLINE("Blocked (App offline rule)"),
    BLOCKED_HOST_RULE("Blocked (Host/Subdomain rule)"),
    BLOCKED_IP_RULE("Blocked (IP rule)"),
    BLOCKED_DEVICE_RULE("Blocked (Device-wide rule)"),
    ALLOWED_UNKNOWN_OWNER_GAP("Allowed (Unknown UID attribution gap)"),
    ALLOWED_UNRESOLVED_HOST("Allowed (Hostname unresolved; domain rule skipped)"),
    LOGGED_MONITOR_ONLY("Allowed (Monitor-only mode)")
}

@Serializable
enum class VpnEnforcementState(val displayLabel: String, val isEnforcing: Boolean) {
    MONITORING("Monitoring only (default allow)", false),
    ACTIVE_ENFORCEMENT("Active enforcement", true),
    DEGRADED_COVERAGE("Degraded coverage", true),
    PAUSED("Paused", false),
    STOPPED("Stopped (no local enforcement)", false)
}

@Serializable
data class FlowObservation(
    val id: Long = 0L,
    val uid: Int,
    val packageName: String?,
    val sharedPackages: List<String> = emptyList(),
    val attributionStatus: UidAttributionStatus,
    val protocol: TransportProtocol,
    val ipFamily: IpFamily,
    val sourceIp: String,
    val sourcePort: Int,
    val destinationIp: String,
    val destinationPort: Int,
    val hostname: String?,
    val hostnameEvidence: HostnameEvidenceType,
    val decision: FlowDecision,
    val decisionReason: String,
    val ruleId: String? = null,
    val bytesOut: Long,
    val bytesIn: Long,
    val hitCount: Long = 1L,
    val windowStartEpochMs: Long,
    val windowEndEpochMs: Long,
    val appVersionName: String? = null,
    val networkTransport: String = "Unknown",
    val echObserved: Boolean = false,
    val encryptedPayloadBlindSpotNote: String = "Payload contents are unknown; encrypted metadata cannot reveal specific fields or ranking signals."
)

@Serializable
enum class RuleScope {
    APP_SPECIFIC,
    DEVICE_WIDE
}

@Serializable
enum class RuleTargetType {
    APP_OFFLINE,
    EXACT_HOST,
    SUBDOMAIN,
    EXACT_IP
}

@Serializable
enum class RuleApplyStatus(val displayLabel: String) {
    APPLYING("Applying"),
    ACTIVE("Active"),
    FAILED("Failed"),
    EXPIRED("Expired"),
    ENFORCEMENT_INTERRUPTED("Enforcement interrupted")
}

@Serializable
enum class SystemVpnLockdownStatus(val displayLabel: String) {
    ENABLED("Verified enabled"),
    DISABLED("Not enabled"),
    UNKNOWN("Unknown")
}

@Serializable
data class FirewallRule(
    val id: String,
    val scope: RuleScope,
    val targetType: RuleTargetType,
    val packageName: String?, // null only when scope == DEVICE_WIDE
    val targetValue: String,  // package name for APP_OFFLINE, hostname or IP otherwise
    val enabled: Boolean = true,
    val createdAtEpochMs: Long,
    val expiresAtEpochMs: Long? = null,
    val reason: String,
    val requiresSignerReconfirmation: Boolean = false,
    val pinnedSignerSha256: String? = null,
    val profileScope: String? = null,
    val compatibilityWarning: String? = null,
    val revision: Long = 1L,
    val trialId: String? = null,
    val monotonicCreatedElapsedMs: Long? = null,
    val monotonicExpiresElapsedMs: Long? = null
)

@Serializable
data class RuleEvaluationResult(
    val blocked: Boolean,
    val decision: FlowDecision,
    val reason: String,
    val matchedRuleId: String? = null,
    val unresolvedHostnameForDomainRule: Boolean = false,
    val unknownUidGap: Boolean = false
)

@Serializable
data class UserTestOutcome(
    val id: Long = 0L,
    val packageName: String,
    val ruleId: String?,
    val actionLabel: String,
    val baselineFlowsCount: Int,
    val postRuleFlowsCount: Int,
    val blockedFlowsCount: Int,
    val featureOutcome: FeatureOutcomeStatus,
    val notes: String,
    val recordedAtEpochMs: Long
)

@Serializable
enum class FeatureOutcomeStatus(val displayLabel: String) {
    WORKING("Feature working"),
    BROKEN("Feature broken"),
    DEGRADED("Partially degraded"),
    NOT_TESTED("Not tested yet")
}

@Serializable
data class ExportRedactionOptions(
    val redactLocalIps: Boolean = true,
    val redactTimestamps: Boolean = true,
    val redactDestinations: Boolean = true
)
