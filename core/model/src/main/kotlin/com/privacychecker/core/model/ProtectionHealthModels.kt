package com.privacychecker.core.model

import kotlinx.serialization.Serializable

@Serializable
enum class HealthReasonCode(val displayLabel: String) {
    VPN_STARTED("VPN session started"),
    VPN_STOPPED_BY_USER("Stopped by user"),
    VPN_PAUSED("Paused by user"),
    VPN_RESUMED("Resumed by user"),
    VPN_REVOKED_OR_REPLACED("VPN revoked or replaced by competing VPN"),
    ENGINE_INIT_FAILED("Forwarding engine initialization failed"),
    ENGINE_FALLBACK_ACTIVE("Running on pure-Kotlin fallback engine"),
    RULE_APPLY_OK("Rule revision acknowledged by engine"),
    RULE_APPLY_FAILED("Engine failed to apply rule revision"),
    TRIAL_EXPIRED("Temporary trial rule expired"),
    NETWORK_TRANSITION("Underlying network changed"),
    NETWORK_LOST("Underlying network lost"),
    DIAGNOSTICS_QUEUE_OVERFLOW("Statistics queue full; diagnostic events dropped"),
    STORAGE_RECOVERY("Recovered from unreadable local state")
}

@Serializable
data class HealthTransitionEvent(
    val id: Long = 0L,
    val reasonCode: HealthReasonCode,
    val vpnState: VpnEnforcementState,
    val detail: String,
    val occurrenceCount: Long = 1L,
    val firstObservedEpochMs: Long,
    val lastObservedEpochMs: Long
)

@Serializable
enum class RecoveryActionType {
    NONE,
    START_OR_RESUME_VPN,
    OPEN_ANDROID_VPN_SETTINGS,
    RESTORE_LAST_WORKING_RULES,
    RESET_CORRUPTED_CONFIG
}

@Serializable
enum class CapabilityStatus(val displayLabel: String) {
    AVAILABLE("Available"),
    NEEDS_ANDROID_CONSENT("Needs Android consent"),
    LIMITED_COVERAGE("Limited coverage"),
    UNAVAILABLE_ON_DEVICE("Unavailable on this device")
}

@Serializable
data class DeviceCapabilityStatus(
    val feature: String,
    val status: CapabilityStatus,
    val detail: String
)

@Serializable
data class DeviceCoverageBreakdown(
    val routedTrafficScope: String,
    val observedAttributionSummary: String,
    val excludedRoutesSummary: String,
    val currentProfileSummary: String,
    val workProfileStatus: String,
    val privateSpaceStatus: String,
    val unavailablePathsSummary: String
)

@Serializable
data class ProtectionHealthSummary(
    val headline: String,
    val vpnState: VpnEnforcementState,
    val engineName: String,
    val engineAvailable: Boolean,
    val configuredRuleRevision: Long,
    val acknowledgedRuleRevision: Long,
    val ruleApplyStatus: RuleApplyStatus,
    val activeRuleCount: Int,
    val lockdownStatus: SystemVpnLockdownStatus,
    val profileScope: String,
    val trafficFamiliesScope: String,
    val lanScope: String,
    val attributionGapCount: Long,
    val unresolvedHostCount: Long,
    val droppedDiagnosticsCount: Long,
    val recentFlowCount: Int,
    val lastDegradationReason: String? = null,
    val recommendedAction: RecoveryActionType = RecoveryActionType.NONE,
    val actionGuidance: String = "",
    val coverageBreakdown: DeviceCoverageBreakdown? = null,
    val capabilityStatuses: List<DeviceCapabilityStatus> = emptyList()
)

@Serializable
data class DiagnosticExportOptions(
    val includeTransitionReasonCodes: Boolean = true,
    val includeAggregateCounters: Boolean = true,
    val includeEngineAndCoverage: Boolean = true
)

@Serializable
data class DiagnosticTransitionSummary(
    val reasonCode: String,
    val vpnState: String,
    val occurrenceCount: Long
)

@Serializable
data class DiagnosticSupportReport(
    val schemaVersion: Int = 1,
    val appVersionName: String,
    val appVersionCode: Long,
    val osMajorVersion: Int,
    val sdkInt: Int,
    val buildVariant: String,
    val engineName: String,
    val vpnState: String,
    val lockdownStatus: String,
    val activeRuleCount: Int,
    val coverageSummary: String,
    val aggregateAllowedFlows: Long,
    val aggregateBlockedFlows: Long,
    val aggregateUnknownOwnerFlows: Long,
    val aggregateUnresolvedHostFlows: Long,
    val droppedDiagnosticsCount: Long,
    val transitionSummaries: List<DiagnosticTransitionSummary>,
    val privacyExclusionsNote: String =
        "Default diagnostic export excludes app inventory, raw hostnames, raw IPs, payload contents, precise timestamps, account info, and Android identifiers."
)
