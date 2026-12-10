package com.privacychecker.core.model

import kotlinx.serialization.Serializable

@Serializable
enum class EvidenceOrigin(val displayLabel: String) {
    SYSTEM_REPORTED("System-reported"),
    FIREWALL_OBSERVED("Firewall-observed"),
    USER_REPORTED("User-reported"),
    INFERRED("Inferred")
}

@Serializable
enum class ReduceAccessFindingType {
    RUNTIME_PERMISSION,
    SPECIAL_ACCESS,
    OBSERVED_DESTINATION,
    APP_NETWORK_BLOCK,
    SDK_OR_DEVICE_SIGNAL
}

@Serializable
data class ReduceAccessAction(
    val id: String,
    val findingType: ReduceAccessFindingType,
    val title: String,
    val whyOffered: String,
    val whatWillChange: String,
    val whatMayAffect: String,
    val howToUndo: String,
    val actionLabel: String,
    val settingsActionType: SettingsActionType = SettingsActionType.NONE,
    val targetPackage: String,
    val targetValue: String? = null,
    val ruleTargetType: RuleTargetType? = null,
    val isPreventiveReduction: Boolean = false,
    val evidenceOrigin: EvidenceOrigin = EvidenceOrigin.SYSTEM_REPORTED
)

@Serializable
enum class GuidedChangeKind(val displayLabel: String) {
    FIREWALL_RULE("Temporary firewall rule"),
    ANDROID_SETTINGS("Android system settings change")
}

@Serializable
enum class GuidedSessionPhase(val displayLabel: String) {
    BASELINE("1. Baseline"),
    CHANGE_APPLIED("2. Change Applied"),
    REPEAT_ACTION("3. Repeat Action"),
    REVIEW("4. Review"),
    CONFIRM_RECOVERY("5. Confirm Recovery"),
    COMPLETED("Completed"),
    INTERRUPTED("Interrupted")
}

@Serializable
data class GuidedSession(
    val sessionId: String,
    val packageName: String,
    val appLabel: String,
    val actionLabel: String,
    val phase: GuidedSessionPhase,
    val changeKind: GuidedChangeKind? = null,
    val intendedChangeDescription: String = "",
    val actualChangeResult: String = "",
    val trialRuleId: String? = null,
    val trialRuleRevision: Long? = null,
    val trialDurationMinutes: Int = 10,
    val settingsActionType: SettingsActionType = SettingsActionType.NONE,
    val baselineWindowStartMs: Long,
    val baselineWindowEndMs: Long? = null,
    val baselineAppVersion: String,
    val baselineNetworkTransport: String,
    val baselineCoverageLabel: String,
    val baselinePermissionStates: Map<String, GrantState> = emptyMap(),
    val baselineFlowCount: Int = 0,
    val baselineBytesOut: Long = 0L,
    val repeatWindowStartMs: Long? = null,
    val repeatWindowEndMs: Long? = null,
    val repeatAppVersion: String? = null,
    val repeatNetworkTransport: String? = null,
    val repeatCoverageLabel: String? = null,
    val repeatPermissionStates: Map<String, GrantState> = emptyMap(),
    val repeatFlowCount: Int = 0,
    val repeatBytesOut: Long = 0L,
    val repeatMatchedBlockedCount: Int = 0,
    val repeatUnresolvedCount: Int = 0,
    val repeatUnknownOwnerCount: Int = 0,
    val compatibilityWarnings: List<String> = emptyList(),
    val userFeatureOutcome: FeatureOutcomeStatus = FeatureOutcomeStatus.NOT_TESTED,
    val userNotes: String = "",
    val recoveryWindowStartMs: Long? = null,
    val recoveryWindowEndMs: Long? = null,
    val recoveryFlowCount: Int = 0,
    val recoveryFeatureOutcome: FeatureOutcomeStatus = FeatureOutcomeStatus.NOT_TESTED,
    val ruleKeptByUser: Boolean = false,
    val interruptionReason: String? = null,
    val createdAtEpochMs: Long,
    val updatedAtEpochMs: Long
) {
    /**
     * Builds a plain-language receipt containing only clauses backed by actual evidence.
     */
    fun buildPlainLanguageReceipt(): String {
        val clauses = mutableListOf<String>()

        // 1. Permission change clause (only if before & after snapshots exist and differ or settings visited)
        if (changeKind == GuidedChangeKind.ANDROID_SETTINGS && baselinePermissionStates.isNotEmpty()) {
            val changed = baselinePermissionStates.entries.mapNotNull { (perm, before) ->
                val after = repeatPermissionStates[perm] ?: return@mapNotNull null
                if (before != after) {
                    val shortName = perm.substringAfterLast('.')
                    "$shortName access changed from ${before.displayLabel} to ${after.displayLabel}."
                } else null
            }
            if (changed.isNotEmpty()) {
                clauses += changed.joinToString(" ")
            } else if (repeatPermissionStates.isNotEmpty()) {
                clauses += "Android permissions read before and after settings visit showed no verified change."
            } else {
                clauses += "Android settings screen was opened; permission state after return is unknown."
            }
        }

        // 2. User feature outcome clause
        if (userFeatureOutcome != FeatureOutcomeStatus.NOT_TESTED) {
            val outcomeVerb = when (userFeatureOutcome) {
                FeatureOutcomeStatus.WORKING -> "worked"
                FeatureOutcomeStatus.DEGRADED -> "was partially degraded"
                FeatureOutcomeStatus.BROKEN -> "stopped working"
                FeatureOutcomeStatus.NOT_TESTED -> "was not tested"
            }
            clauses += "'$actionLabel' $outcomeVerb in your test."
        }

        // 3. Firewall observation clause (kept distinct from user feature outcome)
        if (changeKind == GuidedChangeKind.FIREWALL_RULE) {
            when {
                repeatMatchedBlockedCount > 0 ->
                    clauses += "The VPN observed and blocked $repeatMatchedBlockedCount matching connection attempt(s) during the trial."
                repeatCoverageLabel?.contains("Stopped", ignoreCase = true) == true ||
                    repeatCoverageLabel?.contains("Paused", ignoreCase = true) == true ->
                    clauses += "Firewall enforcement was inactive or paused during the trial ($repeatCoverageLabel)."
                else ->
                    clauses += "No matching attempt observed by the VPN during the trial ($repeatCoverageLabel)."
            }
            if (repeatUnresolvedCount > 0) {
                clauses += "$repeatUnresolvedCount connection(s) had unresolved hostnames and could not match domain rules."
            }
            if (repeatUnknownOwnerCount > 0) {
                clauses += "$repeatUnknownOwnerCount connection(s) had unknown app ownership and were not blocked by app rules."
            }
        }

        // 4. Recovery clause
        if (recoveryWindowStartMs != null) {
            val recOutcome = when (recoveryFeatureOutcome) {
                FeatureOutcomeStatus.WORKING -> "Recovery confirmed: feature worked after undo."
                FeatureOutcomeStatus.DEGRADED -> "Post-undo test remained partially degraded."
                FeatureOutcomeStatus.BROKEN -> "Post-undo test still failed."
                FeatureOutcomeStatus.NOT_TESTED -> "Post-undo recovery window recorded ($recoveryFlowCount flow(s) observed)."
            }
            clauses += recOutcome
        }

        if (!interruptionReason.isNullOrBlank()) {
            clauses += "Session interrupted: $interruptionReason"
        }

        return if (clauses.isEmpty()) {
            "Session recorded for $appLabel ($actionLabel); waiting for trial observations."
        } else {
            clauses.joinToString(" ")
        }
    }
}
