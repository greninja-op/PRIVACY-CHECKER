package com.privacychecker.core.model

import kotlinx.serialization.Serializable

@Serializable
enum class InstallVerdict(val displayLabel: String) {
    DO_NOT_INSTALL("Do not install"),
    HOLD_FOR_REVIEW("Hold for review"),
    LOWER_RISK_VERIFIED_SOURCE("Lower risk — use the verified source")
}

@Serializable
enum class FindingGroup(val displayLabel: String) {
    IDENTITY_AND_INTEGRITY("Identity and integrity"),
    CAPABILITY_NEEDS_GRANT("Capability needs a grant"),
    CAPABILITY_WITHOUT_PROMPT("Capability available without a runtime dialog"),
    CODE_OR_CONFIG_EVIDENCE("Code or configuration evidence"),
    APP_WEAKNESS("App weakness"),
    OBSERVED_IN_LAB("Observed in lab")
}

@Serializable
enum class FindingSeverity {
    CRITICAL,
    HIGH,
    MODERATE,
    INFO
}

@Serializable
enum class AuditConfidence {
    HIGH,
    MEDIUM,
    LOW
}

@Serializable
enum class PublisherTrustStatus(val displayLabel: String) {
    VERIFIED_MATCH("Verified publisher/digest match"),
    PUBLISHER_CONFLICT("Identity mismatch with expected publisher"),
    DEBUG_OR_TEST_SIGNED("Debug or test certificate"),
    UNKNOWN_UNVERIFIED("Unverified certificate (no trusted baseline)"),
    INTEGRITY_FAILED("APK signature verification failed")
}

@Serializable
data class PreInstallFinding(
    val id: String,
    val group: FindingGroup,
    val severity: FindingSeverity,
    val confidence: AuditConfidence,
    val proofType: String,
    val apkPart: String,
    val locator: String,
    val condition: String,
    val impact: String,
    val consentOrCondition: String,
    val benignExplanation: String,
    val nextStep: String
)

@Serializable
data class ThreatDigestEntry(
    val sha256: String,
    val detectionName: String,
    val source: String,
    val scope: String,
    val publishedDate: String,
    val revoked: Boolean = false
)

@Serializable
data class TrustedPublisherEntry(
    val packageName: String,
    val signerSha256: String,
    val channel: String
)

@Serializable
data class ThreatRulePack(
    val schemaVersion: Int = 1,
    val packVersion: Long,
    val engineLabel: String = "PrivacyChecker Local Heuristic & Sample Feed (homegrown; no external cloud feed)",
    val publishedAtEpochMs: Long,
    val expiresAtEpochMs: Long,
    val maliciousDigests: List<ThreatDigestEntry> = emptyList(),
    val trustedPublishers: List<TrustedPublisherEntry> = emptyList(),
    val signatureSha256: String = ""
)

@Serializable
data class BehaviorLabReport(
    val schemaVersion: Int = 1,
    val apkSha256: String,
    val apkSignerSha256: String,
    val packageName: String,
    val engineAndImage: String,
    val testSettings: String,
    val permissionStates: List<String> = emptyList(),
    val runIds: List<String> = emptyList(),
    val boundaries: String,
    val observations: List<String> = emptyList(),
    val disposition: String,
    val noActivityObserved: Boolean = false
)

@Serializable
data class PreInstallAuditReport(
    val verdict: InstallVerdict,
    val verdictSummary: String,
    val decisionTrace: List<String>,
    val apkNotInstalled: Boolean = true,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int?,
    val targetSdk: Int?,
    val artifactSha256: String,
    val splitDigests: Map<String, String> = emptyMap(),
    val signerDigests: List<String> = emptyList(),
    val signingSchemeSummary: String,
    val publisherTrustStatus: PublisherTrustStatus,
    val rulePackStatus: String,
    val scanCoverageSummary: String,
    val incompleteGaps: List<String> = emptyList(),
    val androidVersionImplications: List<String> = emptyList(),
    val findings: List<PreInstallFinding> = emptyList(),
    val importedLabReport: BehaviorLabReport? = null
)
