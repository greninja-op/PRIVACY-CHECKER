package com.privacychecker.core.model

import kotlinx.serialization.Serializable

/**
 * Explicit provenance label required on every finding shown to the user.
 */
@Serializable
enum class EvidenceSource(val displayLabel: String) {
    OS_REPORTED("OS-reported"),
    CODE_MATCH("Code match"),
    OBSERVED_CONNECTION("Observed connection"),
    DEVELOPER_DISCLOSURE("Developer disclosure"),
    INFERRED("Inferred"),
    UNKNOWN("Unknown")
}

@Serializable
data class SourceDisagreement(
    val topic: String,
    val sourceA: EvidenceSource,
    val claimA: String,
    val sourceB: EvidenceSource,
    val claimB: String,
    val reason: String
)

@Serializable
enum class PermissionCategory(val displayName: String) {
    RUNTIME("Runtime permissions"),
    NORMAL_INSTALL_TIME("Normal install-time permissions"),
    SPECIAL_ACCESS_AND_ROLES("Special access and roles"),
    SIGNATURE_AND_PRIVILEGED("Signature and privileged permissions"),
    USER_SELECTED_OR_DELEGATED("User-selected or delegated access"),
    IDENTIFIERS_AND_SIGNALS("Identifiers, device signals, and app activity"),
    CROSS_APP_AND_OS_BOUNDARIES("Cross-app and OS boundaries"),
    SERVER_SIDE_USE("Server-side use")
}

@Serializable
enum class GrantState(val displayLabel: String) {
    GRANTED("Granted"),
    GRANTED_FOREGROUND_ONLY("Granted (foreground only)"),
    GRANTED_APPROXIMATE("Granted (approximate)"),
    GRANTED_SELECTED_MEDIA("Granted (selected media)"),
    DENIED("Denied"),
    DECLARED_NOT_GRANTED("Declared (not granted)"),
    ACTIVE_PRIVILEGE("Active privilege"),
    ELIGIBLE_NOT_ACTIVE("Eligible component (not active)"),
    STATUS_UNAVAILABLE("Status unavailable"),
    UNKNOWN("Unknown")
}

@Serializable
data class CapabilityFinding(
    val id: String,
    val category: PermissionCategory,
    val name: String,
    val grantState: GrantState,
    val evidenceSource: EvidenceSource,
    val observedAtEpochMs: Long,
    val appVersionName: String,
    val appVersionCode: Long,
    val plainLanguageExplanation: String,
    val actionHint: String? = null,
    val settingsActionType: SettingsActionType = SettingsActionType.APP_DETAILS,
    val protectionLevel: String? = null,
    val recentUseNote: String? = null
)

@Serializable
enum class SettingsActionType {
    APP_DETAILS,
    PRIVACY_DASHBOARD,
    ACCESSIBILITY_SETTINGS,
    NOTIFICATION_LISTENER_SETTINGS,
    USAGE_ACCESS_SETTINGS,
    OVERLAY_SETTINGS,
    ALL_FILES_SETTINGS,
    VPN_SETTINGS,
    DEFAULT_APPS_SETTINGS,
    DEVICE_ADMIN_SETTINGS,
    ACCOUNT_PRIVACY_DISCLOSURE,
    NONE
}

@Serializable
data class SigningIdentity(
    val sha256Digests: List<String>,
    val hasSigningLineageHistory: Boolean,
    val verificationStatus: SignatureVerificationStatus,
    val signerChangedSinceLastScan: Boolean = false,
    val previousSha256Digests: List<String> = emptyList()
)

@Serializable
enum class SignatureVerificationStatus(val displayLabel: String) {
    VERIFIED_INSTALLED_CERTS("Verified via PackageManager"),
    VERIFIED_APKSIG("Verified via apksig"),
    VERIFICATION_UNAVAILABLE("Signature verification unavailable"),
    VERIFICATION_FAILED("Signature verification failed")
}

@Serializable
data class ArtifactCoverage(
    val baseApkScanned: Boolean,
    val scannedSplits: List<String>,
    val missingOrInaccessibleSplits: List<String>,
    val nativeLibrariesDetected: Boolean,
    val nativeAbis: List<String>,
    val obfuscationOrDynamicCodeCaveat: Boolean,
    val manifestParsed: Boolean,
    val dexStringsScanned: Boolean,
    val isImportedArchive: Boolean,
    val coverageSummary: String
)

@Serializable
data class TrackerSignatureMatch(
    val trackerId: String,
    val trackerName: String,
    val category: String,
    val matchedSignature: String,
    val matchedArtifact: String,
    val associatedDomains: List<String>,
    val evidenceSource: EvidenceSource = EvidenceSource.CODE_MATCH,
    val explanation: String = "Static class/package signature found in APK DEX strings. Code presence alone does not prove runtime execution or transmission."
)

@Serializable
data class AppInventoryRecord(
    val packageName: String,
    val appLabel: String,
    val uid: Int,
    val isSystemApp: Boolean,
    val versionName: String,
    val versionCode: Long,
    val profileScope: String,
    val installerPackageName: String?,
    val scannedAtEpochMs: Long,
    val signingIdentity: SigningIdentity,
    val artifactCoverage: ArtifactCoverage,
    val capabilities: List<CapabilityFinding>,
    val trackerMatches: List<TrackerSignatureMatch>,
    val disagreements: List<SourceDisagreement>,
    val isImportedOnly: Boolean = false,
    val visibilityScopeLabel: String = ""
)
