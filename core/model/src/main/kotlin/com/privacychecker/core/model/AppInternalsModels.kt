package com.privacychecker.core.model

import kotlinx.serialization.Serializable

/**
 * Versioned schema for App Internals static, runtime, and external evidence records.
 * Schema v1 strictly separates artifact presence, static dataflow, runtime observations,
 * network egress, and third-party/developer disclosures without collapsing them into a risk score.
 */
object AppInternalsSchema {
    const val SCHEMA_VERSION = 1
    const val SCANNER_VERSION = "1.0.0-internals"
}

@Serializable
enum class InternalsScanCoverage(val displayLabel: String) {
    SCANNED("Scanned"),
    PARTIALLY_SCANNED("Partially scanned"),
    UNAVAILABLE("Unavailable"),
    NO_EVIDENCE_FOUND("No evidence found within scanned scope")
}

@Serializable
enum class InternalsEvidenceStatus(val displayLabel: String) {
    DISCLOSED_BY_DEVELOPER("Disclosed by developer"),
    REPORTED_BY_THIRD_PARTY("Reported by third party"),
    FOUND_IN_CODE("Found in code"),
    VALIDATED_ARTIFACT("Validated artifact"),
    STATED_STATIC_PATH("Stated static path"),
    OBSERVED_IN_COOPERATIVE_TEST("Observed in cooperative test"),
    CONNECTION_OBSERVED("Connection observed"),
    VERIFIED_RECEIPT_IN_TEST("Verified receipt in test"),
    UNKNOWN("Unknown")
}

@Serializable
enum class InternalsPurpose(val displayLabel: String) {
    MODELING("Modeling"),
    PERSONALIZATION("Personalization"),
    ADS("Ads"),
    MEASUREMENT("Measurement"),
    FUNCTIONALITY("Functionality"),
    UNKNOWN("Unknown")
}

@Serializable
enum class ModelContainerFormat(val displayLabel: String) {
    TFLITE_LITERT("LiteRT / TFLite FlatBuffer"),
    EXECUTORCH_PTE("ExecuTorch .pte"),
    ONNX_PROTOBUF("ONNX Protobuf"),
    OPAQUE_OR_UNSUPPORTED("Unsupported / opaque payload")
}

@Serializable
enum class SignalSourceCategory(val displayLabel: String) {
    APP_GENERATED_EVENT("App-generated event"),
    ANDROID_DEVICE_STATE("Android / device state"),
    SENSORS_AND_LOCATION("Sensors & location"),
    USER_MEDIA_AND_CONTENT("User-selected media / content"),
    SERVER_PROVIDED_CONTEXT("Account / server-provided context"),
    DERIVED_FEATURE("Derived feature"),
    MODEL_DOWNLOAD_OR_CONFIG("Model download / remote config"),
    UNKNOWN("Unknown")
}

@Serializable
enum class StaticEdgeConfidence(val displayLabel: String) {
    DIRECT("Direct"),
    CONDITIONAL("Conditional"),
    UNRESOLVED("Unresolved")
}

@Serializable
enum class RuntimeConditionWindow(val displayLabel: String) {
    COLD_LAUNCH("Cold launch"),
    WARM_START("Warm start"),
    FOREGROUND_IDLE("Foreground idle"),
    BACKGROUND_SCREEN_ON("Background screen-on"),
    SCREEN_OFF("Screen-off"),
    OS_CONFIRMED_DOZE("OS-confirmed Doze"),
    RECOVERY("Recovery"),
    NEGATIVE_CONTROL("Negative control")
}

@Serializable
data class ScannedApkPart(
    val splitName: String?,
    val displayName: String,
    val sha256Digest: String,
    val sizeBytes: Long,
    val scanned: Boolean,
    val omissionReason: String? = null
)

@Serializable
data class EvidenceLocator(
    val apkDigestSha256: String,
    val splitName: String?,
    val zipEntryPath: String,
    val dexDescriptor: String? = null,
    val methodOffset: Int? = null,
    val resourceLocator: String? = null
)

@Serializable
data class CandidateArtifact(
    val id: String,
    val candidateKind: String,
    val name: String,
    val locator: EvidenceLocator,
    val matchedDetail: String,
    val purpose: InternalsPurpose = InternalsPurpose.UNKNOWN,
    val status: InternalsEvidenceStatus = InternalsEvidenceStatus.FOUND_IN_CODE,
    val detectorVersion: String = AppInternalsSchema.SCANNER_VERSION
)

@Serializable
data class TensorDescriptor(
    val name: String,
    val shape: List<Int>,
    val elementType: String
)

@Serializable
data class ValidatedModelArtifact(
    val id: String,
    val displayName: String,
    val format: ModelContainerFormat,
    val parserVersion: String,
    val formatRevision: String,
    val artifactSha256: String,
    val sizeBytes: Long,
    val locator: EvidenceLocator,
    val subgraphCount: Int,
    val operatorCount: Int,
    val inputs: List<TensorDescriptor>,
    val outputs: List<TensorDescriptor>,
    val isSharded: Boolean = false,
    val shardGroupKey: String? = null,
    val familyGroupKey: String? = null,
    val familyGroupingReason: String? = null,
    val backendVariant: String? = null,
    val duplicateOfSha256: String? = null,
    val purpose: InternalsPurpose = InternalsPurpose.UNKNOWN,
    val status: InternalsEvidenceStatus = InternalsEvidenceStatus.VALIDATED_ARTIFACT,
    val validationNote: String = ""
)

@Serializable
data class StaticDataflowEdge(
    val id: String,
    val sourceCategory: SignalSourceCategory,
    val sourceSymbol: String,
    val transformOrBuilder: String,
    val targetComponent: String,
    val localConsumer: String? = null,
    val persistenceTarget: String? = null,
    val serializerOrTransport: String? = null,
    val triggerHook: String? = null,
    val confidence: StaticEdgeConfidence,
    val isNonMlHeuristicOrTelemetry: Boolean = false,
    val isInferredRelationship: Boolean = false,
    val unresolvedBoundary: String? = null,
    val locator: EvidenceLocator,
    val purpose: InternalsPurpose = InternalsPurpose.UNKNOWN,
    val status: InternalsEvidenceStatus = InternalsEvidenceStatus.STATED_STATIC_PATH,
    val summary: String
)

@Serializable
data class RuntimeObservationRecord(
    val sessionId: String,
    val packageName: String,
    val conditionWindow: RuntimeConditionWindow,
    val startedAtEpochMs: Long,
    val endedAtEpochMs: Long,
    val scanDigestSha256: String,
    val networkState: String,
    val isCooperativeFixture: Boolean,
    val observedConnectionsCount: Int,
    val observedBytesOut: Long,
    val attributionGapCount: Int,
    val traceEvents: List<String> = emptyList(),
    val verifiedReceiptRunId: String? = null,
    val status: InternalsEvidenceStatus = InternalsEvidenceStatus.CONNECTION_OBSERVED,
    val note: String
)

@Serializable
data class ExternalEvidenceClaim(
    val id: String,
    val title: String,
    val summary: String,
    val sourceLabel: String,
    val evidenceStatus: InternalsEvidenceStatus,
    val purpose: InternalsPurpose = InternalsPurpose.UNKNOWN,
    val claimedFields: List<String> = emptyList(),
    val claimedModelCount: Int? = null,
    val importedAtEpochMs: Long
)

@Serializable
data class ExternalEvidenceImport(
    val schemaVersion: Int = AppInternalsSchema.SCHEMA_VERSION,
    val packageName: String,
    val targetVersionName: String? = null,
    val targetVersionCode: Long? = null,
    val provenanceNote: String,
    val claims: List<ExternalEvidenceClaim>
)

@Serializable
data class InternalsCountBreakdown(
    val candidateEntries: Int,
    val uniqueVerifiedArtifactHashes: Int,
    val opaqueOrUnsupportedPayloads: Int,
    val staticDataflowPaths: Int,
    val observedRuntimeSessions: Int,
    val observedCooperativeInvocations: Int,
    val externalClaims: Int
)

@Serializable
data class AppInternalsReport(
    val schemaVersion: Int = AppInternalsSchema.SCHEMA_VERSION,
    val scannerVersion: String = AppInternalsSchema.SCANNER_VERSION,
    val packageName: String,
    val appLabel: String,
    val versionName: String,
    val versionCode: Long,
    val profileScope: String,
    val signingIdentity: SigningIdentity,
    val scannedAtEpochMs: Long,
    val scanDurationMs: Long,
    val peakHeapDeltaBytes: Long,
    val coverage: InternalsScanCoverage,
    val formatsAndAdaptersRun: List<String>,
    val parts: List<ScannedApkPart>,
    val explicitOmissions: List<String>,
    val unresolvedBoundaries: List<String>,
    val candidateArtifacts: List<CandidateArtifact>,
    val validatedModels: List<ValidatedModelArtifact>,
    val staticEdges: List<StaticDataflowEdge>,
    val runtimeObservations: List<RuntimeObservationRecord>,
    val externalClaims: List<ExternalEvidenceClaim>,
    val counts: InternalsCountBreakdown,
    val isHistoricalSnapshot: Boolean = false
)

@Serializable
data class InternalsVersionDiff(
    val previousVersionName: String,
    val previousVersionCode: Long,
    val currentVersionName: String,
    val currentVersionCode: Long,
    val isCompatibleCoverage: Boolean,
    val coverageChangeNote: String?,
    val addedModels: List<String>,
    val removedModels: List<String>,
    val addedStaticPaths: List<String>,
    val removedStaticPaths: List<String>,
    val addedCandidates: List<String>,
    val removedCandidates: List<String>
)
