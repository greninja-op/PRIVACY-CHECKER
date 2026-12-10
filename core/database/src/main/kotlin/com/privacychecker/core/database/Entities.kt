package com.privacychecker.core.database

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "app_snapshots",
    indices = [Index(value = ["uid"])]
)
data class AppSnapshotEntity(
    @PrimaryKey val packageName: String,
    val appLabel: String,
    val uid: Int,
    val isSystemApp: Boolean,
    val versionName: String,
    val versionCode: Long,
    val profileScope: String,
    val installerPackageName: String?,
    val signerSha256Json: String,
    val hasSigningLineageHistory: Boolean,
    val verificationStatus: String,
    val scannedAtEpochMs: Long,
    val isImportedOnly: Boolean,
    val serializedRecordJson: String
)

@Entity(
    tableName = "aggregated_flows",
    indices = [
        Index(value = ["packageName", "windowEndEpochMs"]),
        Index(value = ["windowEndEpochMs"]),
        Index(
            value = ["uid", "packageName", "protocol", "destinationIp", "destinationPort", "hostname", "decision", "windowBucketEpochMs"],
            unique = true
        )
    ]
)
data class AggregatedFlowEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val uid: Int,
    val packageName: String?,
    val sharedPackagesJson: String,
    val attributionStatus: String,
    val protocol: String,
    val ipFamily: String,
    val sourceIp: String,
    val sourcePort: Int,
    val destinationIp: String,
    val destinationPort: Int,
    val hostname: String?,
    val hostnameEvidence: String,
    val decision: String,
    val decisionReason: String,
    val ruleId: String?,
    val bytesOut: Long,
    val bytesIn: Long,
    val hitCount: Long,
    val windowBucketEpochMs: Long,
    val windowStartEpochMs: Long,
    val windowEndEpochMs: Long,
    val appVersionName: String?,
    val networkTransport: String,
    val echObserved: Boolean = false
)

@Entity(
    tableName = "firewall_rules",
    indices = [Index(value = ["packageName"]), Index(value = ["enabled"])]
)
data class FirewallRuleEntity(
    @PrimaryKey val id: String,
    val scope: String,
    val targetType: String,
    val packageName: String?,
    val targetValue: String,
    val enabled: Boolean,
    val createdAtEpochMs: Long,
    val expiresAtEpochMs: Long?,
    val reason: String,
    val requiresSignerReconfirmation: Boolean,
    val pinnedSignerSha256: String?,
    val profileScope: String? = null,
    val compatibilityWarning: String?,
    val revision: Long = 1L,
    val trialId: String? = null,
    val monotonicCreatedElapsedMs: Long? = null,
    val monotonicExpiresElapsedMs: Long? = null
)

@Entity(
    tableName = "guided_sessions",
    indices = [Index(value = ["packageName"]), Index(value = ["updatedAtEpochMs"])]
)
data class GuidedSessionEntity(
    @PrimaryKey val sessionId: String,
    val packageName: String,
    val phase: String,
    val serializedSessionJson: String,
    val createdAtEpochMs: Long,
    val updatedAtEpochMs: Long
)

@Entity(
    tableName = "health_transitions",
    indices = [Index(value = ["reasonCode", "vpnState"], unique = true), Index(value = ["lastObservedEpochMs"])]
)
data class HealthTransitionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val reasonCode: String,
    val vpnState: String,
    val detail: String,
    val occurrenceCount: Long,
    val firstObservedEpochMs: Long,
    val lastObservedEpochMs: Long
)

@Entity(tableName = "rule_undo_history")
data class RuleUndoEntryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val actionType: String, // "CREATED", "DELETED", "TOGGLED"
    val previousRuleJson: String?,
    val newRuleJson: String?,
    val recordedAtEpochMs: Long
)

@Entity(tableName = "user_test_outcomes")
data class UserTestOutcomeEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val packageName: String,
    val ruleId: String?,
    val actionLabel: String,
    val baselineFlowsCount: Int,
    val postRuleFlowsCount: Int,
    val blockedFlowsCount: Int,
    val featureOutcome: String,
    val notes: String,
    val recordedAtEpochMs: Long
)

@Entity(
    tableName = "app_internals_snapshots",
    primaryKeys = ["packageName", "versionCode", "profileScope"],
    indices = [Index(value = ["packageName", "scannedAtEpochMs"])]
)
data class AppInternalsSnapshotEntity(
    val packageName: String,
    val versionCode: Long,
    val versionName: String,
    val profileScope: String,
    val coverage: String,
    val scannedAtEpochMs: Long,
    val scanDigestSha256: String,
    val serializedReportJson: String
)

@Entity(
    tableName = "runtime_observation_sessions",
    indices = [Index(value = ["packageName", "startedAtEpochMs"])]
)
data class RuntimeObservationEntity(
    @PrimaryKey val sessionId: String,
    val packageName: String,
    val conditionWindow: String,
    val startedAtEpochMs: Long,
    val serializedRecordJson: String
)

@Entity(
    tableName = "external_evidence_claims",
    indices = [Index(value = ["packageName", "importedAtEpochMs"])]
)
data class ExternalEvidenceEntity(
    @PrimaryKey val id: String,
    val packageName: String,
    val importedAtEpochMs: Long,
    val serializedClaimJson: String
)
