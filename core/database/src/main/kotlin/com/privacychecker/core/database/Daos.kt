package com.privacychecker.core.database

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

data class AppSnapshotSummaryTuple(
    val packageName: String,
    val appLabel: String,
    val uid: Int,
    val isSystemApp: Boolean,
    val versionName: String,
    val versionCode: Long,
    val profileScope: String,
    val installerPackageName: String?,
    val hasSigningLineageHistory: Boolean,
    val verificationStatus: String,
    val scannedAtEpochMs: Long,
    val isImportedOnly: Boolean
)

@Dao
interface AppSnapshotDao {
    @Query("SELECT * FROM app_snapshots ORDER BY appLabel COLLATE NOCASE ASC")
    fun observeAll(): Flow<List<AppSnapshotEntity>>

    @Query(
        """
        SELECT packageName, appLabel, uid, isSystemApp, versionName, versionCode,
               profileScope, installerPackageName, hasSigningLineageHistory,
               verificationStatus, scannedAtEpochMs, isImportedOnly
        FROM app_snapshots
        ORDER BY appLabel COLLATE NOCASE ASC
        """
    )
    fun observeSummaries(): Flow<List<AppSnapshotSummaryTuple>>

    @Query("SELECT * FROM app_snapshots WHERE packageName = :packageName LIMIT 1")
    suspend fun getByPackage(packageName: String): AppSnapshotEntity?

    @Query("SELECT * FROM app_snapshots WHERE uid = :uid")
    suspend fun getByUid(uid: Int): List<AppSnapshotEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(items: List<AppSnapshotEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(item: AppSnapshotEntity)

    @Query("SELECT packageName FROM app_snapshots WHERE isImportedOnly = 0")
    suspend fun getAllInstalledPackageNames(): List<String>

    @Query("DELETE FROM app_snapshots WHERE packageName = :packageName")
    suspend fun deleteByPackage(packageName: String)
}

@Dao
interface AggregatedFlowDao {
    @Query("SELECT * FROM aggregated_flows ORDER BY windowEndEpochMs DESC LIMIT :limit")
    fun observeRecent(limit: Int = 500): Flow<List<AggregatedFlowEntity>>

    @Query("SELECT * FROM aggregated_flows WHERE packageName = :packageName ORDER BY windowEndEpochMs DESC LIMIT :limit")
    fun observeForPackage(packageName: String, limit: Int = 200): Flow<List<AggregatedFlowEntity>>

    @Query("SELECT * FROM aggregated_flows ORDER BY windowEndEpochMs DESC LIMIT :limit")
    suspend fun getRecentSnapshot(limit: Int = 500): List<AggregatedFlowEntity>

    @Query(
        """
        SELECT * FROM aggregated_flows 
        WHERE uid = :uid 
          AND ((packageName IS NULL AND :packageName IS NULL) OR packageName = :packageName)
          AND protocol = :protocol
          AND destinationIp = :destinationIp
          AND destinationPort = :destinationPort
          AND ((hostname IS NULL AND :hostname IS NULL) OR hostname = :hostname)
          AND decision = :decision
          AND windowBucketEpochMs = :bucket
        LIMIT 1
        """
    )
    suspend fun findBucket(
        uid: Int,
        packageName: String?,
        protocol: String,
        destinationIp: String,
        destinationPort: Int,
        hostname: String?,
        decision: String,
        bucket: Long
    ): AggregatedFlowEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: AggregatedFlowEntity)

    @Query("DELETE FROM aggregated_flows WHERE windowEndEpochMs < :cutoffEpochMs")
    suspend fun deleteOlderThan(cutoffEpochMs: Long)

    @Query("DELETE FROM aggregated_flows WHERE id NOT IN (SELECT id FROM aggregated_flows ORDER BY windowEndEpochMs DESC LIMIT :maxRows)")
    suspend fun trimToMaxRows(maxRows: Int)

    @Query("DELETE FROM aggregated_flows")
    suspend fun clearAll()
}

@Dao
interface FirewallRuleDao {
    @Query("SELECT * FROM firewall_rules ORDER BY createdAtEpochMs DESC")
    fun observeAll(): Flow<List<FirewallRuleEntity>>

    @Query("SELECT * FROM firewall_rules")
    suspend fun getAll(): List<FirewallRuleEntity>

    @Query("SELECT * FROM firewall_rules WHERE packageName = :packageName")
    suspend fun getForPackage(packageName: String): List<FirewallRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(rule: FirewallRuleEntity)

    @Query("DELETE FROM firewall_rules WHERE id = :id")
    suspend fun deleteById(id: String)

    @Query("UPDATE firewall_rules SET requiresSignerReconfirmation = 1, enabled = 0 WHERE packageName = :packageName")
    suspend fun flagSignerReconfirmation(packageName: String)

    @Query("DELETE FROM firewall_rules")
    suspend fun clearAll()
}

@Dao
interface RuleUndoDao {
    @Insert
    suspend fun insert(entry: RuleUndoEntryEntity)

    @Query("SELECT * FROM rule_undo_history ORDER BY id DESC LIMIT 1")
    suspend fun getLatest(): RuleUndoEntryEntity?

    @Query("DELETE FROM rule_undo_history WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM rule_undo_history WHERE id NOT IN (SELECT id FROM rule_undo_history ORDER BY id DESC LIMIT 50)")
    suspend fun trimHistory()
}

@Dao
interface UserTestOutcomeDao {
    @Query("SELECT * FROM user_test_outcomes ORDER BY recordedAtEpochMs DESC LIMIT 100")
    fun observeAll(): Flow<List<UserTestOutcomeEntity>>

    @Insert
    suspend fun insert(entity: UserTestOutcomeEntity)

    @Query("DELETE FROM user_test_outcomes")
    suspend fun clearAll()
}

@Dao
interface GuidedSessionDao {
    @Query("SELECT * FROM guided_sessions ORDER BY updatedAtEpochMs DESC LIMIT 100")
    fun observeAll(): Flow<List<GuidedSessionEntity>>

    @Query("SELECT * FROM guided_sessions WHERE sessionId = :sessionId LIMIT 1")
    suspend fun getById(sessionId: String): GuidedSessionEntity?

    @Query("SELECT * FROM guided_sessions WHERE phase NOT IN ('COMPLETED', 'INTERRUPTED')")
    suspend fun getInProgress(): List<GuidedSessionEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: GuidedSessionEntity)

    @Query("DELETE FROM guided_sessions")
    suspend fun clearAll()
}

@Dao
interface HealthTransitionDao {
    @Query("SELECT * FROM health_transitions ORDER BY lastObservedEpochMs DESC LIMIT 100")
    fun observeAll(): Flow<List<HealthTransitionEntity>>

    @Query("SELECT * FROM health_transitions ORDER BY lastObservedEpochMs DESC LIMIT 100")
    suspend fun getSnapshot(): List<HealthTransitionEntity>

    @Query("SELECT * FROM health_transitions WHERE reasonCode = :reasonCode AND vpnState = :vpnState LIMIT 1")
    suspend fun findByKey(reasonCode: String, vpnState: String): HealthTransitionEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entity: HealthTransitionEntity)

    @Query("DELETE FROM health_transitions WHERE id NOT IN (SELECT id FROM health_transitions ORDER BY lastObservedEpochMs DESC LIMIT 100)")
    suspend fun trimToMaxRows()

    @Query("DELETE FROM health_transitions")
    suspend fun clearAll()
}

@Dao
interface AppInternalsDao {
    @Query("SELECT * FROM app_internals_snapshots WHERE packageName = :packageName ORDER BY scannedAtEpochMs DESC LIMIT 10")
    fun observeForPackage(packageName: String): Flow<List<AppInternalsSnapshotEntity>>

    @Query("SELECT * FROM app_internals_snapshots WHERE packageName = :packageName ORDER BY scannedAtEpochMs DESC LIMIT 10")
    suspend fun getForPackage(packageName: String): List<AppInternalsSnapshotEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertSnapshot(entity: AppInternalsSnapshotEntity)

    @Query("DELETE FROM app_internals_snapshots")
    suspend fun clearSnapshots()

    @Query("SELECT * FROM runtime_observation_sessions WHERE packageName = :packageName ORDER BY startedAtEpochMs DESC LIMIT 50")
    fun observeRuntimeObservations(packageName: String): Flow<List<RuntimeObservationEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertRuntimeObservation(entity: RuntimeObservationEntity)

    @Query("DELETE FROM runtime_observation_sessions")
    suspend fun clearRuntimeObservations()

    @Query("SELECT * FROM external_evidence_claims WHERE packageName = :packageName ORDER BY importedAtEpochMs DESC LIMIT 200")
    fun observeExternalEvidence(packageName: String): Flow<List<ExternalEvidenceEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertExternalEvidence(entities: List<ExternalEvidenceEntity>)

    @Query("DELETE FROM external_evidence_claims")
    suspend fun clearExternalEvidence()
}
