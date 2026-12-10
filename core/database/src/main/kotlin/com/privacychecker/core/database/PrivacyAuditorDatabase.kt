package com.privacychecker.core.database

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        AppSnapshotEntity::class,
        AggregatedFlowEntity::class,
        FirewallRuleEntity::class,
        RuleUndoEntryEntity::class,
        UserTestOutcomeEntity::class,
        GuidedSessionEntity::class,
        HealthTransitionEntity::class,
        AppInternalsSnapshotEntity::class,
        RuntimeObservationEntity::class,
        ExternalEvidenceEntity::class
    ],
    version = 4,
    exportSchema = false
)
abstract class PrivacyAuditorDatabase : RoomDatabase() {
    abstract fun appSnapshotDao(): AppSnapshotDao
    abstract fun aggregatedFlowDao(): AggregatedFlowDao
    abstract fun firewallRuleDao(): FirewallRuleDao
    abstract fun ruleUndoDao(): RuleUndoDao
    abstract fun userTestOutcomeDao(): UserTestOutcomeDao
    abstract fun guidedSessionDao(): GuidedSessionDao
    abstract fun healthTransitionDao(): HealthTransitionDao
    abstract fun appInternalsDao(): AppInternalsDao

    companion object {
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE firewall_rules ADD COLUMN revision INTEGER NOT NULL DEFAULT 1")
                db.execSQL("ALTER TABLE firewall_rules ADD COLUMN trialId TEXT")
                db.execSQL("ALTER TABLE firewall_rules ADD COLUMN monotonicCreatedElapsedMs INTEGER")
                db.execSQL("ALTER TABLE firewall_rules ADD COLUMN monotonicExpiresElapsedMs INTEGER")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS guided_sessions (
                        sessionId TEXT NOT NULL PRIMARY KEY,
                        packageName TEXT NOT NULL,
                        phase TEXT NOT NULL,
                        serializedSessionJson TEXT NOT NULL,
                        createdAtEpochMs INTEGER NOT NULL,
                        updatedAtEpochMs INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS index_guided_sessions_packageName ON guided_sessions(packageName)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_guided_sessions_updatedAtEpochMs ON guided_sessions(updatedAtEpochMs)")
            }
        }

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS health_transitions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        reasonCode TEXT NOT NULL,
                        vpnState TEXT NOT NULL,
                        detail TEXT NOT NULL,
                        occurrenceCount INTEGER NOT NULL,
                        firstObservedEpochMs INTEGER NOT NULL,
                        lastObservedEpochMs INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_health_transitions_reasonCode_vpnState ON health_transitions(reasonCode, vpnState)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_health_transitions_lastObservedEpochMs ON health_transitions(lastObservedEpochMs)")
            }
        }

        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS app_internals_snapshots (
                        packageName TEXT NOT NULL,
                        versionCode INTEGER NOT NULL,
                        versionName TEXT NOT NULL,
                        profileScope TEXT NOT NULL,
                        coverage TEXT NOT NULL,
                        scannedAtEpochMs INTEGER NOT NULL,
                        scanDigestSha256 TEXT NOT NULL,
                        serializedReportJson TEXT NOT NULL,
                        PRIMARY KEY(packageName, versionCode, profileScope)
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS index_app_internals_snapshots_packageName_scannedAtEpochMs ON app_internals_snapshots(packageName, scannedAtEpochMs)")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS runtime_observation_sessions (
                        sessionId TEXT NOT NULL PRIMARY KEY,
                        packageName TEXT NOT NULL,
                        conditionWindow TEXT NOT NULL,
                        startedAtEpochMs INTEGER NOT NULL,
                        serializedRecordJson TEXT NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS index_runtime_observation_sessions_packageName_startedAtEpochMs ON runtime_observation_sessions(packageName, startedAtEpochMs)")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS external_evidence_claims (
                        id TEXT NOT NULL PRIMARY KEY,
                        packageName TEXT NOT NULL,
                        importedAtEpochMs INTEGER NOT NULL,
                        serializedClaimJson TEXT NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS index_external_evidence_claims_packageName_importedAtEpochMs ON external_evidence_claims(packageName, importedAtEpochMs)")
            }
        }

        @Volatile
        private var instance: PrivacyAuditorDatabase? = null

        fun getInstance(context: Context): PrivacyAuditorDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    PrivacyAuditorDatabase::class.java,
                    "privacy_auditor.db"
                )
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4)
                    .build()
                    .also { instance = it }
            }
        }
    }
}
