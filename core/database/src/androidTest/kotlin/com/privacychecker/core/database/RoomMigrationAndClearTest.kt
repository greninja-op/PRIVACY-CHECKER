package com.privacychecker.core.database

import android.content.Context
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.privacychecker.core.model.*
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Verifies authentic Room v1 -> v2 -> v3 -> v4 schema migrations preserve permanent rules,
 * keep expired trials expired, and clearAllOwnedHistory() clears buffered evidence while retaining rules.
 */
@RunWith(AndroidJUnit4::class)
class RoomMigrationAndClearTest {

    @Test
    fun migrateV1ToV4_preservesPermanentRulesAndExpiredTrials_andClearHistoryRetainsRules() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val dbName = "migration_test_v1_v4.db"
        context.deleteDatabase(dbName)

        // Create authentic v1 schema and seed 1 permanent rule + 1 expired trial rule
        val v1Helper = FrameworkSQLiteOpenHelperFactory().create(
            SupportSQLiteOpenHelper.Configuration.builder(context)
                .name(dbName)
                .callback(object : SupportSQLiteOpenHelper.Callback(1) {
                    override fun onCreate(db: SupportSQLiteDatabase) {
                        db.execSQL("CREATE TABLE IF NOT EXISTS `app_snapshots` (`packageName` TEXT NOT NULL, `appLabel` TEXT NOT NULL, `uid` INTEGER NOT NULL, `isSystemApp` INTEGER NOT NULL, `versionName` TEXT NOT NULL, `versionCode` INTEGER NOT NULL, `profileScope` TEXT NOT NULL, `installerPackageName` TEXT, `signerSha256Json` TEXT NOT NULL, `hasSigningLineageHistory` INTEGER NOT NULL, `verificationStatus` TEXT NOT NULL, `scannedAtEpochMs` INTEGER NOT NULL, `isImportedOnly` INTEGER NOT NULL, `serializedRecordJson` TEXT NOT NULL, PRIMARY KEY(`packageName`))")
                        db.execSQL("CREATE INDEX IF NOT EXISTS `index_app_snapshots_uid` ON `app_snapshots` (`uid`)")
                        db.execSQL("CREATE TABLE IF NOT EXISTS `aggregated_flows` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `uid` INTEGER NOT NULL, `packageName` TEXT, `sharedPackagesJson` TEXT NOT NULL, `attributionStatus` TEXT NOT NULL, `protocol` TEXT NOT NULL, `ipFamily` TEXT NOT NULL, `sourceIp` TEXT NOT NULL, `sourcePort` INTEGER NOT NULL, `destinationIp` TEXT NOT NULL, `destinationPort` INTEGER NOT NULL, `hostname` TEXT, `hostnameEvidence` TEXT NOT NULL, `decision` TEXT NOT NULL, `decisionReason` TEXT NOT NULL, `ruleId` TEXT, `bytesOut` INTEGER NOT NULL, `bytesIn` INTEGER NOT NULL, `hitCount` INTEGER NOT NULL, `windowBucketEpochMs` INTEGER NOT NULL, `windowStartEpochMs` INTEGER NOT NULL, `windowEndEpochMs` INTEGER NOT NULL, `appVersionName` TEXT, `networkTransport` TEXT NOT NULL, `echObserved` INTEGER NOT NULL)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS `index_aggregated_flows_packageName_windowEndEpochMs` ON `aggregated_flows` (`packageName`, `windowEndEpochMs`)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS `index_aggregated_flows_windowEndEpochMs` ON `aggregated_flows` (`windowEndEpochMs`)")
                        db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS `index_aggregated_flows_uid_packageName_protocol_destinationIp_destinationPort_hostname_decision_windowBucketEpochMs` ON `aggregated_flows` (`uid`, `packageName`, `protocol`, `destinationIp`, `destinationPort`, `hostname`, `decision`, `windowBucketEpochMs`)")
                        db.execSQL("CREATE TABLE IF NOT EXISTS `firewall_rules` (`id` TEXT NOT NULL, `scope` TEXT NOT NULL, `targetType` TEXT NOT NULL, `packageName` TEXT, `targetValue` TEXT NOT NULL, `enabled` INTEGER NOT NULL, `createdAtEpochMs` INTEGER NOT NULL, `expiresAtEpochMs` INTEGER, `reason` TEXT NOT NULL, `requiresSignerReconfirmation` INTEGER NOT NULL, `pinnedSignerSha256` TEXT, `profileScope` TEXT, `compatibilityWarning` TEXT, PRIMARY KEY(`id`))")
                        db.execSQL("CREATE INDEX IF NOT EXISTS `index_firewall_rules_packageName` ON `firewall_rules` (`packageName`)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS `index_firewall_rules_enabled` ON `firewall_rules` (`enabled`)")
                        db.execSQL("CREATE TABLE IF NOT EXISTS `rule_undo_history` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `actionType` TEXT NOT NULL, `previousRuleJson` TEXT, `newRuleJson` TEXT, `recordedAtEpochMs` INTEGER NOT NULL)")
                        db.execSQL("CREATE TABLE IF NOT EXISTS `user_test_outcomes` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `packageName` TEXT NOT NULL, `ruleId` TEXT, `actionLabel` TEXT NOT NULL, `baselineFlowsCount` INTEGER NOT NULL, `postRuleFlowsCount` INTEGER NOT NULL, `blockedFlowsCount` INTEGER NOT NULL, `featureOutcome` TEXT NOT NULL, `notes` TEXT NOT NULL, `recordedAtEpochMs` INTEGER NOT NULL)")

                        db.execSQL("INSERT INTO firewall_rules VALUES ('perm-1', 'APP_SPECIFIC', 'EXACT_HOST', 'com.example.a', 'ads.example.com', 1, 1000, NULL, 'Permanent test', 0, NULL, NULL, NULL)")
                        db.execSQL("INSERT INTO firewall_rules VALUES ('trial-expired', 'APP_SPECIFIC', 'APP_OFFLINE', 'com.example.b', 'com.example.b', 1, 1000, 2000, 'Expired trial', 0, NULL, NULL, NULL)")
                    }
                    override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {}
                })
                .build()
        )
        v1Helper.writableDatabase.close()
        v1Helper.close()

        // Open with Room v4 and run MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4
        val db = Room.databaseBuilder(context, PrivacyAuditorDatabase::class.java, dbName)
            .addMigrations(
                PrivacyAuditorDatabase.MIGRATION_1_2,
                PrivacyAuditorDatabase.MIGRATION_2_3,
                PrivacyAuditorDatabase.MIGRATION_3_4
            )
            .build()
        try {
            val repo = PrivacyAuditorRepository(db)
            val now = 10_000_000L
            repo.expireRulesIfNeeded(now, now)
            val rules = repo.getRules()
            assertEquals(2, rules.size)
            assertTrue(rules.first { it.id == "perm-1" }.enabled)
            assertFalse(rules.first { it.id == "trial-expired" }.enabled)

            // Seed buffered evidence and confirm clearAllOwnedHistory() erases evidence while retaining rules
            repo.recordHealthTransition(HealthReasonCode.VPN_STARTED, VpnEnforcementState.MONITORING, "test")
            repo.clearAllOwnedHistory()
            assertTrue(repo.getHealthTransitionsSnapshot().isEmpty())
            assertEquals(2, repo.getRules().size)
        } finally {
            db.close()
            context.deleteDatabase(dbName)
        }
    }
}
