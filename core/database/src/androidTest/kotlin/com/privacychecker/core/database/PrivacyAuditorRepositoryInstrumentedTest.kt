package com.privacychecker.core.database

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.privacychecker.core.model.*
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PrivacyAuditorRepositoryInstrumentedTest {

    private lateinit var db: PrivacyAuditorDatabase
    private lateinit var repository: PrivacyAuditorRepository

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        db = Room.inMemoryDatabaseBuilder(context, PrivacyAuditorDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        repository = PrivacyAuditorRepository(db)
    }

    @After
    fun tearDown() {
        db.close()
    }

    private fun sampleApp(
        packageName: String,
        label: String = packageName,
        uid: Int = 10100,
        sha256: List<String> = listOf("aaaa1111"),
        hasLineage: Boolean = false,
        isImportedOnly: Boolean = false
    ) = AppInventoryRecord(
        packageName = packageName,
        appLabel = label,
        uid = uid,
        isSystemApp = false,
        versionName = "1.0.0",
        versionCode = 1L,
        profileScope = "User 0",
        installerPackageName = if (isImportedOnly) null else "com.android.vending",
        scannedAtEpochMs = 1_700_000_000_000L,
        signingIdentity = SigningIdentity(
            sha256Digests = sha256,
            hasSigningLineageHistory = hasLineage,
            verificationStatus = if (isImportedOnly) {
                SignatureVerificationStatus.VERIFIED_APKSIG
            } else {
                SignatureVerificationStatus.VERIFIED_INSTALLED_CERTS
            }
        ),
        artifactCoverage = ArtifactCoverage(
            baseApkScanned = true,
            scannedSplits = emptyList(),
            missingOrInaccessibleSplits = emptyList(),
            nativeLibrariesDetected = false,
            nativeAbis = emptyList(),
            obfuscationOrDynamicCodeCaveat = true,
            manifestParsed = true,
            dexStringsScanned = true,
            isImportedArchive = isImportedOnly,
            coverageSummary = "Base APK scanned"
        ),
        capabilities = emptyList(),
        trackerMatches = emptyList(),
        disagreements = emptyList(),
        isImportedOnly = isImportedOnly,
        visibilityScopeLabel = "Test"
    )

    private fun sampleFlow(
        uid: Int = 10100,
        packageName: String? = "com.example.one",
        hostname: String? = "api.example.com",
        decision: FlowDecision = FlowDecision.ALLOWED,
        bytesOut: Long = 100L,
        bytesIn: Long = 200L,
        hitCount: Long = 1L,
        windowEndEpochMs: Long = System.currentTimeMillis(),
        echObserved: Boolean = false
    ) = FlowObservation(
        uid = uid,
        packageName = packageName,
        attributionStatus = if (packageName != null) UidAttributionStatus.UNIQUE_OWNER else UidAttributionStatus.UNKNOWN_OWNER,
        protocol = TransportProtocol.TCP,
        ipFamily = IpFamily.IPV4,
        sourceIp = "10.215.0.2",
        sourcePort = 51000,
        destinationIp = "93.184.216.34",
        destinationPort = 443,
        hostname = hostname,
        hostnameEvidence = if (hostname != null) HostnameEvidenceType.TLS_SNI else HostnameEvidenceType.NONE,
        decision = decision,
        decisionReason = "Test flow",
        bytesOut = bytesOut,
        bytesIn = bytesIn,
        hitCount = hitCount,
        windowStartEpochMs = windowEndEpochMs - 1_000L,
        windowEndEpochMs = windowEndEpochMs,
        echObserved = echObserved
    )

    @Test
    fun appSnapshotDao_upsertQueryAndPruneMissingInstalledPreservesImported() = runTest {
        val appOne = sampleApp("com.example.one", label = "Alpha App", uid = 10101)
        val appTwo = sampleApp("com.example.two", label = "Beta App", uid = 10102)
        val imported = sampleApp("com.example.imported", label = "Imported App", uid = -1, isImportedOnly = true)

        repository.saveAppSnapshots(listOf(appOne, appTwo, imported), pruneMissingInstalled = false)

        val byUid = db.appSnapshotDao().getByUid(10101)
        assertEquals(1, byUid.size)
        assertEquals("com.example.one", byUid.first().packageName)

        val installedNames = db.appSnapshotDao().getAllInstalledPackageNames().toSet()
        assertEquals(setOf("com.example.one", "com.example.two"), installedNames)

        // Prune missing installed apps while keeping imported-only snapshots intact
        repository.saveAppSnapshots(listOf(appOne), pruneMissingInstalled = true)

        val observed = repository.observeApps().first().associateBy { it.packageName }
        assertTrue(observed.containsKey("com.example.one"))
        assertFalse(observed.containsKey("com.example.two"))
        assertTrue(observed.containsKey("com.example.imported"))
    }

    @Test
    fun recordAggregatedFlow_aggregatesSameBucketAndAppliesRetentionTrimming() = runTest {
        val now = System.currentTimeMillis()
        val bucketBase = (now / PrivacyAuditorRepository.DEFAULT_BUCKET_MS) * PrivacyAuditorRepository.DEFAULT_BUCKET_MS

        // First write on a fresh repository triggers initial pruning, so insert an expired flow first
        val expiredFlow = sampleFlow(
            packageName = "com.example.old",
            hostname = "old.example.com",
            windowEndEpochMs = now - (4 * 3_600_000L)
        )
        repository.recordAggregatedFlow(expiredFlow, retentionHours = 1)
        assertTrue(repository.getRecentFlowsSnapshot().isEmpty())

        // Two observations in the same 60s bucket merge into a single row
        repository.recordAggregatedFlow(
            sampleFlow(
                packageName = "com.example.one",
                hostname = "api.example.com",
                bytesOut = 120L,
                bytesIn = 300L,
                hitCount = 1L,
                windowEndEpochMs = bucketBase + 1_000L,
                echObserved = false
            ),
            retentionHours = 24
        )
        repository.recordAggregatedFlow(
            sampleFlow(
                packageName = "com.example.one",
                hostname = "api.example.com",
                bytesOut = 80L,
                bytesIn = 200L,
                hitCount = 2L,
                windowEndEpochMs = bucketBase + 5_000L,
                echObserved = true
            ),
            retentionHours = 24
        )

        // Two observations with NULL packageName and NULL hostname also aggregate cleanly
        repository.recordAggregatedFlow(
            sampleFlow(
                uid = -1,
                packageName = null,
                hostname = null,
                bytesOut = 40L,
                bytesIn = 0L,
                hitCount = 1L,
                windowEndEpochMs = bucketBase + 2_000L
            ),
            retentionHours = 24
        )
        repository.recordAggregatedFlow(
            sampleFlow(
                uid = -1,
                packageName = null,
                hostname = null,
                bytesOut = 60L,
                bytesIn = 0L,
                hitCount = 1L,
                windowEndEpochMs = bucketBase + 4_000L
            ),
            retentionHours = 24
        )

        val flows = repository.getRecentFlowsSnapshot()
        assertEquals(2, flows.size)

        val appFlow = flows.first { it.packageName == "com.example.one" }
        assertEquals(200L, appFlow.bytesOut)
        assertEquals(500L, appFlow.bytesIn)
        assertEquals(3L, appFlow.hitCount)
        assertTrue(appFlow.echObserved)
        assertEquals(bucketBase + 5_000L, appFlow.windowEndEpochMs)

        val unknownFlow = flows.first { it.packageName == null }
        assertEquals(100L, unknownFlow.bytesOut)
        assertEquals(2L, unknownFlow.hitCount)

        // Verify DAO trimToMaxRows retains only the newest row
        db.aggregatedFlowDao().trimToMaxRows(1)
        val trimmed = repository.getRecentFlowsSnapshot()
        assertEquals(1, trimmed.size)
        assertEquals(bucketBase + 5_000L, trimmed.first().windowEndEpochMs)
    }

    @Test
    fun addRuleToggleDeleteAndUndoLastRuleChange_restoresEachStep() = runTest {
        val created = repository.addRule(
            scope = RuleScope.APP_SPECIFIC,
            targetType = RuleTargetType.EXACT_HOST,
            packageName = "com.example.one",
            targetValue = "  Tracker.Example.COM ",
            reason = "Block tracker host"
        )
        assertEquals("tracker.example.com", created.targetValue)
        assertTrue(created.enabled)
        assertEquals(1, repository.getRules().size)

        repository.toggleOrReconfirmRule(created.id, enabled = false)
        assertFalse(repository.getRules().single().enabled)

        // Undo TOGGLED -> back to enabled
        assertTrue(repository.undoLastRuleChange())
        assertTrue(repository.getRules().single().enabled)

        repository.deleteRule(created.id)
        assertTrue(repository.getRules().isEmpty())

        // Undo DELETED -> restored
        assertTrue(repository.undoLastRuleChange())
        assertEquals(1, repository.getRules().size)

        // Undo CREATED -> removed
        assertTrue(repository.undoLastRuleChange())
        assertTrue(repository.getRules().isEmpty())

        // Empty stack returns false
        assertFalse(repository.undoLastRuleChange())
    }

    @Test
    fun signerChangeIsolation_importedSnapshotIsolatedFromInstalledAppAndRules() = runTest {
        val installed = sampleApp("com.example.target", sha256 = listOf("aaa111"), isImportedOnly = false)
        repository.saveAppSnapshots(listOf(installed))

        val rule = repository.addRule(
            scope = RuleScope.APP_SPECIFIC,
            targetType = RuleTargetType.APP_OFFLINE,
            packageName = "com.example.target",
            targetValue = "com.example.target",
            reason = "Offline test",
            pinnedSignerSha256 = "aaa111"
        )

        // Importing an unsigned/differently-signed APK with the same packageName must NOT trigger signer warning
        val importedSamePkg = sampleApp("com.example.target", sha256 = listOf("bbb222"), isImportedOnly = true)
        val importedAlerts = repository.saveAppSnapshots(listOf(importedSamePkg))
        assertTrue(importedAlerts.isEmpty())

        val storedInstalled = repository.getApp("com.example.target")
        val storedImported = repository.getApp("com.example.target::imported")
        assertNotNull(storedInstalled)
        assertNotNull(storedImported)
        assertFalse(storedInstalled!!.signingIdentity.signerChangedSinceLastScan)
        assertTrue(storedImported!!.isImportedOnly)

        val ruleAfterImport = repository.getRules().single { it.id == rule.id }
        assertTrue(ruleAfterImport.enabled)
        assertFalse(ruleAfterImport.requiresSignerReconfirmation)

        // Updating the installed package with a different signer without lineage MUST trigger pause + warning
        val updatedInstalled = sampleApp("com.example.target", sha256 = listOf("ccc333"), hasLineage = false, isImportedOnly = false)
        val installedAlerts = repository.saveAppSnapshots(listOf(updatedInstalled))
        assertEquals(listOf("com.example.target"), installedAlerts)

        val flaggedApp = repository.getApp("com.example.target")!!
        assertTrue(flaggedApp.signingIdentity.signerChangedSinceLastScan)
        assertEquals(listOf("aaa111"), flaggedApp.signingIdentity.previousSha256Digests)

        val pausedRule = repository.getRules().single { it.id == rule.id }
        assertFalse(pausedRule.enabled)
        assertTrue(pausedRule.requiresSignerReconfirmation)

        // Reconfirming the rule re-enables it and updates pinnedSignerSha256
        repository.toggleOrReconfirmRule(rule.id, enabled = true)
        val reconfirmed = repository.getRules().single { it.id == rule.id }
        assertTrue(reconfirmed.enabled)
        assertFalse(reconfirmed.requiresSignerReconfirmation)
        assertEquals("ccc333", reconfirmed.pinnedSignerSha256)
    }
}
