package com.privacychecker.core.inspector

import android.Manifest
import com.privacychecker.core.model.*
import org.junit.Assert.assertTrue
import org.junit.Test

class ReduceAccessPlannerTest {

    @Test
    fun buildActions_coversAllFivePrompt02CategoriesWithFourExplanations() {
        val app = AppInventoryRecord(
            packageName = "com.example.chat",
            appLabel = "Example Chat",
            uid = 10250,
            isSystemApp = false,
            versionName = "2.1.0",
            versionCode = 21L,
            profileScope = "User 0",
            installerPackageName = "com.android.vending",
            scannedAtEpochMs = 1_700_000_000_000L,
            signingIdentity = SigningIdentity(
                sha256Digests = listOf("deadbeef"),
                hasSigningLineageHistory = false,
                verificationStatus = SignatureVerificationStatus.VERIFIED_INSTALLED_CERTS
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
                isImportedArchive = false,
                coverageSummary = "Base APK scanned"
            ),
            capabilities = listOf(
                CapabilityFinding(
                    id = "rt-contacts",
                    category = PermissionCategory.RUNTIME,
                    name = Manifest.permission.READ_CONTACTS,
                    grantState = GrantState.GRANTED,
                    evidenceSource = EvidenceSource.OS_REPORTED,
                    observedAtEpochMs = 1_700_000_000_000L,
                    appVersionName = "2.1.0",
                    appVersionCode = 21L,
                    plainLanguageExplanation = "Granted"
                ),
                CapabilityFinding(
                    id = "spec-nls",
                    category = PermissionCategory.SPECIAL_ACCESS_AND_ROLES,
                    name = "Notification Listener",
                    grantState = GrantState.STATUS_UNAVAILABLE,
                    evidenceSource = EvidenceSource.OS_REPORTED,
                    observedAtEpochMs = 1_700_000_000_000L,
                    appVersionName = "2.1.0",
                    appVersionCode = 21L,
                    plainLanguageExplanation = "Eligible",
                    settingsActionType = SettingsActionType.NOTIFICATION_LISTENER_SETTINGS
                ),
                CapabilityFinding(
                    id = "net-int",
                    category = PermissionCategory.NORMAL_INSTALL_TIME,
                    name = Manifest.permission.INTERNET,
                    grantState = GrantState.GRANTED,
                    evidenceSource = EvidenceSource.OS_REPORTED,
                    observedAtEpochMs = 1_700_000_000_000L,
                    appVersionName = "2.1.0",
                    appVersionCode = 21L,
                    plainLanguageExplanation = "Internet"
                )
            ),
            trackerMatches = listOf(
                TrackerSignatureMatch(
                    trackerId = "sdk-1",
                    trackerName = "Sample Analytics SDK",
                    category = "Analytics",
                    matchedSignature = "com/sample/analytics/",
                    matchedArtifact = "base.apk:classes.dex",
                    associatedDomains = listOf("analytics.example.com")
                )
            ),
            disagreements = emptyList()
        )

        val flows = listOf(
            FlowObservation(
                uid = 10250,
                packageName = "com.example.chat",
                attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
                protocol = TransportProtocol.TCP,
                ipFamily = IpFamily.IPV4,
                sourceIp = "10.215.0.2",
                sourcePort = 40001,
                destinationIp = "198.51.100.20",
                destinationPort = 443,
                hostname = "graph.example.com",
                hostnameEvidence = HostnameEvidenceType.TLS_SNI,
                decision = FlowDecision.ALLOWED,
                decisionReason = "Default allow",
                bytesOut = 100L,
                bytesIn = 200L,
                windowStartEpochMs = 1_700_000_000_000L,
                windowEndEpochMs = 1_700_000_001_000L
            )
        )

        val actions = ReduceAccessPlanner.buildActions(app, flows)
        val types = actions.map { it.findingType }.toSet()
        assertTrue(ReduceAccessFindingType.RUNTIME_PERMISSION in types)
        assertTrue(ReduceAccessFindingType.SPECIAL_ACCESS in types)
        assertTrue(ReduceAccessFindingType.OBSERVED_DESTINATION in types)
        assertTrue(ReduceAccessFindingType.APP_NETWORK_BLOCK in types)
        assertTrue(ReduceAccessFindingType.SDK_OR_DEVICE_SIGNAL in types)

        actions.forEach { a ->
            assertTrue("whyOffered blank for ${a.id}", a.whyOffered.isNotBlank())
            assertTrue("whatWillChange blank for ${a.id}", a.whatWillChange.isNotBlank())
            assertTrue("whatMayAffect blank for ${a.id}", a.whatMayAffect.isNotBlank())
            assertTrue("howToUndo blank for ${a.id}", a.howToUndo.isNotBlank())
        }
    }

    @Test
    fun buildActions_proposesPreventiveNetworkBlockEvenWithZeroObservedTraffic() {
        val app = AppInventoryRecord(
            packageName = "com.example.quiet",
            appLabel = "Quiet App",
            uid = 10251,
            isSystemApp = false,
            versionName = "1.0",
            versionCode = 1L,
            profileScope = "User 0",
            installerPackageName = null,
            scannedAtEpochMs = 1_700_000_000_000L,
            signingIdentity = SigningIdentity(emptyList(), false, SignatureVerificationStatus.VERIFICATION_UNAVAILABLE),
            artifactCoverage = ArtifactCoverage(true, emptyList(), emptyList(), false, emptyList(), true, true, false, false, "Base"),
            capabilities = emptyList(),
            trackerMatches = emptyList(),
            disagreements = emptyList()
        )
        val actions = ReduceAccessPlanner.buildActions(app, emptyList())
        val netAction = actions.first { it.findingType == ReduceAccessFindingType.APP_NETWORK_BLOCK }
        assertTrue(netAction.isPreventiveReduction)
        assertTrue(netAction.whyOffered.contains("preventive reduction", ignoreCase = true))
    }
}
