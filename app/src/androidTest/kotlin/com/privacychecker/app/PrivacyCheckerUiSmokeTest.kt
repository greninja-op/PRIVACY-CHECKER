package com.privacychecker.app

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasScrollToIndexAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.privacychecker.app.ui.*
import com.privacychecker.core.inspector.PackageVisibilityDiagnostics
import com.privacychecker.core.model.*
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PrivacyCheckerUiSmokeTest {

    @get:Rule
    val composeRule = createComposeRule()

    private fun sampleAppRecord() = AppInventoryRecord(
        packageName = "com.privacychecker.fixture.alpha",
        appLabel = "Fixture Alpha",
        uid = 10200,
        isSystemApp = false,
        versionName = "1.0.0",
        versionCode = 1L,
        profileScope = "User 0",
        installerPackageName = "com.android.shell",
        scannedAtEpochMs = 1_700_000_000_000L,
        signingIdentity = SigningIdentity(
            sha256Digests = listOf("abcdef1234567890"),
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
                id = "perm-cam",
                category = PermissionCategory.RUNTIME,
                name = "android.permission.CAMERA",
                grantState = GrantState.DENIED,
                evidenceSource = EvidenceSource.OS_REPORTED,
                observedAtEpochMs = 1_700_000_000_000L,
                appVersionName = "1.0.0",
                appVersionCode = 1L,
                plainLanguageExplanation = "Declared in manifest, currently denied at runtime."
            )
        ),
        trackerMatches = listOf(
            TrackerSignatureMatch(
                trackerId = "synthetic-fixture-tracker",
                trackerName = "Synthetic Fixture Analytics SDK",
                category = "Test Fixture",
                matchedSignature = "com/privacychecker/fixture/synthetictracker/",
                matchedArtifact = "base.apk:classes.dex",
                associatedDomains = listOf("fixture-analytics.local")
            )
        ),
        disagreements = emptyList()
    )

    private fun sampleFlow() = FlowObservation(
        id = 1L,
        uid = 10200,
        packageName = "com.privacychecker.fixture.alpha",
        attributionStatus = UidAttributionStatus.UNIQUE_OWNER,
        protocol = TransportProtocol.TCP,
        ipFamily = IpFamily.IPV4,
        sourceIp = "10.215.0.2",
        sourcePort = 44444,
        destinationIp = "198.51.100.10",
        destinationPort = 443,
        hostname = "api.example.com",
        hostnameEvidence = HostnameEvidenceType.TLS_SNI,
        decision = FlowDecision.ALLOWED,
        decisionReason = "Default allow",
        bytesOut = 256L,
        bytesIn = 512L,
        hitCount = 2L,
        windowStartEpochMs = 1_700_000_000_000L,
        windowEndEpochMs = 1_700_000_010_000L,
        echObserved = true
    )

    private fun sampleState() = PrivacyAuditorUiState(
        apps = listOf(sampleAppRecord()),
        recentFlows = listOf(sampleFlow()),
        rules = listOf(
            FirewallRule(
                id = "rule-1",
                scope = RuleScope.APP_SPECIFIC,
                targetType = RuleTargetType.EXACT_HOST,
                packageName = "com.privacychecker.fixture.alpha",
                targetValue = "tracker.example.com",
                enabled = true,
                createdAtEpochMs = 1_700_000_000_000L,
                reason = "Smoke test rule"
            )
        ),
        visibilityDiagnostics = PackageVisibilityDiagnostics(
            totalVisiblePackages = 5,
            nonSystemVisiblePackages = 1,
            miuiSecurityPresent = true,
            getInstalledAppsPermDeclared = true,
            getInstalledAppsPermDefinedByOs = true,
            getInstalledAppsPermGranted = false,
            likelyRestrictedByMiui = true,
            guidanceMessage = "Grant GET_INSTALLED_APPS to list all apps."
        )
    )

    @Test
    fun appsScreen_rendersInventoryAndMiuiNotice() {
        var openedPkg: String? = null
        composeRule.setContent {
            PrivacyCheckerTheme {
                AppsScreen(
                    state = sampleState(),
                    onSearchChange = {},
                    onToggleSystemApps = {},
                    onRefresh = {},
                    onImportApk = {},
                    onImportSplitApks = {},
                    onRequestGetInstalledApps = {},
                    onOpenOwnAppPermissions = {},
                    onOpenApp = { openedPkg = it }
                )
            }
        }

        composeRule.onNodeWithText("App Privacy Inventory").assertIsDisplayed()
        composeRule.onNodeWithText("Xiaomi / MIUI Package Visibility Notice").assertIsDisplayed()
        composeRule.onNodeWithText("Fixture Alpha").assertIsDisplayed()
        composeRule.onNodeWithText("Fixture Alpha").performClick()
        assertEquals("com.privacychecker.fixture.alpha", openedPkg)
    }

    @Test
    fun activityScreen_rendersFlowsAndBlindSpotNotices() {
        composeRule.setContent {
            PrivacyCheckerTheme {
                ActivityScreen(
                    state = sampleState(),
                    onStartMonitoring = {},
                    onStartFirewall = {},
                    onPauseResume = {},
                    onStopVpn = {},
                    onSelectComparisonApp = {},
                    onUpdateActionLabel = {}
                )
            }
        }

        composeRule.onNodeWithText("Network Activity & Guided Test").assertIsDisplayed()
        composeRule.onNodeWithText("Blind-Spot & Scope Reminders").assertIsDisplayed()
        composeRule.onNodeWithText("Guided Check (Before & After)").assertIsDisplayed()
        composeRule.onNodeWithText("TCP/IPV4 -> api.example.com:443").assertIsDisplayed()
    }

    @Test
    fun rulesScreen_createsAppRuleAndRendersExistingRule() {
        var createdTarget: String? = null
        var createdScope: RuleScope? = null
        composeRule.setContent {
            PrivacyCheckerTheme {
                RulesScreen(
                    state = sampleState(),
                    onCreateRule = { scope, _, _, target, _, _, _ ->
                        createdScope = scope
                        createdTarget = target
                    },
                    onToggleOrReconfirm = { _, _ -> },
                    onDeleteRule = {},
                    onUndo = {}
                )
            }
        }

        composeRule.onNodeWithText("Firewall Rules").assertIsDisplayed()
        composeRule.onNodeWithText("APP_SPECIFIC • EXACT_HOST: tracker.example.com").assertIsDisplayed()
        composeRule.onNodeWithText("Hostname or IP (e.g. graph.example.com or 203.0.113.5)")
            .performTextInput("metrics.example.com")
        composeRule.onNodeWithText("Create App Rule").performClick()

        assertEquals(RuleScope.APP_SPECIFIC, createdScope)
        assertEquals("metrics.example.com", createdTarget)
    }

    @Test
    fun settingsScreen_switchesRetentionAndTriggersExport() {
        var selectedRetention: Int? = null
        var exportClicked = false
        composeRule.setContent {
            PrivacyCheckerTheme {
                SettingsScreen(
                    state = sampleState(),
                    onSetRetention = { selectedRetention = it },
                    onTogglePause = {},
                    onClearHistory = {},
                    onToggleBypassLan = {},
                    onUpdateRedaction = {},
                    onExportReport = { exportClicked = true },
                    onOpenSystemVpnSettings = {}
                )
            }
        }

        composeRule.onNodeWithText("Settings, Retention & Safe Export").assertIsDisplayed()
        composeRule.onNodeWithText("72h").performClick()
        assertEquals(72, selectedRetention)

        composeRule.onNodeWithText("Export JSON Report").performClick()
        assertTrue(exportClicked)
    }

    @Test
    fun appDetailScreen_switchesAcrossAllFourTabs() {
        val app = sampleAppRecord()
        composeRule.setContent {
            PrivacyCheckerTheme {
                AppDetailScreen(
                    app = app,
                    flows = listOf(sampleFlow()),
                    rules = emptyList(),
                    testOutcomes = emptyList(),
                    onBack = {},
                    onOpenSettings = {},
                    onCreateRule = { _, _, _, _, _, _, _ -> },
                    onStartComparison = {}
                )
            }
        }

        composeRule.onNodeWithText("android.permission.CAMERA").assertIsDisplayed()

        composeRule.onNodeWithText("Internals").performScrollTo().performClick()
        composeRule.onNodeWithText("App Internals Audit").assertIsDisplayed()

        composeRule.onNodeWithText("Evidence").performScrollTo().performClick()
        composeRule.onNodeWithText("Independent Evidence Chain").assertIsDisplayed()

        composeRule.onNodeWithText("Connections").performScrollTo().performClick()
        composeRule.onNodeWithText("TCP (IPV4) -> api.example.com:443").assertIsDisplayed()

        composeRule.onNodeWithText("Tracker code").performScrollTo().performClick()
        composeRule.onNodeWithText("Synthetic Fixture Analytics SDK").assertIsDisplayed()

        composeRule.onNodeWithText("Controls").performScrollTo().performClick()
        composeRule.onNodeWithText("Reduce Access (3)").assertIsDisplayed()
        composeRule.onNode(hasScrollToIndexAction()).performScrollToNode(hasText("Block App Offline"))
        composeRule.onNodeWithText("Block App Offline").assertIsDisplayed()
    }

    @Test
    fun darkThemeAndReducedMotionRenderPreInstallAudit() {
        val report = PreInstallAuditReport(
            verdict = InstallVerdict.HOLD_FOR_REVIEW,
            verdictSummary = "Hold for review: Unverified certificate",
            decisionTrace = listOf("Provenance is Unverified certificate"),
            apkNotInstalled = true,
            packageName = "com.example.candidate",
            versionName = "1.0",
            versionCode = 1L,
            minSdk = 29,
            targetSdk = 34,
            artifactSha256 = "abcd1234",
            signingSchemeSummary = "apksig: Verified",
            publisherTrustStatus = PublisherTrustStatus.UNKNOWN_UNVERIFIED,
            rulePackStatus = "Rule pack v1 verified",
            scanCoverageSummary = "1/1 part scanned"
        )
        composeRule.setContent {
            PrivacyCheckerTheme(darkTheme = true, dynamicColor = false, motionMode = MotionMode.REDUCED) {
                PreInstallAuditScreen(
                    stage = null,
                    report = report,
                    onCancelScan = {},
                    onImportLabReport = {},
                    onBack = {}
                )
            }
        }

        composeRule.onNodeWithText("Recommendation: Hold for review").assertIsDisplayed()
        composeRule.onNodeWithText("APK was not installed on this device.").assertIsDisplayed()
        composeRule.onNodeWithText("Expand Supporting Details").performClick()
        composeRule.onNodeWithText("Android Version Implications & Decision Trace").assertIsDisplayed()
    }

    @Test
    fun settingsScreenExposesMotionModeSelector() {
        var selectedMode = MotionMode.SYSTEM
        composeRule.setContent {
            PrivacyCheckerTheme(motionMode = selectedMode) {
                SettingsScreen(
                    state = PrivacyAuditorUiState(),
                    onSetRetention = {},
                    onTogglePause = {},
                    onClearHistory = {},
                    onToggleBypassLan = {},
                    onUpdateRedaction = {},
                    onExportReport = {},
                    onOpenSystemVpnSettings = {},
                    motionMode = selectedMode,
                    onSetMotionMode = { selectedMode = it }
                )
            }
        }

        composeRule.onNodeWithText("Reduced").performClick()
        assertEquals(MotionMode.REDUCED, selectedMode)
    }
}
