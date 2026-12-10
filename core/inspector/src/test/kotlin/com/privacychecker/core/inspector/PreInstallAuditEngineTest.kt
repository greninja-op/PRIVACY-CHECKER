package com.privacychecker.core.inspector

import com.privacychecker.core.model.*
import org.junit.Assert.*
import org.junit.Test

class PreInstallAuditEngineTest {

    private fun baseScan(
        pkg: String = "com.example.clean",
        signerSha: String = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        perms: List<String> = listOf("android.permission.INTERNET"),
        sigStatus: SignatureVerificationStatus = SignatureVerificationStatus.VERIFIED_APKSIG
    ): ApkStaticScanResult {
        val manifest = ParsedApkManifest(
            packageName = pkg,
            versionName = "1.0.0",
            versionCode = 1L,
            requestedPermissions = perms,
            declaredServices = emptyList(),
            declaredReceivers = emptyList(),
            splitName = null
        )
        val signing = SigningIdentity(
            sha256Digests = if (sigStatus == SignatureVerificationStatus.VERIFIED_APKSIG) listOf(signerSha) else emptyList(),
            hasSigningLineageHistory = false,
            verificationStatus = sigStatus
        )
        val coverage = ArtifactCoverage(
            baseApkScanned = true,
            scannedSplits = emptyList(),
            missingOrInaccessibleSplits = emptyList(),
            nativeLibrariesDetected = false,
            nativeAbis = emptyList(),
            obfuscationOrDynamicCodeCaveat = false,
            manifestParsed = true,
            dexStringsScanned = true,
            isImportedArchive = true,
            coverageSummary = "Base APK scanned"
        )
        return ApkStaticScanResult(manifest, signing, coverage, emptyList())
    }

    @Test
    fun `synthetic malicious digest overrides clean heuristics with DO_NOT_INSTALL`() {
        val scan = baseScan()
        val report = PreInstallAuditEngine.audit(
            scanResult = scan,
            artifactDigests = mapOf("base.apk" to LocalThreatRulePackStore.SYNTHETIC_EICAR_TEST_APK_SHA256)
        )
        assertEquals(InstallVerdict.DO_NOT_INSTALL, report.verdict)
        assertTrue(report.apkNotInstalled)
        assertTrue(report.findings.any { it.id.startsWith("sample-sha256-") && it.severity == FindingSeverity.CRITICAL })
    }

    @Test
    fun `tampered apksig failure produces DO_NOT_INSTALL`() {
        val scan = baseScan(sigStatus = SignatureVerificationStatus.VERIFICATION_FAILED)
        val report = PreInstallAuditEngine.audit(scan)
        assertEquals(InstallVerdict.DO_NOT_INSTALL, report.verdict)
        assertEquals(PublisherTrustStatus.INTEGRITY_FAILED, report.publisherTrustStatus)
    }

    @Test
    fun `publisher signer conflict produces DO_NOT_INSTALL`() {
        val scan = baseScan(signerSha = "1111111111111111111111111111111111111111111111111111111111111111")
        val report = PreInstallAuditEngine.audit(
            scanResult = scan,
            expectedPackageName = "com.example.clean",
            expectedSignerSha256 = "2222222222222222222222222222222222222222222222222222222222222222"
        )
        assertEquals(InstallVerdict.DO_NOT_INSTALL, report.verdict)
        assertEquals(PublisherTrustStatus.PUBLISHER_CONFLICT, report.publisherTrustStatus)
    }

    @Test
    fun `accessibility permission alone produces HOLD_FOR_REVIEW not malware`() {
        val scan = baseScan(perms = listOf("android.permission.BIND_ACCESSIBILITY_SERVICE"))
        val report = PreInstallAuditEngine.audit(scan)
        assertEquals(InstallVerdict.HOLD_FOR_REVIEW, report.verdict)
        val acc = report.findings.first { it.id == "cap-accessibility" }
        assertEquals(FindingGroup.CAPABILITY_NEEDS_GRANT, acc.group)
        assertTrue(acc.consentOrCondition.contains("Restricted Settings"))
    }

    @Test
    fun `verified trusted publisher with clean scan produces LOWER_RISK_VERIFIED_SOURCE`() {
        val signer = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        val scan = baseScan(signerSha = signer)
        val report = PreInstallAuditEngine.audit(
            scanResult = scan,
            expectedPackageName = "com.example.clean",
            expectedSignerSha256 = signer
        )
        assertEquals(InstallVerdict.LOWER_RISK_VERIFIED_SOURCE, report.verdict)
        assertEquals(PublisherTrustStatus.VERIFIED_MATCH, report.publisherTrustStatus)
    }

    @Test
    fun `rule pack rejects tampered signature and rollback`() {
        val valid = LocalThreatRulePackStore.createBundledPack(nowEpochMs = 10_000L)
        assertTrue(LocalThreatRulePackStore.validatePack(valid, minApprovedVersion = valid.packVersion, nowEpochMs = 10_000L).first)

        val tampered = valid.copy(packVersion = valid.packVersion + 1L)
        assertFalse(LocalThreatRulePackStore.validatePack(tampered).first)

        assertFalse(LocalThreatRulePackStore.validatePack(valid, minApprovedVersion = valid.packVersion + 10L).first)
    }

    @Test
    fun `behavior lab report rejects digest mismatch and attaches matching digest`() {
        val sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        val scan = baseScan()
        val mismatchedLab = BehaviorLabReport(
            schemaVersion = 1,
            apkSha256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            apkSignerSha256 = "bbbb",
            packageName = "com.example.clean",
            engineAndImage = "Firestack / pc_api34_x86_64",
            testSettings = "Isolated AVD",
            boundaries = "No internet egress",
            disposition = "Clean fixture",
            noActivityObserved = true
        )
        val rejected = PreInstallAuditEngine.audit(
            scanResult = scan,
            artifactDigests = mapOf("base.apk" to sha),
            labReport = mismatchedLab
        )
        assertNull(rejected.importedLabReport)
        assertTrue(rejected.incompleteGaps.any { it.contains("SHA-256") })

        val matchingLab = mismatchedLab.copy(apkSha256 = sha, noActivityObserved = false, observations = listOf("HTTP GET /api/useful (run_id=1234)"))
        val attached = PreInstallAuditEngine.audit(
            scanResult = scan,
            artifactDigests = mapOf("base.apk" to sha),
            labReport = matchingLab
        )
        assertNotNull(attached.importedLabReport)
        assertTrue(attached.findings.any { it.group == FindingGroup.OBSERVED_IN_LAB })
    }
}
