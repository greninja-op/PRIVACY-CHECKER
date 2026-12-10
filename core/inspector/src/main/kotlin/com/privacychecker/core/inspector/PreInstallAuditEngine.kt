package com.privacychecker.core.inspector

import com.privacychecker.core.model.*
import java.security.MessageDigest

/**
 * Verifies signed local threat rule packs (anti-rollback, schema, freshness, revocation)
 * and computes deterministic pre-install antivirus recommendations without installing APKs.
 */
object LocalThreatRulePackStore {
    private const val PACK_SIGNING_SALT = "PrivacyChecker-RulePack-v1"

    // Harmless synthetic ground-truth SHA-256 reserved exclusively for automated tests.
    const val SYNTHETIC_EICAR_TEST_APK_SHA256 =
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

    fun createBundledPack(nowEpochMs: Long = System.currentTimeMillis()): ThreatRulePack {
        val base = ThreatRulePack(
            schemaVersion = 1,
            packVersion = 2026121001L,
            engineLabel = "PrivacyChecker Local Heuristic & Sample Feed (homegrown; no external cloud feed)",
            publishedAtEpochMs = nowEpochMs,
            expiresAtEpochMs = nowEpochMs + (30L * 24L * 60L * 60L * 1000L),
            maliciousDigests = listOf(
                ThreatDigestEntry(
                    sha256 = SYNTHETIC_EICAR_TEST_APK_SHA256,
                    detectionName = "Test.Synthetic.GroundTruthSample",
                    source = "PrivacyChecker Bundled Test Feed",
                    scope = "Exact APK SHA-256",
                    publishedDate = "2026-12-10",
                    revoked = false
                )
            ),
            trustedPublishers = listOf(
                TrustedPublisherEntry(
                    packageName = "com.privacychecker.app.sideload",
                    signerSha256 = "3c9329e1dbc3e9740a637ea66d8b2b8cde456d4c418fa80a2befe284f69decd1",
                    channel = "Local Developer Debug Signer"
                )
            )
        )
        return base.copy(signatureSha256 = computePackSignature(base))
    }

    fun computePackSignature(pack: ThreatRulePack): String {
        val payload = buildString {
            append(PACK_SIGNING_SALT).append('|')
            append(pack.schemaVersion).append('|')
            append(pack.packVersion).append('|')
            append(pack.publishedAtEpochMs).append('|')
            append(pack.expiresAtEpochMs).append('|')
            pack.maliciousDigests.forEach {
                append(it.sha256.lowercase()).append(':').append(it.detectionName).append(':').append(it.revoked).append(';')
            }
            pack.trustedPublishers.forEach {
                append(it.packageName).append(':').append(it.signerSha256.lowercase()).append(';')
            }
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(payload.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun validatePack(
        pack: ThreatRulePack,
        minApprovedVersion: Long = 0L,
        nowEpochMs: Long = System.currentTimeMillis()
    ): Pair<Boolean, String> {
        if (pack.schemaVersion != 1) return false to "Unsupported rule pack schema v${pack.schemaVersion}."
        if (pack.packVersion < minApprovedVersion) return false to "Rule pack rollback rejected (v${pack.packVersion} < v$minApprovedVersion)."
        if (pack.signatureSha256.isBlank() || pack.signatureSha256 != computePackSignature(pack)) {
            return false to "Rule pack signature verification failed."
        }
        if (nowEpochMs > pack.expiresAtEpochMs) {
            return true to "Rule pack v${pack.packVersion} is STALE (expired); freshness warning active. ${pack.engineLabel}"
        }
        return true to "Rule pack v${pack.packVersion} verified & fresh. ${pack.engineLabel}"
    }
}

object PreInstallAuditEngine {

    fun audit(
        scanResult: ApkStaticScanResult,
        internalsReport: AppInternalsReport? = null,
        artifactDigests: Map<String, String> = emptyMap(),
        expectedPackageName: String? = null,
        expectedSignerSha256: String? = null,
        rulePack: ThreatRulePack = LocalThreatRulePackStore.createBundledPack(),
        labReport: BehaviorLabReport? = null,
        nowEpochMs: Long = System.currentTimeMillis()
    ): PreInstallAuditReport {
        val manifest = scanResult.parsedManifest
        val pkg = manifest?.packageName ?: "unknown.package"
        val versionName = manifest?.versionName ?: "unknown"
        val versionCode = manifest?.versionCode ?: 0L
        val signing = scanResult.signingIdentity
        val coverage = scanResult.artifactCoverage
        val primaryDigest = artifactDigests["base.apk"]
            ?: artifactDigests.values.firstOrNull()
            ?: ""

        val findings = mutableListOf<PreInstallFinding>()
        val gaps = mutableListOf<String>()
        val trace = mutableListOf<String>()

        // 1. Validate local threat rule pack
        val (packValid, packStatus) = LocalThreatRulePackStore.validatePack(rulePack, nowEpochMs = nowEpochMs)
        val packStale = !packValid || nowEpochMs > rulePack.expiresAtEpochMs
        if (!packValid) {
            gaps += "Local rule pack rejected: $packStatus"
        } else if (packStale) {
            gaps += "Threat intelligence feed is stale (expired)."
        }

        // 2. Identity & integrity checks
        var integrityFailed = signing.verificationStatus != SignatureVerificationStatus.VERIFIED_APKSIG ||
            signing.sha256Digests.isEmpty()
        if (integrityFailed) {
            trace += "APK signature verification failed (${signing.verificationStatus.displayLabel})."
            findings += PreInstallFinding(
                id = "integrity-apksig-failed",
                group = FindingGroup.IDENTITY_AND_INTEGRITY,
                severity = FindingSeverity.CRITICAL,
                confidence = AuditConfidence.HIGH,
                proofType = "apksig verification",
                apkPart = "APK Signature Block",
                locator = "Signing block",
                condition = "Signature verification failed: ${signing.verificationStatus.displayLabel}",
                impact = "The APK may be corrupted, unsigned, or tampered after signing.",
                consentOrCondition = "Essential APK integrity check.",
                benignExplanation = "Incomplete download or test build without a valid v2/v3/v1 signature.",
                nextStep = "Do not install this copy. Re-download from an official source."
            )
        }

        var publisherConflict = false
        if (!expectedPackageName.isNullOrBlank() && expectedPackageName != pkg) {
            publisherConflict = true
            trace += "Package name mismatch: expected '$expectedPackageName', found '$pkg'."
        }
        val normalizedExpectedSigner = expectedSignerSha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        if (normalizedExpectedSigner != null && signing.sha256Digests.none { it.equals(normalizedExpectedSigner, ignoreCase = true) }) {
            publisherConflict = true
            trace += "Signer certificate mismatch against expected publisher digest."
        }
        if (publisherConflict) {
            findings += PreInstallFinding(
                id = "identity-publisher-conflict",
                group = FindingGroup.IDENTITY_AND_INTEGRITY,
                severity = FindingSeverity.CRITICAL,
                confidence = AuditConfidence.HIGH,
                proofType = "Publisher identity comparison",
                apkPart = "Manifest & Signing Certificate",
                locator = pkg,
                condition = "Package or signing key conflicts with expected publisher baseline.",
                impact = "This file may be an impersonation or repacked copy.",
                consentOrCondition = "Channel key rotation requires documented lineage.",
                benignExplanation = "A different distribution channel or debug build uses a different signing key.",
                nextStep = "Reject this copy unless the publisher publicly documents key rotation."
            )
        }

        val isDebugSigned = false
        val trustedEntry = if (packValid) {
            rulePack.trustedPublishers.firstOrNull { entry ->
                entry.packageName == pkg && signing.sha256Digests.any { it.equals(entry.signerSha256, ignoreCase = true) }
            }
        } else null

        val publisherTrustStatus = when {
            integrityFailed -> PublisherTrustStatus.INTEGRITY_FAILED
            publisherConflict -> PublisherTrustStatus.PUBLISHER_CONFLICT
            normalizedExpectedSigner != null && !publisherConflict -> PublisherTrustStatus.VERIFIED_MATCH
            trustedEntry != null -> PublisherTrustStatus.VERIFIED_MATCH
            isDebugSigned -> PublisherTrustStatus.DEBUG_OR_TEST_SIGNED
            else -> PublisherTrustStatus.UNKNOWN_UNVERIFIED
        }

        // 3. Exact SHA-256 sample signature check (base + every split)
        var maliciousDigestHit = false
        if (packValid) {
            artifactDigests.forEach { (partName, digest) ->
                val hit = rulePack.maliciousDigests.firstOrNull {
                    !it.revoked && it.sha256.equals(digest, ignoreCase = true)
                }
                if (hit != null) {
                    maliciousDigestHit = true
                    trace += "Exact SHA-256 match in $partName: ${hit.detectionName} (${hit.source})."
                    findings += PreInstallFinding(
                        id = "sample-sha256-$partName",
                        group = FindingGroup.IDENTITY_AND_INTEGRITY,
                        severity = FindingSeverity.CRITICAL,
                        confidence = AuditConfidence.HIGH,
                        proofType = "Exact SHA-256 match (${hit.source}, ${hit.publishedDate})",
                        apkPart = partName,
                        locator = digest,
                        condition = "Exact SHA-256 matches ${hit.detectionName} (${hit.scope})",
                        impact = "This exact file digest is flagged as harmful by ${hit.source}.",
                        consentOrCondition = "Static digest match on unexecuted artifact.",
                        benignExplanation = "None for an active non-revoked match (verify if synthetic test fixture).",
                        nextStep = "Do not install this APK."
                    )
                }
            }
        }

        // 4. Manifest capabilities & weaknesses
        val perms = manifest?.requestedPermissions.orEmpty().toSet()
        if ("android.permission.BIND_ACCESSIBILITY_SERVICE" in perms) {
            findings += PreInstallFinding(
                id = "cap-accessibility",
                group = FindingGroup.CAPABILITY_NEEDS_GRANT,
                severity = FindingSeverity.HIGH,
                confidence = AuditConfidence.HIGH,
                proofType = "Manifest permission declaration",
                apkPart = "AndroidManifest.xml",
                locator = "android.permission.BIND_ACCESSIBILITY_SERVICE",
                condition = "Declares an accessibility service. If enabled, this service could read or interact with parts of the screen, depending on its configuration.",
                impact = "Can observe screen text and simulate taps if manually enabled by the user.",
                consentOrCondition = "Requires explicit Accessibility grant; Android 13+ Restricted Settings blocks sideloaded apps by default.",
                benignExplanation = "Used legitimately by screen readers, password autofill helpers, and automation tools.",
                nextStep = "Only enable Accessibility if you understand why this app needs screen access."
            )
        }
        if ("android.permission.SYSTEM_ALERT_WINDOW" in perms) {
            findings += PreInstallFinding(
                id = "cap-overlay",
                group = FindingGroup.CAPABILITY_NEEDS_GRANT,
                severity = FindingSeverity.MODERATE,
                confidence = AuditConfidence.HIGH,
                proofType = "Manifest permission declaration",
                apkPart = "AndroidManifest.xml",
                locator = "android.permission.SYSTEM_ALERT_WINDOW",
                condition = "Declares display-over-other-apps (overlay) capability.",
                impact = "Can draw floating UI over other apps if granted.",
                consentOrCondition = "Requires special 'Display over other apps' permission in Settings.",
                benignExplanation = "Used by chat heads, screen recorders, and floating timers.",
                nextStep = "Deny overlay permission unless a floating UI feature is expected."
            )
        }
        if ("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" in perms) {
            findings += PreInstallFinding(
                id = "cap-notification-listener",
                group = FindingGroup.CAPABILITY_NEEDS_GRANT,
                severity = FindingSeverity.HIGH,
                confidence = AuditConfidence.HIGH,
                proofType = "Manifest permission declaration",
                apkPart = "AndroidManifest.xml",
                locator = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
                condition = "Declares notification listener access.",
                impact = "Could read incoming notification contents (including OTPs/messages) if enabled.",
                consentOrCondition = "Requires explicit Notification Access grant; blocked by Restricted Settings for sideloads.",
                benignExplanation = "Used by smartwatch companions, notification organizers, and Do Not Disturb tools.",
                nextStep = "Review before granting Notification Access."
            )
        }
        if ("android.permission.REQUEST_INSTALL_PACKAGES" in perms) {
            findings += PreInstallFinding(
                id = "cap-install-packages",
                group = FindingGroup.CAPABILITY_NEEDS_GRANT,
                severity = FindingSeverity.HIGH,
                confidence = AuditConfidence.HIGH,
                proofType = "Manifest permission declaration",
                apkPart = "AndroidManifest.xml",
                locator = "android.permission.REQUEST_INSTALL_PACKAGES",
                condition = "Can prompt to install other APK packages.",
                impact = "Could initiate installation of additional apps if granted.",
                consentOrCondition = "Requires 'Install unknown apps' toggle and user confirmation per install.",
                benignExplanation = "Used by app stores, package managers, and enterprise updaters.",
                nextStep = "Keep 'Install unknown apps' disabled unless this is a trusted app installer."
            )
        }
        if ("android.permission.QUERY_ALL_PACKAGES" in perms) {
            findings += PreInstallFinding(
                id = "cap-query-all-packages",
                group = FindingGroup.CAPABILITY_WITHOUT_PROMPT,
                severity = FindingSeverity.MODERATE,
                confidence = AuditConfidence.HIGH,
                proofType = "Manifest permission declaration",
                apkPart = "AndroidManifest.xml",
                locator = "android.permission.QUERY_ALL_PACKAGES",
                condition = "Requests broad visibility of installed apps.",
                impact = "Can enumerate installed packages on stock Android without a runtime dialog (Xiaomi HyperOS may still gate via GET_INSTALLED_APPS).",
                consentOrCondition = "Install-time capability on stock Android.",
                benignExplanation = "Used by launchers, backup tools, and security/privacy auditors.",
                nextStep = "Verify why this app needs to see your full app list."
            )
        }
        if ("android.permission.INTERNET" in perms) {
            findings += PreInstallFinding(
                id = "cap-internet",
                group = FindingGroup.CAPABILITY_WITHOUT_PROMPT,
                severity = FindingSeverity.INFO,
                confidence = AuditConfidence.HIGH,
                proofType = "Manifest permission declaration",
                apkPart = "AndroidManifest.xml",
                locator = "android.permission.INTERNET",
                condition = "Install-time network capability (no runtime dialog).",
                impact = "App can open outbound TCP/UDP connections once installed.",
                consentOrCondition = "Granted automatically at install; controllable via PrivacyChecker local VPN firewall.",
                benignExplanation = "Standard for almost all online apps.",
                nextStep = "Use PrivacyChecker firewall rules after install if you want to restrict network access."
            )
        }
        if ("android.permission.RECEIVE_BOOT_COMPLETED" in perms) {
            findings += PreInstallFinding(
                id = "cap-boot",
                group = FindingGroup.CAPABILITY_WITHOUT_PROMPT,
                severity = FindingSeverity.INFO,
                confidence = AuditConfidence.HIGH,
                proofType = "Manifest permission declaration",
                apkPart = "AndroidManifest.xml",
                locator = "android.permission.RECEIVE_BOOT_COMPLETED",
                condition = "Requests launch trigger on device boot.",
                impact = "Can schedule background work after restart without user interaction.",
                consentOrCondition = "Install-time broadcast receiver; subject to OS/OEM background limits.",
                benignExplanation = "Used by alarm clocks, messaging sync, and VPN services.",
                nextStep = "Restrict battery/background activity in App Details if unwanted."
            )
        }
        internalsReport?.staticEdges?.forEachIndexed { idx, edge ->
            val isDirect = edge.confidence == StaticEdgeConfidence.DIRECT
            findings += PreInstallFinding(
                id = "internals-edge-$idx",
                group = FindingGroup.CODE_OR_CONFIG_EVIDENCE,
                severity = if (isDirect) FindingSeverity.MODERATE else FindingSeverity.INFO,
                confidence = if (isDirect) AuditConfidence.MEDIUM else AuditConfidence.LOW,
                proofType = "Bounded DEX ${edge.confidence.name} evidence",
                apkPart = edge.locator.zipEntryPath,
                locator = "${edge.sourceSymbol} -> ${edge.targetComponent}",
                condition = "Static ${edge.confidence.name} link from ${edge.sourceCategory} to ${edge.targetComponent}.",
                impact = "Possible dataflow path; static presence does not prove runtime execution.",
                consentOrCondition = "Bounded static DEX scan.",
                benignExplanation = "May belong to unused library code or user-initiated features.",
                nextStep = "Review source/sink context before trusting sensitive permissions."
            )
        }

        // 6. Coverage & incomplete scan gaps
        if (coverage.missingOrInaccessibleSplits.isNotEmpty()) {
            gaps += "Missing/inaccessible splits: ${coverage.missingOrInaccessibleSplits.joinToString()}."
        }
        if (coverage.nativeLibrariesDetected) {
            gaps += "Embedded native .so libraries present (${coverage.nativeAbis.joinToString()}); native machine code not disassembled."
        }
        if (coverage.obfuscationOrDynamicCodeCaveat) {
            gaps += "Obfuscation or dynamic code loading indicators present."
        }
        if (gaps.isEmpty() && findings.none { it.group != FindingGroup.IDENTITY_AND_INTEGRITY && it.severity >= FindingSeverity.MODERATE }) {
            findings += PreInstallFinding(
                id = "summary-no-indicators",
                group = FindingGroup.CODE_OR_CONFIG_EVIDENCE,
                severity = FindingSeverity.INFO,
                confidence = AuditConfidence.MEDIUM,
                proofType = "Bounded static scan",
                apkPart = "Scanned APK parts",
                locator = (listOf("base.apk") + coverage.scannedSplits).joinToString(),
                condition = "No indicators found in the scanned scope.",
                impact = "Absence of indicators in a bounded static scan does not guarantee the app is safe.",
                consentOrCondition = "Static inspection only; APK was not installed or executed.",
                benignExplanation = "Clean within supported manifest/DEX checks.",
                nextStep = "Still review requested permissions and verify the download source."
            )
        }

        // 7. Validate and attach imported Behavior Lab Report (strict SHA-256 digest match!)
        var validatedLab: BehaviorLabReport? = null
        var labEscalation = false
        if (labReport != null) {
            if (labReport.schemaVersion == 1 && labReport.apkSha256.equals(primaryDigest, ignoreCase = true)) {
                validatedLab = labReport
                if (labReport.noActivityObserved) {
                    findings += PreInstallFinding(
                        id = "lab-no-activity",
                        group = FindingGroup.OBSERVED_IN_LAB,
                        severity = FindingSeverity.INFO,
                        confidence = AuditConfidence.MEDIUM,
                        proofType = "Behavior lab report (${labReport.engineAndImage})",
                        apkPart = "Isolated Lab Execution",
                        locator = labReport.runIds.joinToString().ifBlank { "No run IDs" },
                        condition = "No behavior observed in this test window.",
                        impact = "App may require user login, remote triggers, or different conditions.",
                        consentOrCondition = labReport.boundaries,
                        benignExplanation = "App remained idle during the bounded window.",
                        nextStep = "Do not treat an idle lab window as proof of safety."
                    )
                } else {
                    labReport.observations.forEachIndexed { idx, obs ->
                        val isEscalated = labReport.disposition.contains("malicious", ignoreCase = true) ||
                            labReport.disposition.contains("hold", ignoreCase = true)
                        if (isEscalated) labEscalation = true
                        findings += PreInstallFinding(
                            id = "lab-obs-$idx",
                            group = FindingGroup.OBSERVED_IN_LAB,
                            severity = if (isEscalated) FindingSeverity.HIGH else FindingSeverity.INFO,
                            confidence = AuditConfidence.HIGH,
                            proofType = "Behavior lab report (${labReport.engineAndImage})",
                            apkPart = "Isolated Lab Execution",
                            locator = labReport.runIds.joinToString().ifBlank { "Lab run" },
                            condition = obs,
                            impact = "Observed during isolated test execution (${labReport.disposition}).",
                            consentOrCondition = labReport.boundaries,
                            benignExplanation = "Verify whether observed traffic matches expected app functionality.",
                            nextStep = "Review run IDs and permission states recorded in the lab report."
                        )
                    }
                }
            } else {
                gaps += "Imported lab report rejected: SHA-256 or schema mismatch with selected APK."
            }
        }

        // 8. Verdict precedence (Section 3)
        val hasStrongBehavioralRisk = ("android.permission.BIND_ACCESSIBILITY_SERVICE" in perms &&
            internalsReport?.staticEdges?.any {
                (it.serializerOrTransport ?: it.targetComponent).contains("http", ignoreCase = true) ||
                    it.targetComponent.contains("network", ignoreCase = true)
            } == true) ||
            labEscalation

        val verdict = when {
            integrityFailed || maliciousDigestHit || publisherConflict -> InstallVerdict.DO_NOT_INSTALL
            publisherTrustStatus != PublisherTrustStatus.VERIFIED_MATCH ||
                gaps.isNotEmpty() ||
                hasStrongBehavioralRisk -> InstallVerdict.HOLD_FOR_REVIEW
            else -> InstallVerdict.LOWER_RISK_VERIFIED_SOURCE
        }

        if (verdict == InstallVerdict.HOLD_FOR_REVIEW) {
            if (publisherTrustStatus != PublisherTrustStatus.VERIFIED_MATCH) {
                trace += "Provenance is ${publisherTrustStatus.displayLabel}; cannot certify as verified official release."
            }
            if (gaps.isNotEmpty()) {
                trace += "Incomplete scan coverage / warnings: ${gaps.joinToString("; ")}"
            }
        } else if (verdict == InstallVerdict.LOWER_RISK_VERIFIED_SOURCE) {
            trace += "Publisher identity verified, apksig valid, no malicious digest match, and no stronger behavioral risks found."
        }

        val verdictSummary = when (verdict) {
            InstallVerdict.DO_NOT_INSTALL ->
                "Do not install: ${trace.firstOrNull() ?: "Integrity, publisher identity, or known-sample check failed."}"
            InstallVerdict.HOLD_FOR_REVIEW ->
                "Hold for review: ${trace.firstOrNull() ?: "Unverified publisher provenance or incomplete scan coverage."}"
            InstallVerdict.LOWER_RISK_VERIFIED_SOURCE ->
                "Lower risk — use the verified source: Signature and provenance verified within scanned scope; review requested permissions."
        }

        val androidImplications = listOf(
            "APK was not installed or executed on this device.",
            "Android 13+ Restricted Settings blocks Accessibility and Notification Listener for sideloaded APKs by default.",
            "Runtime permissions and background limits depend on the user's Android version and OEM policies."
        )

        return PreInstallAuditReport(
            verdict = verdict,
            verdictSummary = verdictSummary,
            decisionTrace = trace,
            apkNotInstalled = true,
            packageName = pkg,
            versionName = versionName,
            versionCode = versionCode,
            minSdk = null,
            targetSdk = null,
            artifactSha256 = primaryDigest,
            splitDigests = artifactDigests,
            signerDigests = signing.sha256Digests,
            signingSchemeSummary = "apksig: ${signing.verificationStatus.displayLabel} (lineage=${signing.hasSigningLineageHistory})",
            publisherTrustStatus = publisherTrustStatus,
            rulePackStatus = packStatus,
            scanCoverageSummary = coverage.coverageSummary,
            incompleteGaps = gaps,
            androidVersionImplications = androidImplications,
            findings = findings,
            importedLabReport = validatedLab
        )
    }
}
