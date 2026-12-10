package com.privacychecker.core.inspector

import com.android.apksig.ApkVerifier
import com.privacychecker.core.model.AppInternalsReport
import com.privacychecker.core.model.AppInternalsSchema
import com.privacychecker.core.model.CandidateArtifact
import com.privacychecker.core.model.EvidenceLocator
import com.privacychecker.core.model.ExternalEvidenceClaim
import com.privacychecker.core.model.ExternalEvidenceImport
import com.privacychecker.core.model.InternalsCountBreakdown
import com.privacychecker.core.model.InternalsEvidenceStatus
import com.privacychecker.core.model.InternalsPurpose
import com.privacychecker.core.model.InternalsScanCoverage
import com.privacychecker.core.model.InternalsVersionDiff
import com.privacychecker.core.model.ModelContainerFormat
import com.privacychecker.core.model.ScannedApkPart
import com.privacychecker.core.model.SignatureVerificationStatus
import com.privacychecker.core.model.SigningIdentity
import com.privacychecker.core.model.StaticDataflowEdge
import com.privacychecker.core.model.ValidatedModelArtifact
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Bounded, package-agnostic App Internals static scanner.
 * Strictly separates Tier 1 candidates, Tier 2 structurally validated models, and Tier 3 static cross-references.
 */
object AppInternalsScanner {
    const val MAX_APK_BYTES = 256L * 1024L * 1024L
    const val MAX_ZIP_ENTRIES = 20_000
    const val MAX_DEX_BYTES = 32 * 1024 * 1024
    const val MAX_ELF_BYTES = 16 * 1024 * 1024
    const val MAX_TOTAL_DECOMPRESSED_BYTES = 96L * 1024L * 1024L
    const val MAX_IMPORT_BYTES = 512 * 1024
    const val MAX_IMPORT_CLAIMS = 200
    const val DEFAULT_TIMEOUT_MS = 12_000L

    private val jsonCodec = Json { ignoreUnknownKeys = true; isLenient = false }

    suspend fun inspectInstalledOrImportedApks(
        apkEntries: List<NamedApkFile>,
        packageNameHint: String,
        appLabelHint: String,
        versionNameHint: String,
        versionCodeHint: Long,
        profileScope: String,
        installedSigningIdentity: SigningIdentity? = null,
        missingSplitNames: List<String> = emptyList(),
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
        maxTotalDecompressedBytes: Long = MAX_TOTAL_DECOMPRESSED_BYTES,
        maxSingleAssetBytes: Int = ModelFormatValidators.MAX_MODEL_BYTES
    ): AppInternalsReport {
        val startedMs = System.currentTimeMillis()
        val runtime = Runtime.getRuntime()
        val heapBefore = runtime.totalMemory() - runtime.freeMemory()

        val parts = ArrayList<ScannedApkPart>()
        val omissions = ArrayList<String>()
        val boundaries = ArrayList<String>()
        val candidates = ArrayList<CandidateArtifact>()
        val models = ArrayList<ValidatedModelArtifact>()
        val edges = ArrayList<StaticDataflowEdge>()
        val seenModelHashes = HashMap<String, String>() // sha256 -> first model id

        missingSplitNames.forEach { omissions += "Inaccessible or missing split: $it" }

        var resolvedPkg = packageNameHint
        var resolvedVerName = versionNameHint
        var resolvedVerCode = versionCodeHint
        var verifiedSigning: SigningIdentity? = installedSigningIdentity
        var timedOutOrTruncated = false

        if (apkEntries.isEmpty()) {
            omissions += "No readable APK files were accessible in the current profile."
            return buildReport(
                packageName = resolvedPkg,
                appLabel = appLabelHint,
                versionName = resolvedVerName,
                versionCode = resolvedVerCode,
                profileScope = profileScope,
                signingIdentity = verifiedSigning ?: SigningIdentity(emptyList(), false, SignatureVerificationStatus.VERIFICATION_UNAVAILABLE),
                startedMs = startedMs,
                heapBefore = heapBefore,
                coverage = InternalsScanCoverage.UNAVAILABLE,
                parts = parts,
                omissions = omissions,
                boundaries = boundaries,
                candidates = candidates,
                models = models,
                edges = edges
            )
        }

        try {
            withTimeout(timeoutMs) {
                var totalDecompressedBytes = 0L
                for (named in apkEntries) {
                    val file = named.file
                    if (!file.exists() || !file.canRead()) {
                        parts += ScannedApkPart(null, named.displayName, "", 0L, scanned = false, omissionReason = "File unreadable")
                        omissions += "Unreadable APK part: ${named.displayName}"
                        continue
                    }
                    if (file.length() > MAX_APK_BYTES) {
                        parts += ScannedApkPart(null, named.displayName, "", file.length(), scanned = false, omissionReason = "Exceeds 256 MB safety limit")
                        omissions += "Skipped oversized APK part (>256 MB): ${named.displayName}"
                        continue
                    }

                    val apkSha = sha256File(file)
                    val apksigIdentity = verifyArchiveSignature(file)
                    if (verifiedSigning == null) {
                        verifiedSigning = apksigIdentity
                    }

                    ZipFile(file).use { zip ->
                        val manifestEntry = zip.getEntry("AndroidManifest.xml")
                        val manifestParsed = if (manifestEntry != null && manifestEntry.size in 1..SafeApkInspector.MAX_MANIFEST_BYTES) {
                            readBounded(zip.getInputStream(manifestEntry), SafeApkInspector.MAX_MANIFEST_BYTES)?.let { bytes ->
                                totalDecompressedBytes += bytes.size
                                BinaryXmlManifestParser.parse(bytes)
                            }
                        } else null

                        val partPkg = manifestParsed?.packageName
                        val partVerCode = manifestParsed?.versionCode
                        val splitName = manifestParsed?.splitName

                        if (!partPkg.isNullOrBlank() && resolvedPkg.isNotBlank() && partPkg != resolvedPkg) {
                            parts += ScannedApkPart(splitName, named.displayName, apkSha, file.length(), scanned = false, omissionReason = "Package mismatch ($partPkg != $resolvedPkg)")
                            omissions += "Rejected part ${named.displayName}: package identity mismatch."
                            continue
                        }
                        if (partVerCode != null && resolvedVerCode > 0 && partVerCode != resolvedVerCode) {
                            parts += ScannedApkPart(splitName, named.displayName, apkSha, file.length(), scanned = false, omissionReason = "Version code mismatch ($partVerCode != $resolvedVerCode)")
                            omissions += "Rejected part ${named.displayName}: versionCode mismatch."
                            continue
                        }
                        if (apksigIdentity.sha256Digests.isNotEmpty() && verifiedSigning != null &&
                            verifiedSigning!!.sha256Digests.isNotEmpty() &&
                            apksigIdentity.sha256Digests.toSet() != verifiedSigning!!.sha256Digests.toSet()
                        ) {
                            parts += ScannedApkPart(splitName, named.displayName, apkSha, file.length(), scanned = false, omissionReason = "Signer mismatch")
                            omissions += "Rejected part ${named.displayName}: signing certificate mismatch."
                            continue
                        }

                        if (!partPkg.isNullOrBlank()) resolvedPkg = partPkg
                        if (!manifestParsed?.versionName.isNullOrBlank()) resolvedVerName = manifestParsed!!.versionName!!
                        if (partVerCode != null) resolvedVerCode = partVerCode

                        parts += ScannedApkPart(splitName, named.displayName, apkSha, file.length(), scanned = true)

                        val entries = zip.entries()
                        var entryCount = 0
                        while (entries.hasMoreElements()) {
                            currentCoroutineContext().ensureActive()
                            if (++entryCount > MAX_ZIP_ENTRIES) {
                                timedOutOrTruncated = true
                                omissions += "Reached ZIP entry limit ($MAX_ZIP_ENTRIES) in ${named.displayName}."
                                break
                            }
                            val ze = entries.nextElement()
                            if (ze.isDirectory) continue
                            val name = ze.name
                            if (!SafeApkInspector.isSafeZipEntryName(name)) {
                                omissions += "Skipped unsafe ZIP entry path in ${named.displayName}."
                                continue
                            }

                            val lower = name.lowercase()
                            val locator = EvidenceLocator(apkDigestSha256 = apkSha, splitName = splitName, zipEntryPath = name)

                            when {
                                lower.endsWith(".dex") && !lower.contains("/") -> {
                                    val remaining = (maxTotalDecompressedBytes - totalDecompressedBytes).coerceAtMost(MAX_DEX_BYTES.toLong()).toInt()
                                    if (remaining <= 0) {
                                        timedOutOrTruncated = true
                                        omissions += "Size limit reached: total decompression budget exhausted before $name."
                                        continue
                                    }
                                    val dexBytes = readBounded(zip.getInputStream(ze), remaining)
                                    if (dexBytes != null) {
                                        totalDecompressedBytes += dexBytes.size
                                        val dexRes = BoundedDexAnalyzer.analyzeDex(dexBytes, apkSha, splitName, name)
                                        candidates += dexRes.candidates
                                        edges += dexRes.staticEdges
                                        if (dexRes.truncatedByBudget) {
                                            timedOutOrTruncated = true
                                            dexRes.truncationReason?.let { boundaries += it }
                                        }
                                    } else {
                                        timedOutOrTruncated = true
                                        omissions += "Size limit reached: DEX $name exceeded budget ($remaining bytes remaining)."
                                    }
                                }
                                lower.endsWith(".so") -> {
                                    val remaining = (maxTotalDecompressedBytes - totalDecompressedBytes).coerceAtMost(MAX_ELF_BYTES.toLong()).toInt()
                                    if (remaining <= 0) {
                                        timedOutOrTruncated = true
                                        omissions += "Size limit reached: total decompression budget exhausted before $name."
                                        continue
                                    }
                                    val elfBytes = readBounded(zip.getInputStream(ze), remaining)
                                    if (elfBytes != null) {
                                        totalDecompressedBytes += elfBytes.size
                                        val symbols = ModelFormatValidators.inspectElfNativeLibrarySymbols(elfBytes)
                                        if (symbols.isNotEmpty() || lower.contains("tflite") || lower.contains("executorch") || lower.contains("onnx")) {
                                            candidates += CandidateArtifact(
                                                id = "elf:${apkSha.take(8)}:$name",
                                                candidateKind = "Native ML runtime library (.so metadata)",
                                                name = name.substringAfterLast('/'),
                                                locator = locator,
                                                matchedDetail = if (symbols.isNotEmpty()) {
                                                    "ELF symbols detected without loading: ${symbols.joinToString()}"
                                                } else {
                                                    "Native library filename suggests ML runtime"
                                                }
                                            )
                                            boundaries += "Native code inside $name was not disassembled."
                                        }
                                    } else {
                                        timedOutOrTruncated = true
                                        omissions += "Size limit reached: native library $name exceeded budget ($remaining bytes remaining)."
                                    }
                                }
                                isCandidateAssetEntry(lower) -> {
                                    val remaining = (maxTotalDecompressedBytes - totalDecompressedBytes).coerceAtMost(maxSingleAssetBytes.toLong()).toInt()
                                    if (remaining <= 0) {
                                        timedOutOrTruncated = true
                                        omissions += "Size limit reached: total decompression budget exhausted before $name."
                                        continue
                                    }
                                    val assetBytes = readBounded(zip.getInputStream(ze), remaining)
                                    if (assetBytes != null) {
                                        totalDecompressedBytes += assetBytes.size
                                        val validated = ModelFormatValidators.inspectModelBytes(assetBytes, name, locator)
                                        if (validated != null) {
                                            val firstId = seenModelHashes[validated.artifactSha256]
                                            val recorded = if (firstId != null) {
                                                validated.copy(
                                                    duplicateOfSha256 = validated.artifactSha256,
                                                    validationNote = "${validated.validationNote} (Identical byte-for-byte duplicate of $firstId)"
                                                )
                                            } else {
                                                seenModelHashes[validated.artifactSha256] = validated.id
                                                validated
                                            }
                                            models += recorded
                                        } else if (looksLikeModelFilename(lower)) {
                                            candidates += CandidateArtifact(
                                                id = "asset:${apkSha.take(8)}:$name",
                                                candidateKind = "Model-like asset filename",
                                                name = name.substringAfterLast('/'),
                                                locator = locator,
                                                matchedDetail = "Filename matched model extension/stem but payload failed structural validation."
                                            )
                                        }
                                    } else {
                                        timedOutOrTruncated = true
                                        omissions += "Size limit reached: asset $name exceeded budget ($remaining bytes remaining)."
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } catch (_: TimeoutCancellationException) {
            timedOutOrTruncated = true
            omissions += "Scan reached ${timeoutMs}ms time budget; returning partial results."
        }

        val coverage = when {
            parts.none { it.scanned } -> InternalsScanCoverage.UNAVAILABLE
            timedOutOrTruncated || omissions.isNotEmpty() || parts.any { !it.scanned } -> InternalsScanCoverage.PARTIALLY_SCANNED
            candidates.isEmpty() && models.isEmpty() && edges.isEmpty() -> InternalsScanCoverage.NO_EVIDENCE_FOUND
            else -> InternalsScanCoverage.SCANNED
        }

        return buildReport(
            packageName = resolvedPkg,
            appLabel = appLabelHint,
            versionName = resolvedVerName,
            versionCode = resolvedVerCode,
            profileScope = profileScope,
            signingIdentity = verifiedSigning ?: SigningIdentity(emptyList(), false, SignatureVerificationStatus.VERIFICATION_UNAVAILABLE),
            startedMs = startedMs,
            heapBefore = heapBefore,
            coverage = coverage,
            parts = parts,
            omissions = omissions.distinct(),
            boundaries = boundaries.distinct(),
            candidates = candidates,
            models = models,
            edges = edges
        )
    }

    fun diffReports(previous: AppInternalsReport, current: AppInternalsReport): InternalsVersionDiff {
        val prevSplitSet = previous.parts.filter { it.scanned }.mapNotNull { it.splitName ?: "base" }.toSet()
        val currSplitSet = current.parts.filter { it.scanned }.mapNotNull { it.splitName ?: "base" }.toSet()
        val compatible = previous.packageName == current.packageName &&
            previous.coverage != InternalsScanCoverage.UNAVAILABLE &&
            current.coverage != InternalsScanCoverage.UNAVAILABLE &&
            prevSplitSet == currSplitSet

        val coverageNote = when {
            previous.packageName != current.packageName -> "Different package identities cannot be diffed."
            prevSplitSet != currSplitSet -> {
                val missingInCurr = prevSplitSet - currSplitSet
                val addedInCurr = currSplitSet - prevSplitSet
                "Scan coverage changed (missing splits: ${missingInCurr.joinToString().ifEmpty { "none" }}; added splits: ${addedInCurr.joinToString().ifEmpty { "none" }}). Differences may reflect split visibility rather than code removal."
            }
            previous.coverage == InternalsScanCoverage.UNAVAILABLE || current.coverage == InternalsScanCoverage.UNAVAILABLE ->
                "One snapshot was unavailable; diff suppressed."
            else -> null
        }

        if (!compatible) {
            return InternalsVersionDiff(
                previousVersionName = previous.versionName,
                previousVersionCode = previous.versionCode,
                currentVersionName = current.versionName,
                currentVersionCode = current.versionCode,
                isCompatibleCoverage = false,
                coverageChangeNote = coverageNote,
                addedModels = emptyList(),
                removedModels = emptyList(),
                addedStaticPaths = emptyList(),
                removedStaticPaths = emptyList(),
                addedCandidates = emptyList(),
                removedCandidates = emptyList()
            )
        }

        val prevModels = previous.validatedModels.map { "${it.displayName} (${it.artifactSha256.take(8)})" }.toSet()
        val currModels = current.validatedModels.map { "${it.displayName} (${it.artifactSha256.take(8)})" }.toSet()
        val prevEdges = previous.staticEdges.map { it.summary }.toSet()
        val currEdges = current.staticEdges.map { it.summary }.toSet()
        val prevCands = previous.candidateArtifacts.map { "${it.candidateKind}: ${it.name}" }.toSet()
        val currCands = current.candidateArtifacts.map { "${it.candidateKind}: ${it.name}" }.toSet()

        return InternalsVersionDiff(
            previousVersionName = previous.versionName,
            previousVersionCode = previous.versionCode,
            currentVersionName = current.versionName,
            currentVersionCode = current.versionCode,
            isCompatibleCoverage = true,
            coverageChangeNote = null,
            addedModels = (currModels - prevModels).toList(),
            removedModels = (prevModels - currModels).toList(),
            addedStaticPaths = (currEdges - prevEdges).toList(),
            removedStaticPaths = (prevEdges - currEdges).toList(),
            addedCandidates = (currCands - prevCands).toList(),
            removedCandidates = (prevCands - currCands).toList()
        )
    }

    /**
     * Parses a bounded analyst sidecar / external evidence JSON file.
     * Enforces provenance integrity: imported claims are capped to DISCLOSED_BY_DEVELOPER or REPORTED_BY_THIRD_PARTY
     * and can never silently promote themselves to on-device runtime/static observations.
     */
    fun parseExternalEvidenceImport(rawJson: String, expectedPackageName: String): ExternalEvidenceImport {
        val bytes = rawJson.toByteArray(Charsets.UTF_8)
        if (bytes.size > MAX_IMPORT_BYTES) {
            throw IllegalArgumentException("Imported evidence JSON exceeds 512 KB limit.")
        }
        val parsed = jsonCodec.decodeFromString(ExternalEvidenceImport.serializer(), rawJson)
        if (parsed.packageName != expectedPackageName) {
            throw IllegalArgumentException("Evidence package '${parsed.packageName}' does not match '$expectedPackageName'.")
        }
        val safeClaims = parsed.claims.take(MAX_IMPORT_CLAIMS).map { claim ->
            val safeStatus = when (claim.evidenceStatus) {
                InternalsEvidenceStatus.DISCLOSED_BY_DEVELOPER,
                InternalsEvidenceStatus.REPORTED_BY_THIRD_PARTY -> claim.evidenceStatus
                else -> InternalsEvidenceStatus.REPORTED_BY_THIRD_PARTY
            }
            claim.copy(evidenceStatus = safeStatus)
        }
        return parsed.copy(claims = safeClaims)
    }

    private fun buildReport(
        packageName: String,
        appLabel: String,
        versionName: String,
        versionCode: Long,
        profileScope: String,
        signingIdentity: SigningIdentity,
        startedMs: Long,
        heapBefore: Long,
        coverage: InternalsScanCoverage,
        parts: List<ScannedApkPart>,
        omissions: List<String>,
        boundaries: List<String>,
        candidates: List<CandidateArtifact>,
        models: List<ValidatedModelArtifact>,
        edges: List<StaticDataflowEdge>
    ): AppInternalsReport {
        val runtime = Runtime.getRuntime()
        val heapAfter = runtime.totalMemory() - runtime.freeMemory()
        val uniqueVerified = models
            .filter { it.format != ModelContainerFormat.OPAQUE_OR_UNSUPPORTED }
            .map { it.artifactSha256 }
            .distinct()
            .size
        val opaqueCount = models.count { it.format == ModelContainerFormat.OPAQUE_OR_UNSUPPORTED }

        return AppInternalsReport(
            schemaVersion = AppInternalsSchema.SCHEMA_VERSION,
            scannerVersion = AppInternalsSchema.SCANNER_VERSION,
            packageName = packageName,
            appLabel = appLabel,
            versionName = versionName,
            versionCode = versionCode,
            profileScope = profileScope,
            signingIdentity = signingIdentity,
            scannedAtEpochMs = startedMs,
            scanDurationMs = (System.currentTimeMillis() - startedMs).coerceAtLeast(1L),
            peakHeapDeltaBytes = (heapAfter - heapBefore).coerceAtLeast(0L),
            coverage = coverage,
            formatsAndAdaptersRun = listOf(
                "ZIP/Manifest Inventory",
                "Bounded DEX Cross-Reference (${AppInternalsSchema.SCANNER_VERSION})",
                "LiteRT/TFLite FlatBuffer (${ModelFormatValidators.PARSER_VERSION})",
                "ExecuTorch .pte FlatBuffer (${ModelFormatValidators.PARSER_VERSION})",
                "ONNX Protobuf (${ModelFormatValidators.PARSER_VERSION})",
                "ELF .so Symbol Metadata"
            ),
            parts = parts,
            explicitOmissions = omissions,
            unresolvedBoundaries = boundaries,
            candidateArtifacts = candidates,
            validatedModels = models,
            staticEdges = edges,
            runtimeObservations = emptyList(),
            externalClaims = emptyList(),
            counts = InternalsCountBreakdown(
                candidateEntries = candidates.size,
                uniqueVerifiedArtifactHashes = uniqueVerified,
                opaqueOrUnsupportedPayloads = opaqueCount,
                staticDataflowPaths = edges.size,
                observedRuntimeSessions = 0,
                observedCooperativeInvocations = 0,
                externalClaims = 0
            )
        )
    }

    private fun isCandidateAssetEntry(lower: String): Boolean {
        if (lower.startsWith("assets/") || lower.startsWith("res/raw/")) return true
        return looksLikeModelFilename(lower)
    }

    private fun looksLikeModelFilename(lower: String): Boolean =
        lower.endsWith(".tflite") || lower.endsWith(".lite") || lower.endsWith(".pte") ||
            lower.endsWith(".onnx") || lower.endsWith(".ort") || lower.endsWith(".ptl") ||
            lower.endsWith(".mlmodel") || lower.endsWith(".ncnn") || lower.endsWith(".mnn")

    private fun verifyArchiveSignature(file: File): SigningIdentity {
        return try {
            val result = ApkVerifier.Builder(file).build().verify()
            val digests = result.signerCertificates.map { cert ->
                MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString("") { "%02x".format(it) }
            }.distinct()
            SigningIdentity(
                sha256Digests = digests,
                hasSigningLineageHistory = result.signingCertificateLineage != null,
                verificationStatus = if (result.isVerified) {
                    SignatureVerificationStatus.VERIFIED_APKSIG
                } else {
                    SignatureVerificationStatus.VERIFICATION_FAILED
                }
            )
        } catch (_: Throwable) {
            SigningIdentity(emptyList(), false, SignatureVerificationStatus.VERIFICATION_UNAVAILABLE)
        }
    }

    private fun sha256File(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(16 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun readBounded(stream: InputStream, maxBytes: Int): ByteArray? {
        stream.use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) return null
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }
    }
}
