package com.privacychecker.core.inspector

import com.android.apksig.ApkVerifier
import com.privacychecker.core.model.*
import kotlinx.coroutines.withTimeout
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

data class NamedApkFile(
    val file: File,
    val displayName: String
)

class SplitApkValidationException(message: String) : IllegalArgumentException(message)

data class ApkStaticScanResult(
    val parsedManifest: ParsedApkManifest?,
    val signingIdentity: SigningIdentity,
    val artifactCoverage: ArtifactCoverage,
    val trackerMatches: List<TrackerSignatureMatch>
)

/**
 * Safe untrusted-APK analyzer with bounded decompression, zip-slip checks, timeouts, and apksig verification.
 * Never executes or dynamically loads inspected APKs.
 */
class SafeApkInspector(
    private val trackerRules: List<TrackerRuleDefinition>
) {
    companion object {
        const val MAX_APK_BYTES = 256L * 1024L * 1024L
        const val MAX_SPLIT_APKS = 32
        const val MAX_ZIP_ENTRIES = 20_000
        const val MAX_MANIFEST_BYTES = 8 * 1024 * 1024
        const val MAX_DEX_BYTES = 48 * 1024 * 1024
        const val MAX_TOTAL_DECOMPRESSED_BYTES = 96L * 1024L * 1024L
        const val SCAN_TIMEOUT_MS = 15_000L

        fun isSafeZipEntryName(name: String): Boolean {
            if (name.isEmpty()) return false
            if (name.startsWith("/") || name.startsWith("\\")) return false
            if (name.contains("\\")) return false
            val segments = name.split('/')
            return segments.none { it == ".." || it == "." }
        }
    }

    private data class ValidatedSplitCandidate(
        val entry: NamedApkFile,
        val manifest: ParsedApkManifest,
        val signing: SigningIdentity
    )

    /**
     * Validates a standalone APK or split APK set (`base.apk` + `split_*.apk`) before scanning:
     * - For a multi-APK set (>1 file), enforces:
     *   1. Exactly one base APK (manifest without `split="..."`).
     *   2. Matching non-blank `packageName` across base and every split.
     *   3. Matching non-null `versionCode` across base and every split.
     *   4. Passing `apksig` verification and identical signer SHA-256 certificate digests across base and every split.
     */
    suspend fun validateAndInspectSplitApks(entries: List<NamedApkFile>): ApkStaticScanResult = withTimeout(SCAN_TIMEOUT_MS) {
        if (entries.isEmpty()) {
            throw SplitApkValidationException("No APK files selected.")
        }
        if (entries.size > MAX_SPLIT_APKS) {
            throw SplitApkValidationException("Too many APK files selected (${entries.size}); maximum supported is $MAX_SPLIT_APKS.")
        }

        if (entries.size == 1) {
            val single = entries.first()
            if (!single.file.exists() || !single.file.canRead() || single.file.length() > MAX_APK_BYTES) {
                throw SplitApkValidationException("APK '${single.displayName}' is unreadable or exceeds 256 MB safety limit.")
            }
            val manifest = readManifestFromApk(single.file)
                ?: throw SplitApkValidationException("Missing or invalid AndroidManifest.xml in '${single.displayName}'.")
            if (!manifest.splitName.isNullOrBlank()) {
                throw SplitApkValidationException(
                    "Split APK '${single.displayName}' (${manifest.splitName}) cannot be imported without its base APK."
                )
            }
            return@withTimeout inspectNamedApkFiles(entries = entries, isImportedArchive = true)
        }

        val candidates = entries.map { entry ->
            if (!entry.file.exists() || !entry.file.canRead() || entry.file.length() > MAX_APK_BYTES) {
                throw SplitApkValidationException("Split APK '${entry.displayName}' is unreadable or exceeds 256 MB safety limit.")
            }
            val manifest = readManifestFromApk(entry.file)
                ?: throw SplitApkValidationException("Missing or invalid AndroidManifest.xml in '${entry.displayName}'.")
            val signing = verifyWithApksig(entry.file)
            if (signing.verificationStatus != SignatureVerificationStatus.VERIFIED_APKSIG || signing.sha256Digests.isEmpty()) {
                throw SplitApkValidationException(
                    "Split APK signature verification failed for '${entry.displayName}' (${signing.verificationStatus.displayLabel})."
                )
            }
            ValidatedSplitCandidate(entry, manifest, signing)
        }

        val baseCandidates = candidates.filter { it.manifest.splitName.isNullOrBlank() }
        if (baseCandidates.isEmpty()) {
            throw SplitApkValidationException("Split APK import requires exactly 1 base APK (manifest without split attribute); none found.")
        }
        if (baseCandidates.size > 1) {
            throw SplitApkValidationException(
                "Split APK import requires exactly 1 base APK; found ${baseCandidates.size} (${baseCandidates.joinToString { it.entry.displayName }})."
            )
        }

        val base = baseCandidates.first()
        val basePkg = base.manifest.packageName?.takeIf { it.isNotBlank() }
            ?: throw SplitApkValidationException("Base APK '${base.entry.displayName}' does not declare a valid packageName.")
        val baseVersionCode = base.manifest.versionCode
            ?: throw SplitApkValidationException("Base APK '${base.entry.displayName}' does not declare a valid versionCode.")
        val baseCertSet = base.signing.sha256Digests.toSet()

        val splits = candidates.filter { !it.manifest.splitName.isNullOrBlank() }
        val seenSplitNames = HashSet<String>(splits.size)
        for (split in splits) {
            val splitName = split.manifest.splitName!!.trim()
            if (!seenSplitNames.add(splitName)) {
                throw SplitApkValidationException(
                    "Duplicate split APK name '$splitName' in '${split.entry.displayName}'."
                )
            }
            val splitPkg = split.manifest.packageName
            if (splitPkg != basePkg) {
                throw SplitApkValidationException(
                    "Package name mismatch in '${split.entry.displayName}': expected '$basePkg', found '${splitPkg ?: "missing"}'."
                )
            }
            val splitVersionCode = split.manifest.versionCode
            if (splitVersionCode == null || splitVersionCode != baseVersionCode) {
                throw SplitApkValidationException(
                    "Version code mismatch in '${split.entry.displayName}': expected $baseVersionCode, found ${splitVersionCode ?: "missing"}."
                )
            }
            val splitCertSet = split.signing.sha256Digests.toSet()
            if (splitCertSet != baseCertSet) {
                throw SplitApkValidationException(
                    "Signing certificate mismatch in '${split.entry.displayName}': split APK signer does not match base APK '${base.entry.displayName}'."
                )
            }
        }

        val ordered = listOf(base.entry) + splits.map { it.entry }
        inspectNamedApkFiles(entries = ordered, isImportedArchive = true)
    }

    suspend fun inspectApkFiles(
        apkFiles: List<File>,
        missingOrInaccessibleSplits: List<String> = emptyList(),
        isImportedArchive: Boolean = false
    ): ApkStaticScanResult = inspectNamedApkFiles(
        entries = apkFiles.map { NamedApkFile(it, it.name) },
        missingOrInaccessibleSplits = missingOrInaccessibleSplits,
        isImportedArchive = isImportedArchive
    )

    suspend fun inspectNamedApkFiles(
        entries: List<NamedApkFile>,
        missingOrInaccessibleSplits: List<String> = emptyList(),
        isImportedArchive: Boolean = false
    ): ApkStaticScanResult = withTimeout(SCAN_TIMEOUT_MS) {
        var parsedManifest: ParsedApkManifest? = null
        var baseScanned = false
        val scannedSplits = mutableListOf<String>()
        val nativeAbis = linkedSetOf<String>()
        var dexStringsScanned = false
        val allTrackerMatches = LinkedHashMap<String, TrackerSignatureMatch>()
        var totalDecompressed = 0L

        val primaryFile = entries.firstOrNull()?.file
        val signingIdentity = if (primaryFile != null && primaryFile.canRead() && primaryFile.length() <= MAX_APK_BYTES) {
            verifyWithApksig(primaryFile)
        } else {
            SigningIdentity(
                sha256Digests = emptyList(),
                hasSigningLineageHistory = false,
                verificationStatus = SignatureVerificationStatus.VERIFICATION_UNAVAILABLE
            )
        }

        entries.forEachIndexed { idx, named ->
            val file = named.file
            if (!file.exists() || !file.canRead() || file.length() > MAX_APK_BYTES) {
                return@forEachIndexed
            }
            val artifactLabel = named.displayName
            if (idx == 0) baseScanned = true else scannedSplits += artifactLabel

            runCatching {
                ZipFile(file).use { zip ->
                    var entriesProcessed = 0
                    val zipEntries = zip.entries()
                    while (zipEntries.hasMoreElements()) {
                        if (++entriesProcessed > MAX_ZIP_ENTRIES) break
                        val entry = zipEntries.nextElement()
                        if (entry.isDirectory || !isSafeZipEntryName(entry.name)) continue

                        if (entry.name.startsWith("lib/") && entry.name.endsWith(".so")) {
                            val parts = entry.name.split('/')
                            if (parts.size >= 3) nativeAbis += parts[1]
                        }

                        if (idx == 0 && entry.name == "AndroidManifest.xml") {
                            val manifestBytes = readEntryBounded(zip, entry, MAX_MANIFEST_BYTES)
                            if (manifestBytes != null) {
                                totalDecompressed += manifestBytes.size
                                parsedManifest = BinaryXmlManifestParser.parse(manifestBytes)
                            }
                        } else if (entry.name.startsWith("classes") && entry.name.endsWith(".dex")) {
                            if (totalDecompressed >= MAX_TOTAL_DECOMPRESSED_BYTES) continue
                            val dexBytes = readEntryBounded(zip, entry, MAX_DEX_BYTES) ?: continue
                            totalDecompressed += dexBytes.size
                            dexStringsScanned = true
                            val matches = DexStringScanner.scanDexBytes(
                                dexBytes = dexBytes,
                                artifactName = "$artifactLabel:${entry.name}",
                                rules = trackerRules
                            )
                            matches.forEach { match ->
                                allTrackerMatches.putIfAbsent(match.trackerId, match)
                            }
                        }
                    }
                }
            }
        }

        val obfuscationOrDynamicCaveat = true // DEX static string scan cannot inspect reflection, encrypted payloads, or native JNI loading.
        val coverageSummary = buildString {
            append(if (baseScanned) "Base APK scanned" else "Base APK unreadable")
            if (scannedSplits.isNotEmpty()) append(", ${scannedSplits.size} split(s) scanned (${scannedSplits.joinToString()})")
            if (missingOrInaccessibleSplits.isNotEmpty()) {
                append(", ${missingOrInaccessibleSplits.size} split(s) missing/inaccessible")
            }
            if (nativeAbis.isNotEmpty()) append(", native ABIs: ${nativeAbis.joinToString()}")
            append(". Static DEX string matching only; obfuscated/reflection/native code may evade signatures.")
        }

        ApkStaticScanResult(
            parsedManifest = parsedManifest,
            signingIdentity = signingIdentity,
            artifactCoverage = ArtifactCoverage(
                baseApkScanned = baseScanned,
                scannedSplits = scannedSplits,
                missingOrInaccessibleSplits = missingOrInaccessibleSplits,
                nativeLibrariesDetected = nativeAbis.isNotEmpty(),
                nativeAbis = nativeAbis.toList(),
                obfuscationOrDynamicCodeCaveat = obfuscationOrDynamicCaveat,
                manifestParsed = parsedManifest != null,
                dexStringsScanned = dexStringsScanned,
                isImportedArchive = isImportedArchive,
                coverageSummary = coverageSummary
            ),
            trackerMatches = allTrackerMatches.values.toList()
        )
    }

    private fun readManifestFromApk(file: File): ParsedApkManifest? {
        return runCatching {
            ZipFile(file).use { zip ->
                val entry = zip.getEntry("AndroidManifest.xml") ?: return null
                if (entry.isDirectory || !isSafeZipEntryName(entry.name)) return null
                val bytes = readEntryBounded(zip, entry, MAX_MANIFEST_BYTES) ?: return null
                BinaryXmlManifestParser.parse(bytes)
            }
        }.getOrNull()
    }

    fun copyBoundedStreamToTempFile(input: InputStream, destFile: File): Boolean {
        var total = 0L
        val buffer = ByteArray(16 * 1024)
        destFile.outputStream().use { out ->
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                total += read
                if (total > MAX_APK_BYTES) return false
                out.write(buffer, 0, read)
            }
        }
        return total > 0L
    }

    private fun readEntryBounded(zip: ZipFile, entry: ZipEntry, maxBytes: Int): ByteArray? {
        if (entry.size > maxBytes) return null
        zip.getInputStream(entry).use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                total += read
                if (total > maxBytes) return null
                out.write(buf, 0, read)
            }
            return out.toByteArray()
        }
    }

    private fun verifyWithApksig(apkFile: File): SigningIdentity {
        return try {
            val result = ApkVerifier.Builder(apkFile)
                .setMinCheckedPlatformVersion(29)
                .build()
                .verify()
            val digests = result.signerCertificates.map { cert ->
                sha256Hex(cert.encoded)
            }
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
            SigningIdentity(
                sha256Digests = emptyList(),
                hasSigningLineageHistory = false,
                verificationStatus = SignatureVerificationStatus.VERIFICATION_UNAVAILABLE
            )
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }
}
