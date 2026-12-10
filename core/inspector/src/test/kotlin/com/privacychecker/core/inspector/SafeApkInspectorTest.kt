package com.privacychecker.core.inspector

import com.android.apksig.ApkSigner
import com.privacychecker.core.model.SignatureVerificationStatus
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SafeApkInspectorTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `rejects zip-slip and unsafe entry names`() {
        assertFalse(SafeApkInspector.isSafeZipEntryName("../AndroidManifest.xml"))
        assertFalse(SafeApkInspector.isSafeZipEntryName("foo/../../bar"))
        assertFalse(SafeApkInspector.isSafeZipEntryName("/abs/path"))
        assertFalse(SafeApkInspector.isSafeZipEntryName("dir\\file.dex"))
        assertFalse(SafeApkInspector.isSafeZipEntryName(""))
        assertTrue(SafeApkInspector.isSafeZipEntryName("AndroidManifest.xml"))
        assertTrue(SafeApkInspector.isSafeZipEntryName("classes2.dex"))
        assertTrue(SafeApkInspector.isSafeZipEntryName("lib/arm64-v8a/libsample.so"))
    }

    @Test
    fun `parses synthetic binary AXML manifest safely`() {
        val axml = buildSyntheticAxmlManifest(
            pkgName = "com.privacychecker.fixture.alpha",
            versionName = "1.0.0",
            permissions = listOf("android.permission.INTERNET", "android.permission.CAMERA")
        )
        val parsed = BinaryXmlManifestParser.parse(axml)
        assertNotNull(parsed)
        assertEquals("com.privacychecker.fixture.alpha", parsed?.packageName)
        assertEquals("1.0.0", parsed?.versionName)
        assertTrue(parsed?.requestedPermissions?.contains("android.permission.INTERNET") == true)
        assertTrue(parsed?.requestedPermissions?.contains("android.permission.CAMERA") == true)
    }

    @Test
    fun `rejects truncated or non-AXML manifest bytes cleanly`() {
        assertNull(BinaryXmlManifestParser.parse(byteArrayOf(1, 2, 3)))
        assertNull(BinaryXmlManifestParser.parse("PK\u0003\u0004not-axml".toByteArray()))
    }

    @Test
    fun `scans synthetic DEX string pool for tracker signature without execution`() = runTest {
        val dexBytes = buildSyntheticDexWithStrings(
            listOf(
                "Lcom/privacychecker/fixture/synthetictracker/NoOpMarker;",
                "Lcom/example/app/MainActivity;"
            )
        )
        val apkFile: File = tempFolder.newFile("fixture-base.apk")
        ZipOutputStream(apkFile.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(
                buildSyntheticAxmlManifest(
                    pkgName = "com.privacychecker.fixture.beta",
                    versionName = "2.1",
                    permissions = emptyList()
                )
            )
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write(dexBytes)
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("lib/arm64-v8a/libdummy.so"))
            zos.write(byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
            zos.closeEntry()
        }

        val inspector = SafeApkInspector(
            trackerRules = listOf(
                TrackerRuleDefinition(
                    id = "synthetic-fixture-tracker",
                    name = "Synthetic Fixture Analytics SDK",
                    category = "Test Fixture",
                    prefixes = listOf("com/privacychecker/fixture/synthetictracker/"),
                    associatedDomains = listOf("fixture-analytics.local")
                )
            )
        )

        val result = inspector.inspectApkFiles(
            apkFiles = listOf(apkFile),
            missingOrInaccessibleSplits = listOf("split_config.arm64_v8a.apk (unreadable)")
        )

        assertTrue(result.artifactCoverage.baseApkScanned)
        assertTrue(result.artifactCoverage.manifestParsed)
        assertTrue(result.artifactCoverage.dexStringsScanned)
        assertTrue(result.artifactCoverage.nativeLibrariesDetected)
        assertEquals(listOf("arm64-v8a"), result.artifactCoverage.nativeAbis)
        assertEquals(listOf("split_config.arm64_v8a.apk (unreadable)"), result.artifactCoverage.missingOrInaccessibleSplits)
        assertEquals(1, result.trackerMatches.size)
        assertEquals("synthetic-fixture-tracker", result.trackerMatches.first().trackerId)
    }

    @Test
    fun `validates and inspects cryptographically signed split APK set`() = runTest {
        val signerA = generateTestSigner("aliasA")
        val dexSplit = buildSyntheticDexWithStrings(
            listOf("Lcom/privacychecker/fixture/synthetictracker/NoOpMarker;")
        )
        val baseUnsigned = buildTestApk(
            name = "base-unsigned.apk",
            pkgName = "com.example.splitapp",
            versionName = "1.2.3",
            versionCode = 42,
            splitName = null,
            dexBytes = buildSyntheticDexWithStrings(listOf("Lcom/example/splitapp/Main;"))
        )
        val splitUnsigned = buildTestApk(
            name = "split-unsigned.apk",
            pkgName = "com.example.splitapp",
            versionName = "1.2.3",
            versionCode = 42,
            splitName = "config.arm64_v8a",
            dexBytes = dexSplit
        )
        val baseSigned = signTestApk(baseUnsigned, "base.apk", signerA)
        val splitSigned = signTestApk(splitUnsigned, "split_config.arm64_v8a.apk", signerA)

        val inspector = SafeApkInspector(
            trackerRules = listOf(
                TrackerRuleDefinition(
                    id = "synthetic-fixture-tracker",
                    name = "Synthetic Fixture Analytics SDK",
                    category = "Test Fixture",
                    prefixes = listOf("com/privacychecker/fixture/synthetictracker/"),
                    associatedDomains = emptyList()
                )
            )
        )

        // Pass split first and base second to confirm ordering by manifest split attribute works.
        val result = inspector.validateAndInspectSplitApks(
            listOf(
                NamedApkFile(splitSigned, "split_config.arm64_v8a.apk"),
                NamedApkFile(baseSigned, "base.apk")
            )
        )

        assertEquals("com.example.splitapp", result.parsedManifest?.packageName)
        assertEquals(42L, result.parsedManifest?.versionCode)
        assertEquals(SignatureVerificationStatus.VERIFIED_APKSIG, result.signingIdentity.verificationStatus)
        assertTrue(result.artifactCoverage.baseApkScanned)
        assertEquals(listOf("split_config.arm64_v8a.apk"), result.artifactCoverage.scannedSplits)
        assertEquals(1, result.trackerMatches.size)
        assertEquals("split_config.arm64_v8a.apk:classes.dex", result.trackerMatches.first().matchedArtifact)
    }

    @Test
    fun `rejects split APKs with mismatched packageName, versionCode, or signer`() = runTest {
        val signerA = generateTestSigner("aliasA")
        val signerB = generateTestSigner("aliasB")
        val inspector = SafeApkInspector(emptyList())

        val baseSigned = signTestApk(
            buildTestApk("b.apk", "com.example.splitapp", "1.0", 10, null, null),
            "base-ok.apk",
            signerA
        )
        val wrongPkgSplit = signTestApk(
            buildTestApk("s1.apk", "com.example.other", "1.0", 10, "config.en", null),
            "split-wrong-pkg.apk",
            signerA
        )
        val wrongVerSplit = signTestApk(
            buildTestApk("s2.apk", "com.example.splitapp", "1.1", 11, "config.en", null),
            "split-wrong-ver.apk",
            signerA
        )
        val wrongSignerSplit = signTestApk(
            buildTestApk("s3.apk", "com.example.splitapp", "1.0", 10, "config.en", null),
            "split-wrong-signer.apk",
            signerB
        )
        val unsignedSplit = buildTestApk("split-unsigned.apk", "com.example.splitapp", "1.0", 10, "config.en", null)

        assertThrowsValidation("Package name mismatch") {
            inspector.validateAndInspectSplitApks(
                listOf(NamedApkFile(baseSigned, "base.apk"), NamedApkFile(wrongPkgSplit, "split_pkg.apk"))
            )
        }
        assertThrowsValidation("Version code mismatch") {
            inspector.validateAndInspectSplitApks(
                listOf(NamedApkFile(baseSigned, "base.apk"), NamedApkFile(wrongVerSplit, "split_ver.apk"))
            )
        }
        assertThrowsValidation("Signing certificate mismatch") {
            inspector.validateAndInspectSplitApks(
                listOf(NamedApkFile(baseSigned, "base.apk"), NamedApkFile(wrongSignerSplit, "split_sig.apk"))
            )
        }
        assertThrowsValidation("signature verification failed") {
            inspector.validateAndInspectSplitApks(
                listOf(NamedApkFile(baseSigned, "base.apk"), NamedApkFile(unsignedSplit, "split_unsigned.apk"))
            )
        }
        assertThrowsValidation("requires exactly 1 base APK") {
            inspector.validateAndInspectSplitApks(
                listOf(NamedApkFile(wrongPkgSplit, "split1.apk"), NamedApkFile(wrongVerSplit, "split2.apk"))
            )
        }
        assertThrowsValidation("cannot be imported without its base APK") {
            inspector.validateAndInspectSplitApks(
                listOf(NamedApkFile(wrongPkgSplit, "split_alone.apk"))
            )
        }
        val dupSplit = signTestApk(
            buildTestApk("s-dup.apk", "com.example.splitapp", "1.0", 10, "config.en", null),
            "split-dup.apk",
            signerA
        )
        assertThrowsValidation("Duplicate split APK name") {
            inspector.validateAndInspectSplitApks(
                listOf(
                    NamedApkFile(baseSigned, "base.apk"),
                    NamedApkFile(dupSplit, "split_en_1.apk"),
                    NamedApkFile(dupSplit, "split_en_2.apk")
                )
            )
        }
    }

    private suspend fun assertThrowsValidation(expectedSnippet: String, block: suspend () -> Unit) {
        try {
            block()
            fail("Expected SplitApkValidationException containing '$expectedSnippet'")
        } catch (e: SplitApkValidationException) {
            assertTrue(
                "Expected '$expectedSnippet' in '${e.message}'",
                e.message?.contains(expectedSnippet, ignoreCase = true) == true
            )
        }
    }

    private fun buildTestApk(
        name: String,
        pkgName: String,
        versionName: String,
        versionCode: Int,
        splitName: String?,
        dexBytes: ByteArray?
    ): File {
        val file = tempFolder.newFile(name)
        ZipOutputStream(file.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(
                buildSyntheticAxmlManifest(
                    pkgName = pkgName,
                    versionName = versionName,
                    permissions = emptyList(),
                    versionCode = versionCode,
                    splitName = splitName
                )
            )
            zos.closeEntry()
            if (dexBytes != null) {
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()
            }
        }
        return file
    }

    private fun generateTestSigner(alias: String): ApkSigner.SignerConfig {
        val ksFile = tempFolder.newFile("$alias.p12")
        ksFile.delete()
        val keytoolPath = File(System.getProperty("java.home"), "bin/keytool").let { f ->
            if (f.exists()) f.absolutePath else "${f.absolutePath}.exe"
        }
        val proc = ProcessBuilder(
            keytoolPath,
            "-genkeypair",
            "-alias", alias,
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "365",
            "-storetype", "PKCS12",
            "-keystore", ksFile.absolutePath,
            "-storepass", "testpass",
            "-keypass", "testpass",
            "-dname", "CN=PrivacyCheckerTest,O=Test"
        ).redirectErrorStream(true).start()
        val output = proc.inputStream.bufferedReader().readText()
        assertEquals("keytool failed: $output", 0, proc.waitFor())

        val ks = KeyStore.getInstance("PKCS12")
        ksFile.inputStream().use { ks.load(it, "testpass".toCharArray()) }
        val privateKey = ks.getKey(alias, "testpass".toCharArray()) as PrivateKey
        val cert = ks.getCertificate(alias) as X509Certificate
        return ApkSigner.SignerConfig.Builder(alias, privateKey, listOf(cert)).build()
    }

    private fun signTestApk(input: File, outName: String, signerConfig: ApkSigner.SignerConfig): File {
        val outFile = tempFolder.newFile(outName)
        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(input)
            .setOutputApk(outFile)
            .setMinSdkVersion(29)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .build()
            .sign()
        return outFile
    }

    private fun buildSyntheticDexWithStrings(strings: List<String>): ByteArray {
        val headerSize = 112
        val stringIdsOff = headerSize
        val stringIdsSize = strings.size
        val dataOff = stringIdsOff + stringIdsSize * 4

        val dataOut = ByteArrayOutputStream()
        val offsets = IntArray(stringIdsSize)
        strings.forEachIndexed { idx, s ->
            offsets[idx] = dataOff + dataOut.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            dataOut.write(s.length and 0x7F) // simple uleb128 for short test strings
            dataOut.write(utf8)
            dataOut.write(0)
        }
        val totalSize = dataOff + dataOut.size()
        val out = ByteArray(totalSize)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        "dex\n035\u0000".toByteArray().copyInto(out, 0)
        buf.putInt(32, totalSize)
        buf.putInt(36, headerSize)
        buf.putInt(56, stringIdsSize)
        buf.putInt(60, stringIdsOff)
        offsets.forEachIndexed { i, off -> buf.putInt(stringIdsOff + i * 4, off) }
        dataOut.toByteArray().copyInto(out, dataOff)
        return out
    }

    private fun buildSyntheticAxmlManifest(
        pkgName: String,
        versionName: String,
        permissions: List<String>,
        versionCode: Int? = null,
        splitName: String? = null
    ): ByteArray {
        val strings = mutableListOf(
            "manifest", "package", "versionName", "uses-permission", "name",
            "versionCode", "split", pkgName, versionName
        ) + listOfNotNull(splitName) + permissions
        val strMap = strings.withIndex().associate { it.value to it.index }

        // Build UTF-8 string pool chunk
        val poolData = ByteArrayOutputStream()
        val strOffsets = IntArray(strings.size)
        strings.forEachIndexed { i, s ->
            strOffsets[i] = poolData.size()
            val bytes = s.toByteArray(Charsets.UTF_8)
            poolData.write(s.length and 0x7F)
            poolData.write(bytes.size and 0x7F)
            poolData.write(bytes)
            poolData.write(0)
        }
        while (poolData.size() % 4 != 0) poolData.write(0)

        val headerSize = 28
        val stringsStart = headerSize + strings.size * 4
        val poolChunkSize = stringsStart + poolData.size()
        val poolBytes = ByteArray(poolChunkSize)
        val pBuf = ByteBuffer.wrap(poolBytes).order(ByteOrder.LITTLE_ENDIAN)
        pBuf.putShort(0, 0x0001)
        pBuf.putShort(2, headerSize.toShort())
        pBuf.putInt(4, poolChunkSize)
        pBuf.putInt(8, strings.size)
        pBuf.putInt(12, 0)
        pBuf.putInt(16, 1 shl 8) // UTF-8 flag
        pBuf.putInt(20, stringsStart)
        pBuf.putInt(24, 0)
        strOffsets.forEachIndexed { i, off -> pBuf.putInt(headerSize + i * 4, off) }
        poolData.toByteArray().copyInto(poolBytes, stringsStart)

        val elements = ByteArrayOutputStream()
        val manifestAttrs = mutableListOf(
            AxmlAttr(strMap.getValue("package"), strMap.getValue(pkgName), isInt = false),
            AxmlAttr(strMap.getValue("versionName"), strMap.getValue(versionName), isInt = false)
        )
        if (versionCode != null) {
            manifestAttrs += AxmlAttr(strMap.getValue("versionCode"), versionCode, isInt = true)
        }
        if (splitName != null) {
            manifestAttrs += AxmlAttr(strMap.getValue("split"), strMap.getValue(splitName), isInt = false)
        }
        elements.write(
            buildStartElement(
                tagIdx = strMap.getValue("manifest"),
                attrs = manifestAttrs
            )
        )
        permissions.forEach { perm ->
            elements.write(
                buildStartElement(
                    tagIdx = strMap.getValue("uses-permission"),
                    attrs = listOf(AxmlAttr(strMap.getValue("name"), strMap.getValue(perm), isInt = false))
                )
            )
        }

        val totalSize = 8 + poolBytes.size + elements.size()
        val out = ByteArray(totalSize)
        val fBuf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        fBuf.putShort(0, 0x0003)
        fBuf.putShort(2, 8)
        fBuf.putInt(4, totalSize)
        poolBytes.copyInto(out, 8)
        elements.toByteArray().copyInto(out, 8 + poolBytes.size)
        return out
    }

    private data class AxmlAttr(val nameIdx: Int, val value: Int, val isInt: Boolean)

    private fun buildStartElement(tagIdx: Int, attrs: List<AxmlAttr>): ByteArray {
        val chunkSize = 36 + attrs.size * 20
        val out = ByteArray(chunkSize)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0, 0x0102)
        buf.putShort(2, 16)
        buf.putInt(4, chunkSize)
        buf.putInt(8, 1) // line
        buf.putInt(12, -1) // comment
        buf.putInt(16, -1) // ns
        buf.putInt(20, tagIdx)
        buf.putShort(24, 20) // attrStart relative to +16 -> +36
        buf.putShort(26, 20) // attrSize
        buf.putShort(28, attrs.size.toShort())
        attrs.forEachIndexed { idx, attr ->
            val base = 36 + idx * 20
            buf.putInt(base, -1)
            buf.putInt(base + 4, attr.nameIdx)
            if (attr.isInt) {
                buf.putInt(base + 8, -1)
                buf.putInt(base + 12, (0x10 shl 24) or 8)
                buf.putInt(base + 16, attr.value)
            } else {
                buf.putInt(base + 8, attr.value)
                buf.putInt(base + 12, (0x03 shl 24) or 8)
                buf.putInt(base + 16, attr.value)
            }
        }
        return out
    }
}
