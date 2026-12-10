package com.privacychecker.core.inspector

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.privacychecker.core.model.EvidenceSource
import com.privacychecker.core.model.GrantState
import com.privacychecker.core.model.PermissionCategory
import com.privacychecker.core.model.SignatureVerificationStatus
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(AndroidJUnit4::class)
class PackageInventoryScannerInstrumentedTest {

    @Test
    fun inspectSinglePackage_selfPackage_readsPermissionsSigningAndScopeCategories() = runTest {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val scanner = PackageInventoryScanner(context, "InstrumentedTest")

        val record = scanner.inspectSinglePackage(context.packageName, includeStaticDexScan = true)
        assertNotNull(record)
        record!!

        assertEquals(context.packageName, record.packageName)
        assertTrue(record.uid >= 0)
        assertFalse(record.isImportedOnly)
        assertEquals(SignatureVerificationStatus.VERIFIED_INSTALLED_CERTS, record.signingIdentity.verificationStatus)
        assertTrue(record.signingIdentity.sha256Digests.isNotEmpty())
        assertTrue(record.artifactCoverage.baseApkScanned)

        val categories = record.capabilities.map { it.category }.toSet()
        assertTrue(PermissionCategory.USER_SELECTED_OR_DELEGATED in categories)
        assertTrue(PermissionCategory.IDENTIFIERS_AND_SIGNALS in categories)
        assertTrue(PermissionCategory.CROSS_APP_AND_OS_BOUNDARIES in categories)
        assertTrue(PermissionCategory.SERVER_SIDE_USE in categories)
    }

    @Test
    fun scanInstalledApps_and_inspectVisibilityDiagnostics_workOnAndroidRuntime() = runTest {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val scanner = PackageInventoryScanner(context, "InstrumentedTest")

        val records = scanner.scanInstalledApps(includeStaticDexScan = false, skipSystemDexScan = true)
        assertTrue(records.isNotEmpty())
        assertTrue(records.any { it.packageName == context.packageName })

        val restrictedDisabledDiag = scanner.inspectVisibilityDiagnostics(
            scannedRecords = records,
            broadVisibilityDeclared = false
        )
        assertTrue(restrictedDisabledDiag.totalVisiblePackages >= 1)
        assertFalse(restrictedDisabledDiag.likelyRestrictedByMiui)
        assertNull(restrictedDisabledDiag.guidanceMessage)

        val broadDiag = scanner.inspectVisibilityDiagnostics(
            scannedRecords = records,
            broadVisibilityDeclared = true
        )
        assertTrue(broadDiag.totalVisiblePackages >= 1)
        if (broadDiag.likelyRestrictedByMiui) {
            assertNotNull(broadDiag.guidanceMessage)
        }
    }

    @Test
    fun safeApkInspector_and_importedApkScan_detectPermissionsAndAssetTrackerRules() = runTest {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val scanner = PackageInventoryScanner(context, "InstrumentedTest")

        // Verify SafeApkInspector against the real running test APK on device
        val selfApk = File(context.applicationInfo.sourceDir)
        assertTrue("Expected readable self APK at ${selfApk.absolutePath}", selfApk.canRead())
        val selfScan = SafeApkInspector(emptyList()).inspectApkFiles(listOf(selfApk))
        assertTrue(selfScan.artifactCoverage.baseApkScanned)
        assertTrue(selfScan.artifactCoverage.manifestParsed)
        assertEquals(context.packageName, selfScan.parsedManifest?.packageName)
        assertEquals(SignatureVerificationStatus.VERIFIED_APKSIG, selfScan.signingIdentity.verificationStatus)
        assertTrue(selfScan.signingIdentity.sha256Digests.isNotEmpty())

        // Build a synthetic imported APK in cacheDir and verify asset tracker_rules.json + GET_PERMISSIONS parsing
        val tempApk = File(context.cacheDir, "instrumented_imported_test.apk")
        try {
            ZipOutputStream(tempApk.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write(
                    buildSyntheticAxmlManifest(
                        pkgName = "com.privacychecker.test.imported",
                        versionName = "1.2.0",
                        permissions = listOf(
                            "android.permission.INTERNET",
                            "android.permission.CAMERA"
                        ),
                        versionCode = 12
                    )
                )
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(
                    buildSyntheticDexWithStrings(
                        listOf("Lcom/privacychecker/fixture/synthetictracker/NoOpMarker;")
                    )
                )
                zos.closeEntry()
            }

            val imported = scanner.inspectImportedApk(tempApk, "instrumented_imported_test.apk")
            assertTrue(imported.isImportedOnly)
            assertEquals("com.privacychecker.test.imported", imported.packageName)
            assertEquals(12L, imported.versionCode)
            assertTrue(imported.artifactCoverage.manifestParsed)
            assertTrue(imported.artifactCoverage.dexStringsScanned)

            val internetCap = imported.capabilities.firstOrNull { it.name == "android.permission.INTERNET" }
            assertNotNull(internetCap)
            assertEquals(PermissionCategory.NORMAL_INSTALL_TIME, internetCap?.category)
            assertEquals(GrantState.DECLARED_NOT_GRANTED, internetCap?.grantState)
            assertEquals(EvidenceSource.CODE_MATCH, internetCap?.evidenceSource)

            val cameraCap = imported.capabilities.firstOrNull { it.name == "android.permission.CAMERA" }
            assertNotNull(cameraCap)
            assertEquals(PermissionCategory.RUNTIME, cameraCap?.category)

            assertTrue(imported.trackerMatches.any { it.trackerId == "synthetic-fixture-tracker" })
        } finally {
            tempApk.delete()
        }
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
            dataOut.write(s.length and 0x7F)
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
        versionCode: Int
    ): ByteArray {
        val strings = mutableListOf(
            "manifest", "package", "versionName", "uses-permission", "name",
            "versionCode", pkgName, versionName
        ) + permissions
        val strMap = strings.withIndex().associate { it.value to it.index }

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
        pBuf.putInt(16, 1 shl 8)
        pBuf.putInt(20, stringsStart)
        pBuf.putInt(24, 0)
        strOffsets.forEachIndexed { i, off -> pBuf.putInt(headerSize + i * 4, off) }
        poolData.toByteArray().copyInto(poolBytes, stringsStart)

        val elements = ByteArrayOutputStream()
        elements.write(
            buildStartElement(
                tagIdx = strMap.getValue("manifest"),
                attrs = listOf(
                    Triple(strMap.getValue("package"), strMap.getValue(pkgName), false),
                    Triple(strMap.getValue("versionName"), strMap.getValue(versionName), false),
                    Triple(strMap.getValue("versionCode"), versionCode, true)
                )
            )
        )
        permissions.forEach { perm ->
            elements.write(
                buildStartElement(
                    tagIdx = strMap.getValue("uses-permission"),
                    attrs = listOf(Triple(strMap.getValue("name"), strMap.getValue(perm), false))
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

    private fun buildStartElement(tagIdx: Int, attrs: List<Triple<Int, Int, Boolean>>): ByteArray {
        val chunkSize = 36 + attrs.size * 20
        val out = ByteArray(chunkSize)
        val buf = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0, 0x0102)
        buf.putShort(2, 16)
        buf.putInt(4, chunkSize)
        buf.putInt(8, 1)
        buf.putInt(12, -1)
        buf.putInt(16, -1)
        buf.putInt(20, tagIdx)
        buf.putShort(24, 20)
        buf.putShort(26, 20)
        buf.putShort(28, attrs.size.toShort())
        attrs.forEachIndexed { idx, (nameIdx, value, isInt) ->
            val base = 36 + idx * 20
            buf.putInt(base, -1)
            buf.putInt(base + 4, nameIdx)
            if (isInt) {
                buf.putInt(base + 8, -1)
                buf.putInt(base + 12, (0x10 shl 24) or 8)
                buf.putInt(base + 16, value)
            } else {
                buf.putInt(base + 8, value)
                buf.putInt(base + 12, (0x03 shl 24) or 8)
                buf.putInt(base + 16, value)
            }
        }
        return out
    }
}
