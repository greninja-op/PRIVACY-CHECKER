package com.privacychecker.core.inspector

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class MalformedInputResilienceTest {

    @Test
    fun binaryXmlParser_returnsNullSafelyOnTruncatedOrCorruptBytes() {
        assertNull(BinaryXmlManifestParser.parse(ByteArray(0)))
        assertNull(BinaryXmlManifestParser.parse(byteArrayOf(0x03, 0x00, 0x08, 0x00, 0x7F, 0x7F)))
    }

    @Test
    fun safeApkInspector_rejectsTraversalNamesAndHandlesCorruptArchiveGracefully() = runTest {
        assertFalse(SafeApkInspector.isSafeZipEntryName("../classes.dex"))
        assertFalse(SafeApkInspector.isSafeZipEntryName("/etc/passwd"))
        assertFalse(SafeApkInspector.isSafeZipEntryName("sub\\classes.dex"))

        val corrupt = File.createTempFile("corrupt_test_", ".apk")
        try {
            corrupt.writeBytes(byteArrayOf(0x00, 0x01, 0x02, 0x03, 0x04))
            val inspector = SafeApkInspector(emptyList())
            val res = inspector.inspectApkFiles(listOf(corrupt), isImportedArchive = true)
            assertNull(res.parsedManifest)
            assertTrue(res.trackerMatches.isEmpty())
        } finally {
            corrupt.delete()
        }
    }
}
