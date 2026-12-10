package com.privacychecker.core.inspector

import com.privacychecker.core.model.InternalsEvidenceStatus
import com.privacychecker.core.model.InternalsScanCoverage
import com.privacychecker.core.model.StaticEdgeConfidence
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Targeted regression tests for Prompt 06 Priority 1.1 & 1.2:
 * - Register def-use certainty (distinguishing real binding from mere co-occurrence)
 * - Whole-job decompression budget across DEX, native ELF .so, and model assets
 */
class AnalyzerCertaintyAndBudgetTest {

    @get:Rule
    val tmpDir = TemporaryFolder()

    @Test
    fun dexAnalyzer_distinguishesProvenDefUseFromMereCooccurrence() {
        val dex = buildCooccurrenceVsDefUseDex()
        val result = BoundedDexAnalyzer.analyzeDex(
            dexBytes = dex,
            apkDigestSha256 = "abcd1234",
            splitName = null,
            zipEntryPath = "classes.dex"
        )

        val cooccurEdge = result.staticEdges.firstOrNull { it.transformOrBuilder.endsWith("->unrelatedCooccur") }
        assertNotNull(cooccurEdge)
        assertEquals(StaticEdgeConfidence.UNRESOLVED, cooccurEdge!!.confidence)
        assertTrue(cooccurEdge.isInferredRelationship)
        assertEquals(InternalsEvidenceStatus.FOUND_IN_CODE, cooccurEdge.status)
        assertNull(cooccurEdge.localConsumer)

        val directEdge = result.staticEdges.firstOrNull { it.transformOrBuilder.endsWith("->boundDefUse") }
        assertNotNull(directEdge)
        assertEquals(StaticEdgeConfidence.DIRECT, directEdge!!.confidence)
        assertFalse(directEdge.isInferredRelationship)
        assertEquals(InternalsEvidenceStatus.STATED_STATIC_PATH, directEdge.status)
    }

    @Test
    fun appInternalsScanner_enforcesWholeJobBudgetAcrossNativeLibsAndAssets() = runTest {
        val fakeElf = ByteArray(1024).apply {
            this[0] = 0x7F; this[1] = 'E'.code.toByte(); this[2] = 'L'.code.toByte(); this[3] = 'F'.code.toByte()
            "TfLiteInterpreterCreate".toByteArray().copyInto(this, 64)
        }
        val apk = File(tmpDir.root, "budget-test.apk")
        ZipOutputStream(apk.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("lib/arm64-v8a/libtensorflowlite_jni.so"))
            zos.write(fakeElf)
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("assets/model.tflite"))
            zos.write(ByteArray(1024))
            zos.closeEntry()
        }

        val report = AppInternalsScanner.inspectInstalledOrImportedApks(
            apkEntries = listOf(NamedApkFile(apk, "base.apk")),
            packageNameHint = "org.example.budget",
            appLabelHint = "Budget Test",
            versionNameHint = "1.0",
            versionCodeHint = 1L,
            profileScope = "User 0",
            maxTotalDecompressedBytes = 1200L
        )

        assertEquals(InternalsScanCoverage.PARTIALLY_SCANNED, report.coverage)
        assertTrue(report.explicitOmissions.any { it.contains("Size limit reached", ignoreCase = true) })
    }

    private fun buildCooccurrenceVsDefUseDex(): ByteArray {
        val strings = listOf(
            "Landroid/os/BatteryManager;",
            "Lorg/example/Certainty;",
            "Lorg/tensorflow/lite/Interpreter;",
            "boundDefUse",
            "getIntProperty",
            "run",
            "unrelatedCooccur"
        )
        val typeStringIdxs = listOf(0, 1, 2)
        // method_ids: 0=BatteryManager->getIntProperty, 1=Interpreter->run, 2=Certainty->unrelatedCooccur, 3=Certainty->boundDefUse
        val methods = listOf(0 to 4, 2 to 5, 1 to 6, 1 to 3)

        val buf = ByteBuffer.allocate(4096).order(ByteOrder.LITTLE_ENDIAN)
        buf.put("dex\n035\u0000".toByteArray(Charsets.US_ASCII), 0, 8)
        val stringIdsOff = 112
        val typeIdsOff = stringIdsOff + strings.size * 4
        val methodIdsOff = typeIdsOff + typeStringIdxs.size * 4
        val classDefsOff = methodIdsOff + methods.size * 8
        var dataOff = classDefsOff + 32

        strings.forEachIndexed { idx, s ->
            buf.putInt(stringIdsOff + idx * 4, dataOff)
            val b = s.toByteArray(Charsets.UTF_8)
            buf.put(dataOff++, b.size.toByte())
            b.forEach { buf.put(dataOff++, it) }
            buf.put(dataOff++, 0)
        }
        dataOff = (dataOff + 3) and 3.inv()
        typeStringIdxs.forEachIndexed { idx, sIdx -> buf.putInt(typeIdsOff + idx * 4, sIdx) }
        methods.forEachIndexed { idx, (cIdx, nIdx) ->
            val off = methodIdsOff + idx * 8
            buf.putShort(off, cIdx.toShort()); buf.putShort(off + 2, 0); buf.putInt(off + 4, nIdx)
        }

        fun writeCodeItem(insns: ShortArray): Int {
            dataOff = (dataOff + 3) and 3.inv()
            val start = dataOff
            buf.putShort(start, 4); buf.putShort(start + 2, 0); buf.putShort(start + 4, 0); buf.putShort(start + 6, 0)
            buf.putInt(start + 8, 0); buf.putInt(start + 12, insns.size)
            insns.forEachIndexed { i, w -> buf.putShort(start + 16 + i * 2, w) }
            dataOff = start + 16 + insns.size * 2
            return start
        }

        // Method 2 (unrelatedCooccur): invoke BatteryManager(0), move-result v0 (0x000A), invoke Interpreter.run(1) with v2,v3 (0x206E, 1, 0x0032) -> v0 NOT passed!
        val codeUnrelated = writeCodeItem(
            shortArrayOf(0x006E, 0x0000, 0x0000, 0x000A, 0x206E, 0x0001, 0x0032, 0x000E)
        )
        // Method 3 (boundDefUse): invoke BatteryManager(0), move-result v0 (0x000A), invoke Interpreter.run(1) with v1,v0 (0x206E, 1, 0x0001) -> v0 IS passed!
        val codeBound = writeCodeItem(
            shortArrayOf(0x006E, 0x0000, 0x0000, 0x000A, 0x206E, 0x0001, 0x0001, 0x000E)
        )

        val classDataOff = dataOff
        fun putUlebVar(v: Int) {
            var rem = v
            while (true) {
                val b = rem and 0x7F; rem = rem ushr 7
                if (rem == 0) { buf.put(dataOff++, b.toByte()); break }
                else buf.put(dataOff++, (b or 0x80).toByte())
            }
        }
        buf.put(dataOff++, 0); buf.put(dataOff++, 0); buf.put(dataOff++, 0); buf.put(dataOff++, 2)
        putUlebVar(2); putUlebVar(1); putUlebVar(codeUnrelated)
        putUlebVar(1); putUlebVar(1); putUlebVar(codeBound)

        buf.putInt(classDefsOff, 1); buf.putInt(classDefsOff + 8, -1); buf.putInt(classDefsOff + 24, classDataOff)
        buf.putInt(32, dataOff)
        buf.putInt(56, strings.size); buf.putInt(60, stringIdsOff)
        buf.putInt(64, typeStringIdxs.size); buf.putInt(68, typeIdsOff)
        buf.putInt(88, methods.size); buf.putInt(92, methodIdsOff)
        buf.putInt(96, 1); buf.putInt(100, classDefsOff)
        return buf.array().copyOf(dataOff)
    }
}
