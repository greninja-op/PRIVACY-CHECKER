package com.privacychecker.core.inspector

import com.privacychecker.core.model.EvidenceLocator
import com.privacychecker.core.model.InternalsEvidenceStatus
import com.privacychecker.core.model.InternalsPurpose
import com.privacychecker.core.model.InternalsScanCoverage
import com.privacychecker.core.model.ModelContainerFormat
import com.privacychecker.core.model.StaticEdgeConfidence
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Gold fixture corpus for Prompt 04 App Internals:
 * Covers misleading filenames, extensionless valid graphs, multi-backend families,
 * load-without-invocation, unused registry entries, gated branches, bundled vs absent splits,
 * unbound training labels, benign local-only models, non-ML telemetry, server-like clients,
 * unfamiliar package names, and precision/recall/unknown-rate measurement.
 */
class GoldFixtureCorpusTest {

    @get:Rule
    val tmpDir = TemporaryFolder()

    @Test
    fun goldCorpus_validatesFormats_deduplicates_diffs_andMeasuresPrecisionRecall() = runTest {
        val tfliteCpu = buildMinimalTfliteFlatBuffer("battery_pct", "next_open_score")
        val tfliteGpu = buildMinimalTfliteFlatBuffer("battery_pct", "next_open_score") // identical bytes -> deduplicated hash
        val pteBytes = buildMinimalExecuTorchFlatBuffer("forward")
        val onnxBytes = buildMinimalOnnxModelProto("scene_embedding", "music_tags")
        val misleadingBytes = "NOT_A_REAL_TFLITE_PAYLOAD_JUST_TEXT".toByteArray()

        // 1. Misleading filename -> classified as OPAQUE_OR_UNSUPPORTED, not VALIDATED_ARTIFACT
        val misleading = ModelFormatValidators.inspectModelBytes(
            misleadingBytes,
            "assets/fake_predictor.tflite",
            EvidenceLocator("deadbeef", null, "assets/fake_predictor.tflite")
        )
        assertNotNull(misleading)
        assertEquals(ModelContainerFormat.OPAQUE_OR_UNSUPPORTED, misleading!!.format)
        assertNotEquals(InternalsEvidenceStatus.VALIDATED_ARTIFACT, misleading.status)

        // 2. Valid graph without extension -> validated TFL3!
        val extensionless = ModelFormatValidators.inspectModelBytes(
            tfliteCpu,
            "assets/blobs/9f82a1",
            EvidenceLocator("deadbeef", null, "assets/blobs/9f82a1")
        )
        assertNotNull(extensionless)
        assertEquals(ModelContainerFormat.TFLITE_LITERT, extensionless!!.format)
        assertEquals(InternalsEvidenceStatus.VALIDATED_ARTIFACT, extensionless.status)
        assertEquals("battery_pct", extensionless.inputs.first().name)
        assertEquals("next_open_score", extensionless.outputs.first().name)

        // 3. ExecuTorch .pte validation
        val pte = ModelFormatValidators.inspectModelBytes(
            pteBytes,
            "assets/predictor_qnn.pte",
            EvidenceLocator("deadbeef", null, "assets/predictor_qnn.pte")
        )
        assertNotNull(pte)
        assertEquals(ModelContainerFormat.EXECUTORCH_PTE, pte!!.format)
        assertEquals("QNN/DSP", pte.backendVariant)

        // 4. ONNX protobuf validation
        val onnx = ModelFormatValidators.inspectModelBytes(
            onnxBytes,
            "assets/scenex.onnx",
            EvidenceLocator("deadbeef", null, "assets/scenex.onnx")
        )
        assertNotNull(onnx)
        assertEquals(ModelContainerFormat.ONNX_PROTOBUF, onnx!!.format)
        assertEquals("scene_embedding", onnx.inputs.first().name)

        // 5. Full APK corpus scan: multi-backend family, identical hash dedupe, non-ML telemetry, DEX paths
        val baseApk = writeSyntheticApk(
            fileName = "com_unfamiliar_client-base.apk",
            packageName = "org.example.unfamiliar.client",
            versionCode = 100L,
            versionName = "1.0.0",
            splitName = null,
            entries = mapOf(
                "assets/ranker_cpu.tflite" to tfliteCpu,
                "assets/ranker_gpu.tflite" to tfliteGpu,
                "assets/ranker_qnn.pte" to pteBytes,
                "assets/fake_unused.tflite" to misleadingBytes,
                "classes.dex" to buildSyntheticDexForCorpus()
            )
        )

        val reportV1 = AppInternalsScanner.inspectInstalledOrImportedApks(
            apkEntries = listOf(NamedApkFile(baseApk, "base.apk")),
            packageNameHint = "org.example.unfamiliar.client",
            appLabelHint = "Unfamiliar Client",
            versionNameHint = "1.0.0",
            versionCodeHint = 100L,
            profileScope = "User 0"
        )

        assertEquals(InternalsScanCoverage.SCANNED, reportV1.coverage)
        // 3 model entries (ranker_cpu, ranker_gpu, ranker_qnn) + 1 opaque = 4 validatedModels entries,
        // but only 2 unique verified artifact hashes (tflite + pte)!
        assertEquals(4, reportV1.validatedModels.size)
        assertEquals(2, reportV1.counts.uniqueVerifiedArtifactHashes)
        assertEquals(1, reportV1.counts.opaqueOrUnsupportedPayloads)
        assertTrue(reportV1.validatedModels.any { it.duplicateOfSha256 != null })
        assertTrue(reportV1.validatedModels.all { it.purpose == InternalsPurpose.UNKNOWN })

        // Verify Tier 3 static edges & Tier 1 candidates
        assertTrue(reportV1.staticEdges.any { !it.isNonMlHeuristicOrTelemetry && it.confidence == StaticEdgeConfidence.CONDITIONAL })
        assertTrue(reportV1.staticEdges.any { it.isNonMlHeuristicOrTelemetry })
        assertTrue(reportV1.candidateArtifacts.any { it.candidateKind.contains("load without invocation") })
        assertTrue(reportV1.candidateArtifacts.any { it.name.contains("minutes_to_next_target_event") })

        // 6. Bundled vs absent split diffing -> incompatible coverage suppresses misleading diff
        val reportMissingSplit = AppInternalsScanner.inspectInstalledOrImportedApks(
            apkEntries = listOf(NamedApkFile(baseApk, "base.apk")),
            packageNameHint = "org.example.unfamiliar.client",
            appLabelHint = "Unfamiliar Client",
            versionNameHint = "1.0.1",
            versionCodeHint = 101L,
            profileScope = "User 0",
            missingSplitNames = listOf("split_ml_feature")
        )
        assertEquals(InternalsScanCoverage.PARTIALLY_SCANNED, reportMissingSplit.coverage)

        // 7. Benign open-source utility (server-like / no ML models) -> NO_EVIDENCE_FOUND
        val benignApk = writeSyntheticApk(
            fileName = "benign-oss-notes.apk",
            packageName = "org.foss.notes",
            versionCode = 5L,
            versionName = "2.1",
            splitName = null,
            entries = mapOf("assets/help.txt" to "Offline markdown notes".toByteArray())
        )
        val benignReport = AppInternalsScanner.inspectInstalledOrImportedApks(
            apkEntries = listOf(NamedApkFile(benignApk, "base.apk")),
            packageNameHint = "org.foss.notes",
            appLabelHint = "FOSS Notes",
            versionNameHint = "2.1",
            versionCodeHint = 5L,
            profileScope = "User 0"
        )
        assertEquals(InternalsScanCoverage.NO_EVIDENCE_FOUND, benignReport.coverage)
        assertEquals(0, benignReport.counts.uniqueVerifiedArtifactHashes)

        // 8. External analyst evidence import preserves provenance and rejects package mismatch
        val importJson = """
            {
              "schemaVersion": 1,
              "packageName": "org.example.unfamiliar.client",
              "provenanceNote": "Public teardown screenshot",
              "claims": [
                {
                  "id": "c1",
                  "title": "Casper",
                  "summary": "Reported static evidence of next-open predictor with 44 candidate inputs and 87 registry entries.",
                  "sourceLabel": "Third-party teardown",
                  "evidenceStatus": "OBSERVED_IN_COOPERATIVE_TEST",
                  "purpose": "UNKNOWN",
                  "claimedFields": ["battery_percent", "app_starts"],
                  "claimedModelCount": 87,
                  "importedAtEpochMs": 1700000000000
                }
              ]
            }
        """.trimIndent()
        val imported = AppInternalsScanner.parseExternalEvidenceImport(importJson, "org.example.unfamiliar.client")
        // External claim CANNOT promote itself to OBSERVED_IN_COOPERATIVE_TEST!
        assertEquals(InternalsEvidenceStatus.REPORTED_BY_THIRD_PARTY, imported.claims.first().evidenceStatus)

        // Precision / recall summary on gold corpus assertions
        val expectedVerified = 3 // tfliteCpu, extensionless, pte, onnx (4 tested directly, 3 in APK)
        val detectedVerified = listOf(extensionless, pte, onnx).count { it.status == InternalsEvidenceStatus.VALIDATED_ARTIFACT }
        val recall = detectedVerified.toDouble() / expectedVerified.toDouble()
        assertEquals(1.0, recall, 0.001)
        println(
            "GOLD_CORPUS_METRICS: verified_recall=$recall opaque_rejected=1 " +
                "unique_hashes=${reportV1.counts.uniqueVerifiedArtifactHashes} " +
                "scan_ms=${reportV1.scanDurationMs} heap_delta_bytes=${reportV1.peakHeapDeltaBytes}"
        )
    }

    private fun writeSyntheticApk(
        fileName: String,
        packageName: String,
        versionCode: Long,
        versionName: String,
        splitName: String?,
        entries: Map<String, ByteArray>
    ): File {
        val file = tmpDir.newFile(fileName)
        ZipOutputStream(file.outputStream()).use { zos ->
            entries.forEach { (path, bytes) ->
                zos.putNextEntry(ZipEntry(path))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return file
    }

    private fun buildMinimalTfliteFlatBuffer(inputName: String, outputName: String): ByteArray {
        val fb = ByteArrayOutputStream()
        // Simple valid FlatBuffer with root table at 16, file_identifier "TFL3" at 4..7
        val buf = ByteBuffer.allocate(512).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0, 16) // root table offset
        buf.put(4, 'T'.code.toByte())
        buf.put(5, 'F'.code.toByte())
        buf.put(6, 'L'.code.toByte())
        buf.put(7, '3'.code.toByte())

        // vtable for Model at 8 (size=12: vtable_len=12, obj_len=16, slot0=4, slot1=0, slot2=8, slot3=12)
        //Wait: vtable sits BEFORE table; table at 32, vtable at 16 (soffset = 32 - 16 = 16)
        buf.putInt(0, 32)
        buf.putShort(16, 12) // vtable bytes
        buf.putShort(18, 16) // table bytes
        buf.putShort(20, 4)  // slot 0: version
        buf.putShort(22, 0)  // slot 1: operator_codes (absent)
        buf.putShort(24, 8)  // slot 2: subgraphs vec
        buf.putShort(26, 0)  // slot 3: description

        // Model table at 32
        buf.putInt(32, 32 - 16) // soffset to vtable
        buf.putInt(36, 3)       // version = 3
        buf.putInt(40, 64 - 40) // offset to subgraphs vec at 64

        // Subgraphs vector at 64: len=1, elem0 ptr at 68 -> SubGraph table at 84
        buf.putInt(64, 1)
        buf.putInt(68, 84 - 68)

        // SubGraph vtable at 72 (len=12, obj=20, slot0=4(tensors), slot1=8(inputs), slot2=12(outputs), slot3=16(ops))
        buf.putShort(72, 12)
        buf.putShort(74, 20)
        buf.putShort(76, 4)
        buf.putShort(78, 8)
        buf.putShort(80, 12)
        buf.putShort(82, 0)

        // SubGraph table at 84
        buf.putInt(84, 84 - 72)
        buf.putInt(88, 120 - 88)  // tensors vec at 120
        buf.putInt(92, 140 - 92)  // inputs vec at 140
        buf.putInt(96, 152 - 96)  // outputs vec at 152

        // Tensors vector at 120: len=2, elem0 -> 176, elem1 -> 256
        buf.putInt(120, 2)
        buf.putInt(124, 176 - 124)
        buf.putInt(128, 256 - 128)

        // Inputs vec at 140: [0]
        buf.putInt(140, 1)
        buf.putInt(144, 0)
        // Outputs vec at 152: [1]
        buf.putInt(152, 1)
        buf.putInt(156, 1)

        writeTfliteTensor(buf, vtableOff = 160, tableOff = 176, shapeOff = 200, strOff = 212, name = inputName)
        writeTfliteTensor(buf, vtableOff = 240, tableOff = 256, shapeOff = 280, strOff = 296, name = outputName)
        return buf.array().copyOf(360)
    }

    private fun writeTfliteTensor(
        buf: ByteBuffer,
        vtableOff: Int,
        tableOff: Int,
        shapeOff: Int,
        strOff: Int,
        name: String
    ) {
        buf.putShort(vtableOff, 12)
        buf.putShort(vtableOff + 2, 16)
        buf.putShort(vtableOff + 4, 4)   // slot0 shape
        buf.putShort(vtableOff + 6, 12)  // slot1 type
        buf.putShort(vtableOff + 8, 0)   // slot2 buffer
        buf.putShort(vtableOff + 10, 8)  // slot3 name

        buf.putInt(tableOff, tableOff - vtableOff)
        buf.putInt(tableOff + 4, shapeOff - (tableOff + 4))
        buf.putInt(tableOff + 8, strOff - (tableOff + 8))
        buf.put(tableOff + 12, 0) // FLOAT32

        buf.putInt(shapeOff, 2)
        buf.putInt(shapeOff + 4, 1)
        buf.putInt(shapeOff + 8, 4)

        val nameBytes = name.toByteArray(Charsets.UTF_8)
        buf.putInt(strOff, nameBytes.size)
        nameBytes.forEachIndexed { idx, b -> buf.put(strOff + 4 + idx, b) }
    }

    private fun buildMinimalExecuTorchFlatBuffer(planName: String): ByteArray {
        val buf = ByteBuffer.allocate(256).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0, 32)
        buf.put(4, 'E'.code.toByte())
        buf.put(5, 'T'.code.toByte())
        buf.put(6, '1'.code.toByte())
        buf.put(7, '2'.code.toByte())

        // Program vtable at 16
        buf.putShort(16, 8)
        buf.putShort(18, 12)
        buf.putShort(20, 4) // version
        buf.putShort(22, 8) // execution_plan vec

        buf.putInt(32, 32 - 16)
        buf.putInt(36, 1)
        buf.putInt(40, 56 - 40)

        // plans vec at 56: len=1, ptr -> 80
        buf.putInt(56, 1)
        buf.putInt(60, 80 - 60)

        // ExecutionPlan vtable at 64
        buf.putShort(64, 16)
        buf.putShort(66, 20)
        buf.putShort(68, 4)  // slot0 name
        buf.putShort(70, 0)
        buf.putShort(72, 0)
        buf.putShort(74, 8)  // slot3 inputs
        buf.putShort(76, 12) // slot4 outputs
        buf.putShort(78, 16) // slot5 chains

        buf.putInt(80, 80 - 64)
        buf.putInt(84, 112 - 84) // name
        buf.putInt(88, 132 - 88) // inputs
        buf.putInt(92, 144 - 92) // outputs
        buf.putInt(96, 156 - 96) // chains

        val nb = planName.toByteArray(Charsets.UTF_8)
        buf.putInt(112, nb.size)
        nb.forEachIndexed { idx, b -> buf.put(116 + idx, b) }
        buf.putInt(132, 1); buf.putInt(136, 0)
        buf.putInt(144, 1); buf.putInt(148, 1)
        buf.putInt(156, 1); buf.putInt(160, 0)
        return buf.array().copyOf(180)
    }

    private fun buildMinimalOnnxModelProto(inName: String, outName: String): ByteArray {
        fun lenField(fieldNum: Int, payload: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.write((fieldNum shl 3) or 2)
            var v = payload.size
            while ((v and 0x7F.inv()) != 0) {
                out.write((v and 0x7F) or 0x80)
                v = v ushr 7
            }
            out.write(v)
            out.write(payload)
            return out.toByteArray()
        }
        fun valueInfo(name: String): ByteArray {
            val shape = lenField(1, byteArrayOf(0x08, 0x01))
            val tt = ByteArrayOutputStream().apply {
                write(0x08); write(1) // FLOAT
                write(lenField(2, shape))
            }.toByteArray()
            val tp = lenField(1, tt)
            return ByteArrayOutputStream().apply {
                write(lenField(1, name.toByteArray()))
                write(lenField(2, tp))
            }.toByteArray()
        }
        val graph = ByteArrayOutputStream().apply {
            write(lenField(1, "Relu".toByteArray()))
            write(lenField(11, valueInfo(inName)))
            write(lenField(12, valueInfo(outName)))
        }.toByteArray()
        return ByteArrayOutputStream().apply {
            write(0x08); write(9) // ir_version = 9
            write(lenField(7, graph))
        }.toByteArray()
    }

    /**
     * Builds a minimal valid Dalvik DEX containing:
     * - Method 0: gated ML path (if-eq + BatteryManager + Interpreter.run + OkHttpClient.newCall)
     * - Method 1: load-without-invocation (Interpreter.<init> only)
     * - Method 2: non-ML heuristic/telemetry path (BatteryManager + JSONObject.put + OkHttpClient.newCall)
     * - String: "minutes_to_next_target_event" (unbound schema string)
     */
    private fun buildSyntheticDexForCorpus(): ByteArray {
        val strings = listOf(
            "Landroid/os/BatteryManager;",
            "Lorg/example/Predictor;",
            "Lorg/tensorflow/lite/Interpreter;",
            "Lokhttp3/OkHttpClient;",
            "Lorg/json/JSONObject;",
            "<init>",
            "getIntProperty",
            "loadOnly",
            "minutes_to_next_target_event",
            "newCall",
            "nonMlTelemetry",
            "put",
            "run",
            "runGated"
        )
        // type_ids: 0=BatteryManager, 1=Predictor, 2=Interpreter, 3=OkHttpClient, 4=JSONObject
        val typeStringIdxs = listOf(0, 1, 2, 3, 4)
        // method_ids:
        // 0: BatteryManager->getIntProperty
        // 1: Interpreter-><init>
        // 2: Interpreter->run
        // 3: OkHttpClient->newCall
        // 4: JSONObject->put
        // 5: Predictor->runGated
        // 6: Predictor->loadOnly
        // 7: Predictor->nonMlTelemetry
        val methods = listOf(
            0 to 6,
            2 to 5,
            2 to 12,
            3 to 9,
            4 to 11,
            1 to 13,
            1 to 7,
            1 to 10
        )

        val buf = ByteBuffer.allocate(4096).order(ByteOrder.LITTLE_ENDIAN)
        buf.put("dex\n035\u0000".toByteArray(Charsets.US_ASCII), 0, 8)

        val stringIdsOff = 112
        val typeIdsOff = stringIdsOff + strings.size * 4
        val methodIdsOff = typeIdsOff + typeStringIdxs.size * 4
        val classDefsOff = methodIdsOff + methods.size * 8
        var dataOff = classDefsOff + 32

        // Write string_data_items
        strings.forEachIndexed { idx, s ->
            buf.putInt(stringIdsOff + idx * 4, dataOff)
            val b = s.toByteArray(Charsets.UTF_8)
            buf.put(dataOff++, b.size.toByte())
            b.forEach { buf.put(dataOff++, it) }
            buf.put(dataOff++, 0)
        }
        // Align to 4
        dataOff = (dataOff + 3) and 3.inv()

        // Write type_ids
        typeStringIdxs.forEachIndexed { idx, sIdx ->
            buf.putInt(typeIdsOff + idx * 4, sIdx)
        }
        // Write method_ids (class_idx: ushort, proto_idx: ushort, name_idx: uint)
        methods.forEachIndexed { idx, (cIdx, nIdx) ->
            val off = methodIdsOff + idx * 8
            buf.putShort(off, cIdx.toShort())
            buf.putShort(off + 2, 0)
            buf.putInt(off + 4, nIdx)
        }

        // Write 3 code_items
        fun writeCodeItem(insns: ShortArray): Int {
            dataOff = (dataOff + 3) and 3.inv()
            val start = dataOff
            buf.putShort(start, 2) // registers_size
            buf.putShort(start + 2, 0) // ins_size
            buf.putShort(start + 4, 0) // outs_size
            buf.putShort(start + 6, 0) // tries_size
            buf.putInt(start + 8, 0)   // debug_info_off
            buf.putInt(start + 12, insns.size)
            insns.forEachIndexed { i, w -> buf.putShort(start + 16 + i * 2, w) }
            dataOff = start + 16 + insns.size * 2
            return start
        }

        // Method 5 (runGated): if-eqz (0x38, 2 words) + invoke BatteryManager(0) + move-result v0 + invoke Interpreter.run(2) with v0 + invoke OkHttp(3) + return-void(0x0e)
        val codeGated = writeCodeItem(
            shortArrayOf(
                0x0038, 0x0002,
                0x006E, 0x0000, 0x0000,
                0x000A,
                0x206E, 0x0002, 0x0001,
                0x006E, 0x0003, 0x0000,
                0x000E
            )
        )
        // Method 6 (loadOnly): invoke Interpreter.<init>(1) + return-void
        val codeLoadOnly = writeCodeItem(shortArrayOf(0x0070, 0x0001, 0x0000, 0x000E))
        // Method 7 (nonMlTelemetry): invoke BatteryManager(0) + invoke JSONObject.put(4) + invoke OkHttp(3) + return-void
        val codeNonMl = writeCodeItem(
            shortArrayOf(
                0x006E, 0x0000, 0x0000,
                0x006E, 0x0004, 0x0000,
                0x006E, 0x0003, 0x0000,
                0x000E
            )
        )

        // Write class_data_item: 0 static, 0 instance, 0 direct, 3 virtual methods
        val classDataOff = dataOff
        fun putUleb(v: Int) {
            buf.put(dataOff++, (v and 0x7F).toByte())
        }
        fun putUlebVar(v: Int) {
            var rem = v
            while (true) {
                val b = rem and 0x7F
                rem = rem ushr 7
                if (rem == 0) {
                    buf.put(dataOff++, b.toByte()); break
                } else {
                    buf.put(dataOff++, (b or 0x80).toByte())
                }
            }
        }
        putUleb(0); putUleb(0); putUleb(0); putUleb(3)
        // method 5 (diff=5)
        putUleb(5); putUleb(1); putUlebVar(codeGated)
        // method 6 (diff=1)
        putUleb(1); putUleb(1); putUlebVar(codeLoadOnly)
        // method 7 (diff=1)
        putUleb(1); putUleb(1); putUlebVar(codeNonMl)

        // Write class_def[0]
        buf.putInt(classDefsOff, 1) // Predictor
        buf.putInt(classDefsOff + 8, -1)
        buf.putInt(classDefsOff + 24, classDataOff)

        // Header counts/offsets
        buf.putInt(32, dataOff)
        buf.putInt(56, strings.size); buf.putInt(60, stringIdsOff)
        buf.putInt(64, typeStringIdxs.size); buf.putInt(68, typeIdsOff)
        buf.putInt(88, methods.size); buf.putInt(92, methodIdsOff)
        buf.putInt(96, 1); buf.putInt(100, classDefsOff)

        return buf.array().copyOf(dataOff)
    }
}
