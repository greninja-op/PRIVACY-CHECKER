package com.privacychecker.core.inspector

import com.privacychecker.core.model.EvidenceLocator
import com.privacychecker.core.model.InternalsEvidenceStatus
import com.privacychecker.core.model.ModelContainerFormat
import com.privacychecker.core.model.TensorDescriptor
import com.privacychecker.core.model.ValidatedModelArtifact
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * Safe, bounded structural parsers for on-device ML model containers and native ELF metadata.
 * Never executes code, never calls System.load, and never uses unsafe deserialization.
 */
object ModelFormatValidators {
    const val PARSER_VERSION = "1.0.0-structural"
    const val MAX_MODEL_BYTES = 16 * 1024 * 1024
    private const val MAX_VECTOR_ITEMS = 4096
    private const val MAX_STRING_BYTES = 512
    private const val MAX_PROTO_DEPTH = 8
    private const val MAX_PROTO_FIELDS = 20_000

    private val TFLITE_TYPES = arrayOf(
        "FLOAT32", "FLOAT16", "INT32", "UINT8", "INT64", "STRING",
        "BOOL", "INT16", "COMPLEX64", "INT8", "FLOAT64", "COMPLEX128",
        "UINT64", "RESOURCE", "VARIANT", "UINT32", "UINT16", "INT4"
    )

    private val ONNX_ELEM_TYPES = mapOf(
        1 to "FLOAT", 2 to "UINT8", 3 to "INT8", 4 to "UINT16", 5 to "INT16",
        6 to "INT32", 7 to "INT64", 8 to "STRING", 9 to "BOOL", 10 to "FLOAT16",
        11 to "DOUBLE", 12 to "UINT32", 13 to "UINT64", 16 to "BFLOAT16"
    )

    fun inspectModelBytes(
        bytes: ByteArray,
        displayName: String,
        locator: EvidenceLocator
    ): ValidatedModelArtifact? {
        if (bytes.size < 8 || bytes.size > MAX_MODEL_BYTES) return null
        val sha256 = sha256Hex(bytes)

        // 1. Check LiteRT / TFLite FlatBuffer ("TFL3" at offset 4..7)
        if (bytes.size >= 12 &&
            bytes[4] == 'T'.code.toByte() &&
            bytes[5] == 'F'.code.toByte() &&
            bytes[6] == 'L'.code.toByte() &&
            bytes[7] == '3'.code.toByte()
        ) {
            parseTfliteFlatBuffer(bytes, displayName, sha256, locator)?.let { return it }
        }

        // 2. Check ExecuTorch .pte FlatBuffer ("ET12" or "ET11" or "ET10" at offset 4..7)
        if (bytes.size >= 12 &&
            bytes[4] == 'E'.code.toByte() &&
            bytes[5] == 'T'.code.toByte() &&
            bytes[6] == '1'.code.toByte() &&
            (bytes[7] in '0'.code.toByte()..'9'.code.toByte())
        ) {
            parseExecuTorchFlatBuffer(bytes, displayName, sha256, locator)?.let { return it }
        }

        // 3. Check ONNX Protobuf (for .onnx or extensionless payloads with valid ModelProto structure)
        val lower = displayName.lowercase()
        val looksOnnxOrModel = lower.endsWith(".onnx") ||
            (!lower.endsWith(".png") && !lower.endsWith(".jpg") && !lower.endsWith(".webp") &&
                !lower.endsWith(".xml") && !lower.endsWith(".json") && !lower.endsWith(".so") &&
                !lower.endsWith(".dex") && !lower.endsWith(".arsc"))
        if (looksOnnxOrModel) {
            parseOnnxProtobuf(bytes, displayName, sha256, locator)?.let { return it }
        }

        // 4. Opaque / unsupported model-like extension
        if (lower.endsWith(".tflite") || lower.endsWith(".lite") || lower.endsWith(".pte") ||
            lower.endsWith(".onnx") || lower.endsWith(".ort") || lower.endsWith(".ptl") ||
            lower.endsWith(".mlmodel") || lower.endsWith(".ncnn") || lower.endsWith(".mnn")
        ) {
            return ValidatedModelArtifact(
                id = "opaque:${sha256.take(16)}:$displayName",
                displayName = displayName,
                format = ModelContainerFormat.OPAQUE_OR_UNSUPPORTED,
                parserVersion = PARSER_VERSION,
                formatRevision = "unrecognized",
                artifactSha256 = sha256,
                sizeBytes = bytes.size.toLong(),
                locator = locator,
                subgraphCount = 0,
                operatorCount = 0,
                inputs = emptyList(),
                outputs = emptyList(),
                isSharded = isShardName(displayName),
                shardGroupKey = deriveFamilyKey(displayName).takeIf { isShardName(displayName) },
                familyGroupKey = deriveFamilyKey(displayName),
                familyGroupingReason = "Filename/shard stem similarity (unverified payload)",
                backendVariant = detectBackendVariant(displayName),
                status = InternalsEvidenceStatus.FOUND_IN_CODE,
                validationNote = "Model-like extension failed structural validation; classified as opaque/unsupported."
            )
        }
        return null
    }

    /**
     * Bounded FlatBuffer reader for LiteRT / TFLite (`TFL3`).
     * Schema summary: Model table fields: 0=version(uint32), 1=operator_codes(vec), 2=subgraphs(vec), 3=description(string), 4=buffers(vec)
     * SubGraph table fields: 0=tensors(vec), 1=inputs(vec<int>), 2=outputs(vec<int>), 3=operators(vec), 4=name(string)
     * Tensor table fields: 0=shape(vec<int>), 1=type(ubyte), 2=buffer(uint), 3=name(string)
     */
    internal fun parseTfliteFlatBuffer(
        bytes: ByteArray,
        displayName: String,
        sha256: String,
        locator: EvidenceLocator
    ): ValidatedModelArtifact? {
        val reader = BoundedFlatBufferReader(bytes)
        val rootTable = reader.rootTableOffset() ?: return null
        val version = reader.readUint32Field(rootTable, 0) ?: 3L
        val subgraphsVec = reader.readVectorOffsets(rootTable, 2) ?: return null
        if (subgraphsVec.isEmpty()) return null

        val inputs = mutableListOf<TensorDescriptor>()
        val outputs = mutableListOf<TensorDescriptor>()
        var totalOps = 0

        for (sgOff in subgraphsVec.take(16)) {
            val tensorsVec = reader.readVectorOffsets(sgOff, 0) ?: emptyList()
            val inputIndices = reader.readInt32Vector(sgOff, 1) ?: emptyList()
            val outputIndices = reader.readInt32Vector(sgOff, 2) ?: emptyList()
            val opsCount = reader.readVectorLength(sgOff, 3) ?: 0
            totalOps += opsCount

            for (idx in inputIndices.take(64)) {
                val tOff = tensorsVec.getOrNull(idx) ?: continue
                inputs += readTfliteTensor(reader, tOff, "input_$idx")
            }
            for (idx in outputIndices.take(64)) {
                val tOff = tensorsVec.getOrNull(idx) ?: continue
                outputs += readTfliteTensor(reader, tOff, "output_$idx")
            }
        }

        val description = reader.readStringField(rootTable, 3)
        return ValidatedModelArtifact(
            id = "tfl3:${sha256.take(16)}",
            displayName = displayName,
            format = ModelContainerFormat.TFLITE_LITERT,
            parserVersion = PARSER_VERSION,
            formatRevision = "TFL3 v$version",
            artifactSha256 = sha256,
            sizeBytes = bytes.size.toLong(),
            locator = locator,
            subgraphCount = subgraphsVec.size,
            operatorCount = totalOps,
            inputs = inputs,
            outputs = outputs,
            isSharded = isShardName(displayName),
            shardGroupKey = deriveFamilyKey(displayName).takeIf { isShardName(displayName) },
            familyGroupKey = deriveFamilyKey(displayName),
            familyGroupingReason = "Normalized model stem & container format",
            backendVariant = detectBackendVariant(displayName),
            status = InternalsEvidenceStatus.VALIDATED_ARTIFACT,
            validationNote = buildString {
                append("Validated TFL3 FlatBuffer")
                if (!description.isNullOrBlank()) append(" ($description)")
            }
        )
    }

    private fun readTfliteTensor(
        reader: BoundedFlatBufferReader,
        tensorOff: Int,
        fallbackName: String
    ): TensorDescriptor {
        val shape = reader.readInt32Vector(tensorOff, 0) ?: emptyList()
        val typeOrdinal = reader.readByteField(tensorOff, 1) ?: 0
        val typeName = TFLITE_TYPES.getOrElse(typeOrdinal) { "TYPE_$typeOrdinal" }
        val name = reader.readStringField(tensorOff, 3)?.takeIf { it.isNotBlank() } ?: fallbackName
        return TensorDescriptor(name = name, shape = shape, elementType = typeName)
    }

    /**
     * Bounded FlatBuffer reader for ExecuTorch `.pte` (`ET12` etc.).
     * Program table fields: 0=version(uint32), 1=execution_plan(vec<ExecutionPlan>), 2=constant_buffer, 3=backend_delegate_data
     * ExecutionPlan fields: 0=name(string), 1=container_meta_type, 2=values, 3=inputs(vec<int>), 4=outputs(vec<int>), 5=chains(vec)
     */
    internal fun parseExecuTorchFlatBuffer(
        bytes: ByteArray,
        displayName: String,
        sha256: String,
        locator: EvidenceLocator
    ): ValidatedModelArtifact? {
        val reader = BoundedFlatBufferReader(bytes)
        val rootTable = reader.rootTableOffset() ?: return null
        val version = reader.readUint32Field(rootTable, 0) ?: 0L
        val plans = reader.readVectorOffsets(rootTable, 1) ?: return null
        if (plans.isEmpty()) return null

        val inputs = mutableListOf<TensorDescriptor>()
        val outputs = mutableListOf<TensorDescriptor>()
        var opOrChainCount = 0

        for (planOff in plans.take(16)) {
            val planName = reader.readStringField(planOff, 0) ?: "forward"
            val inIds = reader.readInt32Vector(planOff, 3) ?: emptyList()
            val outIds = reader.readInt32Vector(planOff, 4) ?: emptyList()
            val chainsCount = reader.readVectorLength(planOff, 5) ?: 0
            opOrChainCount += chainsCount
            inIds.take(32).forEachIndexed { idx, valueId ->
                inputs += TensorDescriptor(
                    name = "${planName}_in_$idx (val#$valueId)",
                    shape = emptyList(),
                    elementType = "ET_VALUE"
                )
            }
            outIds.take(32).forEachIndexed { idx, valueId ->
                outputs += TensorDescriptor(
                    name = "${planName}_out_$idx (val#$valueId)",
                    shape = emptyList(),
                    elementType = "ET_VALUE"
                )
            }
        }

        val magic = String(bytes, 4, 4, Charsets.US_ASCII)
        return ValidatedModelArtifact(
            id = "pte:${sha256.take(16)}",
            displayName = displayName,
            format = ModelContainerFormat.EXECUTORCH_PTE,
            parserVersion = PARSER_VERSION,
            formatRevision = "$magic v$version",
            artifactSha256 = sha256,
            sizeBytes = bytes.size.toLong(),
            locator = locator,
            subgraphCount = plans.size,
            operatorCount = opOrChainCount,
            inputs = inputs,
            outputs = outputs,
            isSharded = isShardName(displayName),
            shardGroupKey = deriveFamilyKey(displayName).takeIf { isShardName(displayName) },
            familyGroupKey = deriveFamilyKey(displayName),
            familyGroupingReason = "Normalized model stem & ExecuTorch program header",
            backendVariant = detectBackendVariant(displayName),
            status = InternalsEvidenceStatus.VALIDATED_ARTIFACT,
            validationNote = "Validated ExecuTorch $magic FlatBuffer (${plans.size} execution plan(s))."
        )
    }

    /**
     * Bounded wire-type protobuf structural parser for ONNX `ModelProto`.
     * ModelProto fields: 1=ir_version(int64), 2=producer_name(string), 5=model_version(int64),
     * 7=graph(GraphProto), 8=opset_import(OperatorSetIdProto).
     */
    internal fun parseOnnxProtobuf(
        bytes: ByteArray,
        displayName: String,
        sha256: String,
        locator: EvidenceLocator
    ): ValidatedModelArtifact? {
        val state = ProtoParseState()
        val modelFields = parseProtoMessage(bytes, 0, bytes.size, depth = 0, state = state) ?: return null
        val irVersion = modelFields.varints[1] ?: return null
        if (irVersion !in 1L..32L) return null
        val graphSlice = modelFields.lengthDelimited[7]?.firstOrNull() ?: return null
        val graphFields = parseProtoMessage(bytes, graphSlice.first, graphSlice.second, depth = 1, state = state)
            ?: return null

        val nodeCount = graphFields.lengthDelimited[1]?.size ?: 0
        val graphName = graphFields.lengthDelimited[2]?.firstOrNull()?.let { readUtf8(bytes, it) } ?: ""
        val inputs = (graphFields.lengthDelimited[11] ?: emptyList()).take(64).mapNotNull { slice ->
            parseOnnxValueInfo(bytes, slice, state)
        }
        val outputs = (graphFields.lengthDelimited[12] ?: emptyList()).take(64).mapNotNull { slice ->
            parseOnnxValueInfo(bytes, slice, state)
        }
        if (nodeCount == 0 && inputs.isEmpty() && outputs.isEmpty()) return null

        val producer = modelFields.lengthDelimited[2]?.firstOrNull()?.let { readUtf8(bytes, it) }
        return ValidatedModelArtifact(
            id = "onnx:${sha256.take(16)}",
            displayName = displayName,
            format = ModelContainerFormat.ONNX_PROTOBUF,
            parserVersion = PARSER_VERSION,
            formatRevision = "ONNX IR v$irVersion",
            artifactSha256 = sha256,
            sizeBytes = bytes.size.toLong(),
            locator = locator,
            subgraphCount = 1,
            operatorCount = nodeCount,
            inputs = inputs,
            outputs = outputs,
            isSharded = isShardName(displayName),
            shardGroupKey = deriveFamilyKey(displayName).takeIf { isShardName(displayName) },
            familyGroupKey = deriveFamilyKey(displayName),
            familyGroupingReason = "Normalized model stem & ONNX ModelProto",
            backendVariant = detectBackendVariant(displayName),
            status = InternalsEvidenceStatus.VALIDATED_ARTIFACT,
            validationNote = buildString {
                append("Validated ONNX ModelProto")
                if (graphName.isNotBlank()) append(" [$graphName]")
                if (!producer.isNullOrBlank()) append(" producer=$producer")
            }
        )
    }

    private fun parseOnnxValueInfo(
        bytes: ByteArray,
        slice: Pair<Int, Int>,
        state: ProtoParseState
    ): TensorDescriptor? {
        val viFields = parseProtoMessage(bytes, slice.first, slice.second, depth = 2, state = state) ?: return null
        val name = viFields.lengthDelimited[1]?.firstOrNull()?.let { readUtf8(bytes, it) } ?: "tensor"
        var elemType = "UNKNOWN"
        val shape = mutableListOf<Int>()

        val typeSlice = viFields.lengthDelimited[2]?.firstOrNull()
        if (typeSlice != null) {
            val typeFields = parseProtoMessage(bytes, typeSlice.first, typeSlice.second, depth = 3, state = state)
            val tensorTypeSlice = typeFields?.lengthDelimited?.get(1)?.firstOrNull()
            if (tensorTypeSlice != null) {
                val ttFields = parseProtoMessage(bytes, tensorTypeSlice.first, tensorTypeSlice.second, depth = 4, state = state)
                val elemCode = ttFields?.varints?.get(1)?.toInt()
                if (elemCode != null) elemType = ONNX_ELEM_TYPES[elemCode] ?: "ONNX_$elemCode"
                val shapeSlice = ttFields?.lengthDelimited?.get(2)?.firstOrNull()
                if (shapeSlice != null) {
                    val shapeFields = parseProtoMessage(bytes, shapeSlice.first, shapeSlice.second, depth = 5, state = state)
                    for (dimSlice in (shapeFields?.lengthDelimited?.get(1) ?: emptyList()).take(16)) {
                        val dimFields = parseProtoMessage(bytes, dimSlice.first, dimSlice.second, depth = 6, state = state)
                        val dimVal = dimFields?.varints?.get(1)?.toInt() ?: -1
                        shape += dimVal
                    }
                }
            }
        }
        return TensorDescriptor(name = name, shape = shape, elementType = elemType)
    }

    /**
     * Reads ELF header & ASCII symbol fragments from native `.so` files without loading or executing them.
     */
    fun inspectElfNativeLibrarySymbols(bytes: ByteArray): List<String> {
        if (bytes.size < 64) return emptyList()
        if (bytes[0] != 0x7F.toByte() || bytes[1] != 'E'.code.toByte() ||
            bytes[2] != 'L'.code.toByte() || bytes[3] != 'F'.code.toByte()
        ) {
            return emptyList()
        }
        val knownNeedles = listOf(
            "TfLiteInterpreterCreate",
            "TFLite",
            "executorch",
            "OrtGetApiBase",
            "onnxruntime",
            "torch::jit",
            "ncnn::Net",
            "MNN::Interpreter",
            "xnnpack",
            "libQnnHtp"
        )
        val ascii = String(bytes, 0, minOf(bytes.size, 2 * 1024 * 1024), Charsets.ISO_8859_1)
        return knownNeedles.filter { ascii.contains(it, ignoreCase = false) }
    }

    fun isShardName(name: String): Boolean {
        val lower = name.lowercase()
        return lower.contains("shard") || Regex("""part[-_]?\d+""").containsMatchIn(lower)
    }

    fun detectBackendVariant(name: String): String? {
        val lower = name.lowercase()
        return when {
            lower.contains("xnnpack") -> "XNNPACK"
            lower.contains("nnapi") -> "NNAPI"
            lower.contains("qnn") || lower.contains("hexagon") || lower.contains("dsp") -> "QNN/DSP"
            lower.contains("gpu") || lower.contains("vulkan") || lower.contains("opencl") -> "GPU"
            lower.contains("cpu") -> "CPU"
            else -> null
        }
    }

    fun deriveFamilyKey(name: String): String {
        val base = name.substringAfterLast('/').substringBeforeLast('.')
        return base.lowercase()
            .replace(Regex("""[-_](cpu|gpu|nnapi|xnnpack|qnn|dsp|vulkan|fp16|int8|quant|v\d+)"""), "")
            .replace(Regex("""[-_]?(shard|part)[-_]?\d+"""), "")
            .trim('-', '_')
            .ifBlank { base.lowercase() }
    }

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun readUtf8(bytes: ByteArray, slice: Pair<Int, Int>): String {
        val len = minOf(slice.second - slice.first, MAX_STRING_BYTES)
        if (len <= 0) return ""
        return String(bytes, slice.first, len, Charsets.UTF_8)
    }

    private class ProtoParseState(var fieldCount: Int = 0)
    private class ProtoMessage(
        val varints: MutableMap<Int, Long> = HashMap(),
        val lengthDelimited: MutableMap<Int, MutableList<Pair<Int, Int>>> = HashMap()
    )

    private fun parseProtoMessage(
        bytes: ByteArray,
        start: Int,
        end: Int,
        depth: Int,
        state: ProtoParseState
    ): ProtoMessage? {
        if (depth > MAX_PROTO_DEPTH || start < 0 || end > bytes.size || start >= end) return null
        val msg = ProtoMessage()
        var pos = start
        while (pos < end) {
            if (++state.fieldCount > MAX_PROTO_FIELDS) return null
            val tagPair = readVarint(bytes, pos, end) ?: return null
            val tag = tagPair.first
            pos = tagPair.second
            val fieldNum = (tag ushr 3).toInt()
            val wireType = (tag and 0x07).toInt()
            if (fieldNum <= 0) return null

            when (wireType) {
                0 -> {
                    val v = readVarint(bytes, pos, end) ?: return null
                    msg.varints.putIfAbsent(fieldNum, v.first)
                    pos = v.second
                }
                1 -> {
                    if (pos + 8 > end) return null
                    pos += 8
                }
                2 -> {
                    val lenPair = readVarint(bytes, pos, end) ?: return null
                    val len = lenPair.first
                    pos = lenPair.second
                    if (len < 0 || pos + len > end) return null
                    val list = msg.lengthDelimited.getOrPut(fieldNum) { ArrayList(2) }
                    if (list.size < MAX_VECTOR_ITEMS) {
                        list += (pos to (pos + len.toInt()))
                    }
                    pos += len.toInt()
                }
                5 -> {
                    if (pos + 4 > end) return null
                    pos += 4
                }
                else -> return null
            }
        }
        return msg
    }

    private fun readVarint(bytes: ByteArray, start: Int, end: Int): Pair<Long, Int>? {
        var result = 0L
        var shift = 0
        var pos = start
        while (pos < end && shift <= 63) {
            val b = bytes[pos++].toInt() and 0xFF
            result = result or ((b.toLong() and 0x7FL) shl shift)
            if ((b and 0x80) == 0) return result to pos
            shift += 7
        }
        return null
    }

    private class BoundedFlatBufferReader(private val bytes: ByteArray) {
        private val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        fun rootTableOffset(): Int? {
            if (bytes.size < 16) return null
            val off = buf.getInt(0)
            return if (off in 8 until bytes.size - 4) off else null
        }

        private fun fieldOffset(tableOff: Int, vtableSlot: Int): Int? {
            if (tableOff < 4 || tableOff + 4 > bytes.size) return null
            val vtableRel = buf.getInt(tableOff)
            val vtableOff = tableOff - vtableRel
            if (vtableOff < 0 || vtableOff + 4 > bytes.size) return null
            val vtableLen = buf.getShort(vtableOff).toInt() and 0xFFFF
            val slotByteOff = 4 + vtableSlot * 2
            if (slotByteOff + 2 > vtableLen || vtableOff + slotByteOff + 2 > bytes.size) return null
            val fieldRel = buf.getShort(vtableOff + slotByteOff).toInt() and 0xFFFF
            if (fieldRel == 0) return null
            val abs = tableOff + fieldRel
            return if (abs in 0 until bytes.size) abs else null
        }

        fun readUint32Field(tableOff: Int, slot: Int): Long? {
            val off = fieldOffset(tableOff, slot) ?: return null
            if (off + 4 > bytes.size) return null
            return buf.getInt(off).toLong() and 0xFFFFFFFFL
        }

        fun readByteField(tableOff: Int, slot: Int): Int? {
            val off = fieldOffset(tableOff, slot) ?: return null
            if (off + 1 > bytes.size) return null
            return bytes[off].toInt() and 0xFF
        }

        fun readStringField(tableOff: Int, slot: Int): String? {
            val off = fieldOffset(tableOff, slot) ?: return null
            if (off + 4 > bytes.size) return null
            val strStart = off + buf.getInt(off)
            if (strStart < 0 || strStart + 4 > bytes.size) return null
            val len = buf.getInt(strStart)
            if (len < 0 || len > MAX_STRING_BYTES || strStart + 4 + len > bytes.size) return null
            return String(bytes, strStart + 4, len, Charsets.UTF_8)
        }

        fun readVectorLength(tableOff: Int, slot: Int): Int? {
            val off = fieldOffset(tableOff, slot) ?: return null
            if (off + 4 > bytes.size) return null
            val vecOff = off + buf.getInt(off)
            if (vecOff < 0 || vecOff + 4 > bytes.size) return null
            val len = buf.getInt(vecOff)
            return if (len in 0..MAX_VECTOR_ITEMS) len else null
        }

        fun readVectorOffsets(tableOff: Int, slot: Int): List<Int>? {
            val off = fieldOffset(tableOff, slot) ?: return null
            if (off + 4 > bytes.size) return null
            val vecOff = off + buf.getInt(off)
            if (vecOff < 0 || vecOff + 4 > bytes.size) return null
            val len = buf.getInt(vecOff)
            if (len < 0 || len > MAX_VECTOR_ITEMS) return null
            if (vecOff + 4L + len.toLong() * 4L > bytes.size) return null
            return (0 until len).mapNotNull { i ->
                val elemPtr = vecOff + 4 + i * 4
                val target = elemPtr + buf.getInt(elemPtr)
                if (target in 0 until bytes.size) target else null
            }
        }

        fun readInt32Vector(tableOff: Int, slot: Int): List<Int>? {
            val off = fieldOffset(tableOff, slot) ?: return null
            if (off + 4 > bytes.size) return null
            val vecOff = off + buf.getInt(off)
            if (vecOff < 0 || vecOff + 4 > bytes.size) return null
            val len = buf.getInt(vecOff)
            if (len < 0 || len > MAX_VECTOR_ITEMS) return null
            if (vecOff + 4L + len.toLong() * 4L > bytes.size) return null
            return (0 until len).map { i -> buf.getInt(vecOff + 4 + i * 4) }
        }
    }
}
