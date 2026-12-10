package com.privacychecker.core.inspector

import com.privacychecker.core.model.CandidateArtifact
import com.privacychecker.core.model.EvidenceLocator
import com.privacychecker.core.model.InternalsEvidenceStatus
import com.privacychecker.core.model.InternalsPurpose
import com.privacychecker.core.model.SignalSourceCategory
import com.privacychecker.core.model.StaticDataflowEdge
import com.privacychecker.core.model.StaticEdgeConfidence
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class DexAnalysisResult(
    val candidates: List<CandidateArtifact>,
    val staticEdges: List<StaticDataflowEdge>,
    val truncatedByBudget: Boolean,
    val truncationReason: String? = null
)

/**
 * Bounded Dalvik DEX bytecode & cross-reference analyzer.
 * Parses string_ids, type_ids, method_ids, field_ids, and class_data code_items
 * without executing or loading any untrusted code.
 */
object BoundedDexAnalyzer {
    private const val MAX_STRING_IDS = 500_000
    private const val MAX_TYPE_IDS = 120_000
    private const val MAX_FIELD_IDS = 200_000
    private const val MAX_METHOD_IDS = 250_000
    private const val MAX_CLASS_DEFS = 40_000
    private const val MAX_METHODS_ANALYZED = 20_000
    private const val MAX_INSNS_PER_METHOD = 4096
    private const val MAX_CANDIDATES = 250
    private const val MAX_EDGES = 150

    private val SIGNAL_APIS = listOf(
        "Landroid/os/BatteryManager;" to SignalSourceCategory.ANDROID_DEVICE_STATE,
        "Landroid/app/usage/UsageStatsManager;" to SignalSourceCategory.ANDROID_DEVICE_STATE,
        "Landroid/net/ConnectivityManager;" to SignalSourceCategory.ANDROID_DEVICE_STATE,
        "Landroid/location/LocationManager;" to SignalSourceCategory.SENSORS_AND_LOCATION,
        "Landroid/hardware/SensorManager;" to SignalSourceCategory.SENSORS_AND_LOCATION,
        "Landroid/provider/MediaStore" to SignalSourceCategory.USER_MEDIA_AND_CONTENT,
        "Landroid/content/SharedPreferences;" to SignalSourceCategory.APP_GENERATED_EVENT
    )

    private val ML_LOAD_SYMBOLS = listOf(
        "Lorg/tensorflow/lite/Interpreter;" to "<init>",
        "Lcom/google/ai/edge/litert/" to "create",
        "Lorg/pytorch/executorch/Module;" to "load",
        "Lorg/pytorch/Module;" to "load",
        "Lai/onnxruntime/OrtSession;" to "createSession",
        "Lai/onnxruntime/OrtEnvironment;" to "createSession"
    )

    private val ML_EXEC_SYMBOLS = listOf(
        "Lorg/tensorflow/lite/Interpreter;" to "run",
        "Lorg/tensorflow/lite/Interpreter;" to "runForMultipleInputsOutputs",
        "Lcom/google/ai/edge/litert/" to "run",
        "Lorg/pytorch/executorch/Module;" to "forward",
        "Lorg/pytorch/executorch/Module;" to "execute",
        "Lorg/pytorch/Module;" to "forward",
        "Lai/onnxruntime/OrtSession;" to "run"
    )

    private val NETWORK_SYMBOLS = listOf(
        "Lokhttp3/OkHttpClient;" to "newCall",
        "Ljava/net/HttpURLConnection;" to "getOutputStream",
        "Ljava/net/URL;" to "openConnection",
        "Lorg/chromium/net/CronetEngine;" to "newUrlRequestBuilder",
        "Ljava/net/Socket;" to "getOutputStream"
    )

    private val SERIALIZER_SYMBOLS = listOf(
        "Lorg/json/JSONObject;" to "put",
        "Lorg/json/JSONObject;" to "toString",
        "Lkotlinx/serialization/" to "encodeToString",
        "Lcom/google/gson/Gson;" to "toJson"
    )

    private val PERSISTENCE_SYMBOLS = listOf(
        "Landroid/content/SharedPreferences\$Editor;" to "put",
        "Landroid/database/sqlite/SQLiteDatabase;" to "insert",
        "Landroidx/room/" to "insert"
    )

    fun analyzeDex(
        dexBytes: ByteArray,
        apkDigestSha256: String,
        splitName: String?,
        zipEntryPath: String
    ): DexAnalysisResult {
        if (dexBytes.size < 112 ||
            dexBytes[0] != 'd'.code.toByte() ||
            dexBytes[1] != 'e'.code.toByte() ||
            dexBytes[2] != 'x'.code.toByte() ||
            dexBytes[3] != '\n'.code.toByte()
        ) {
            return DexAnalysisResult(emptyList(), emptyList(), truncatedByBudget = false)
        }

        val buf = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
        val fileSize = buf.getInt(32)
        val limit = minOf(dexBytes.size, if (fileSize > 0) fileSize else dexBytes.size)
        if (limit < 112) return DexAnalysisResult(emptyList(), emptyList(), false)

        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64)
        val typeIdsOff = buf.getInt(68)
        val fieldIdsSize = buf.getInt(80)
        val fieldIdsOff = buf.getInt(84)
        val methodIdsSize = buf.getInt(88)
        val methodIdsOff = buf.getInt(92)
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)

        if (stringIdsSize !in 1..MAX_STRING_IDS ||
            typeIdsSize !in 0..MAX_TYPE_IDS ||
            fieldIdsSize !in 0..MAX_FIELD_IDS ||
            methodIdsSize !in 0..MAX_METHOD_IDS ||
            classDefsSize !in 0..MAX_CLASS_DEFS
        ) {
            return DexAnalysisResult(
                emptyList(),
                emptyList(),
                truncatedByBudget = true,
                truncationReason = "DEX header table sizes exceeded analyzer safety bounds."
            )
        }

        val strings = LazyDexStrings(dexBytes, buf, limit, stringIdsSize, stringIdsOff)
        val candidates = ArrayList<CandidateArtifact>()
        val seenCandidateKeys = HashSet<String>()

        fun addCandidate(
            kind: String,
            name: String,
            detail: String,
            dexDescriptor: String? = null,
            methodOffset: Int? = null
        ) {
            if (candidates.size >= MAX_CANDIDATES) return
            val key = "$kind|$name|$dexDescriptor"
            if (!seenCandidateKeys.add(key)) return
            candidates += CandidateArtifact(
                id = "cand:${apkDigestSha256.take(8)}:${candidates.size}",
                candidateKind = kind,
                name = name,
                locator = EvidenceLocator(
                    apkDigestSha256 = apkDigestSha256,
                    splitName = splitName,
                    zipEntryPath = zipEntryPath,
                    dexDescriptor = dexDescriptor,
                    methodOffset = methodOffset
                ),
                matchedDetail = detail,
                purpose = InternalsPurpose.UNKNOWN,
                status = InternalsEvidenceStatus.FOUND_IN_CODE
            )
        }

        // Tier 1: Bounded scan of string_ids for loader descriptors, schemas, download descriptors
        val maxStringScan = minOf(stringIdsSize, 150_000)
        for (i in 0 until maxStringScan) {
            val s = strings[i] ?: continue
            val lower = s.lowercase()
            when {
                s.startsWith("Lorg/tensorflow/lite/") ||
                    s.startsWith("Lcom/google/ai/edge/litert/") ||
                    s.startsWith("Lorg/pytorch/executorch/") ||
                    s.startsWith("Lai/onnxruntime/") ||
                    s.startsWith("Lcom/google/mlkit/") -> {
                    addCandidate("ML runtime descriptor", s.substringBefore(';'), "Runtime class reference in DEX", dexDescriptor = s)
                }
                lower.endsWith(".tflite") || lower.endsWith(".pte") || lower.endsWith(".onnx") -> {
                    addCandidate("Model asset path string", s, "Referenced model filename string in DEX")
                }
                (lower.contains("model_url") || lower.contains("download_model") || lower.contains("firebase_ml") || lower.contains("remote_model")) && s.length <= 160 -> {
                    addCandidate("Model download / config descriptor", s, "Remote model download or config key string")
                }
                (lower.contains("minutes_to_next") || lower.contains("training_label") || lower.contains("feature_schema")) && s.length <= 160 -> {
                    addCandidate("Feature / label schema string", s, "Named schema or label string (binding not assumed from string alone)")
                }
            }
            if (candidates.size >= MAX_CANDIDATES) break
        }

        // Tier 3: Bounded cross-reference walk over class_defs & method code_items
        val edges = ArrayList<StaticDataflowEdge>()
        var methodsAnalyzed = 0
        var truncated = maxStringScan < stringIdsSize

        if (classDefsOff in 112 until limit &&
            classDefsOff.toLong() + classDefsSize.toLong() * 32L <= limit
        ) {
            for (cIdx in 0 until classDefsSize) {
                val cdOff = classDefsOff + cIdx * 32
                val classTypeIdx = buf.getInt(cdOff)
                val superTypeIdx = buf.getInt(cdOff + 8)
                val classDataOff = buf.getInt(cdOff + 24)
                if (classDataOff <= 0 || classDataOff >= limit) continue

                val className = readTypeDescriptor(strings, buf, limit, typeIdsSize, typeIdsOff, classTypeIdx) ?: continue
                val superName = readTypeDescriptor(strings, buf, limit, typeIdsSize, typeIdsOff, superTypeIdx)
                val triggerHook = inferTriggerHook(superName, className)

                val parsedClassData = parseClassData(dexBytes, classDataOff, limit) ?: continue
                for (method in parsedClassData.methods) {
                    if (++methodsAnalyzed > MAX_METHODS_ANALYZED) {
                        truncated = true
                        break
                    }
                    if (method.codeOff <= 0 || method.codeOff + 16 > limit) continue
                    val methodSig = readMethodSignature(
                        strings, buf, limit, typeIdsSize, typeIdsOff, methodIdsSize, methodIdsOff, method.methodIdx
                    ) ?: continue

                    val insns = analyzeCodeItem(
                        dexBytes, buf, limit, method.codeOff,
                        strings, typeIdsSize, typeIdsOff, methodIdsSize, methodIdsOff
                    )

                    // Record candidate loader/exec hooks with exact methodOffset
                    if (insns.mlLoads.isNotEmpty() && insns.mlExecs.isEmpty()) {
                        addCandidate(
                            "ML load without invocation in method",
                            insns.mlLoads.first(),
                            "Loads model runtime in ${methodSig.className}->${methodSig.methodName} without execution call in same method",
                            dexDescriptor = "${methodSig.className}->${methodSig.methodName}",
                            methodOffset = method.codeOff
                        )
                    }

                    // Build Tier 3 edges when signal source or ML execution or network/serializer chain is observed
                    val hasSignal = insns.signals.isNotEmpty()
                    val hasMlExec = insns.mlExecs.isNotEmpty()
                    val hasNet = insns.networkCalls.isNotEmpty()
                    val hasSer = insns.serializers.isNotEmpty()
                    val hasPersist = insns.persistenceCalls.isNotEmpty()

                    if ((hasSignal && (hasMlExec || hasNet || hasSer || hasPersist)) ||
                        (hasMlExec && (hasNet || hasSer || hasPersist || insns.mlLoads.isNotEmpty() || triggerHook != null))
                    ) {
                        if (edges.size >= MAX_EDGES) {
                            truncated = true
                            break
                        }
                        val firstSignal = insns.signals.firstOrNull()
                        val sourceCategory = firstSignal?.second ?: SignalSourceCategory.UNKNOWN
                        val sourceSymbol = firstSignal?.first ?: "Unresolved input source"
                        val targetComponent = insns.mlExecs.firstOrNull()
                            ?: insns.serializers.firstOrNull()
                            ?: insns.networkCalls.firstOrNull()
                            ?: insns.persistenceCalls.firstOrNull()
                            ?: "Unknown target"
                        val isNonMl = !hasMlExec && insns.mlLoads.isEmpty()
                        val confidence = when {
                            insns.hasProvenDefUse && insns.hasConditionalBranch -> StaticEdgeConfidence.CONDITIONAL
                            insns.hasProvenDefUse -> StaticEdgeConfidence.DIRECT
                            else -> StaticEdgeConfidence.UNRESOLVED
                        }
                        val unresolvedBoundary = when {
                            !insns.hasProvenDefUse -> "Co-occurrence in same method without proven register def-use binding"
                            insns.networkCalls.isNotEmpty() -> "Payload fields over TLS/socket remain opaque without runtime receipt"
                            else -> null
                        }
                        edges += StaticDataflowEdge(
                            id = "edge:${apkDigestSha256.take(8)}:${edges.size}",
                            sourceCategory = sourceCategory,
                            sourceSymbol = sourceSymbol,
                            transformOrBuilder = "${methodSig.className}->${methodSig.methodName}",
                            targetComponent = targetComponent,
                            localConsumer = null,
                            persistenceTarget = insns.persistenceCalls.firstOrNull(),
                            serializerOrTransport = insns.networkCalls.firstOrNull() ?: insns.serializers.firstOrNull(),
                            triggerHook = triggerHook,
                            confidence = confidence,
                            isNonMlHeuristicOrTelemetry = isNonMl,
                            isInferredRelationship = !insns.hasProvenDefUse,
                            unresolvedBoundary = unresolvedBoundary,
                            locator = EvidenceLocator(
                                apkDigestSha256 = apkDigestSha256,
                                splitName = splitName,
                                zipEntryPath = zipEntryPath,
                                dexDescriptor = "${methodSig.className}->${methodSig.methodName}",
                                methodOffset = method.codeOff
                            ),
                            purpose = InternalsPurpose.UNKNOWN,
                            status = if (insns.hasProvenDefUse) {
                                InternalsEvidenceStatus.STATED_STATIC_PATH
                            } else {
                                InternalsEvidenceStatus.FOUND_IN_CODE
                            },
                            summary = buildString {
                                if (!insns.hasProvenDefUse) append("Inferred co-occurrence: ")
                                else append(if (isNonMl) "Non-ML path: " else "ML path: ")
                                append(sourceSymbol)
                                append(" -> ")
                                append(methodSig.methodName)
                                append(" -> ")
                                append(targetComponent)
                                if (insns.hasConditionalBranch) append(" [gated]")
                            }
                        )
                    }
                }
                if (truncated) break
            }
        }

        return DexAnalysisResult(
            candidates = candidates,
            staticEdges = edges,
            truncatedByBudget = truncated,
            truncationReason = if (truncated) "Reached bounded DEX analyzer method/string cap ($MAX_METHODS_ANALYZED methods)." else null
        )
    }

    private fun inferTriggerHook(superName: String?, className: String): String? {
        val target = superName ?: className
        return when {
            target.contains("Worker;") || target.contains("ListenableWorker;") -> "WorkManager worker"
            target.contains("JobService;") -> "JobScheduler service"
            target.contains("BroadcastReceiver;") -> "BroadcastReceiver trigger"
            target.contains("Activity;") -> "Activity lifecycle"
            target.contains("Application;") -> "Application launch"
            target.contains("Service;") -> "Android Service"
            else -> null
        }
    }

    private data class MethodRef(val methodIdx: Int, val codeOff: Int)
    private data class ClassDataParsed(val methods: List<MethodRef>)
    private data class MethodSig(val className: String, val methodName: String)
    private data class MethodCodeInsights(
        val signals: List<Pair<String, SignalSourceCategory>>,
        val mlLoads: List<String>,
        val mlExecs: List<String>,
        val networkCalls: List<String>,
        val serializers: List<String>,
        val persistenceCalls: List<String>,
        val constStrings: List<String>,
        val hasConditionalBranch: Boolean,
        val hasProvenDefUse: Boolean
    )

    private fun analyzeCodeItem(
        bytes: ByteArray,
        buf: ByteBuffer,
        limit: Int,
        codeOff: Int,
        strings: LazyDexStrings,
        typeIdsSize: Int,
        typeIdsOff: Int,
        methodIdsSize: Int,
        methodIdsOff: Int
    ): MethodCodeInsights {
        val insnsSizeWords = buf.getInt(codeOff + 12)
        val insnsStart = codeOff + 16
        val safeWords = minOf(insnsSizeWords, MAX_INSNS_PER_METHOD)
        if (safeWords <= 0 || insnsStart.toLong() + safeWords.toLong() * 2L > limit) {
            return MethodCodeInsights(emptyList(), emptyList(), emptyList(), emptyList(), emptyList(), emptyList(), emptyList(), false, false)
        }

        val signals = ArrayList<Pair<String, SignalSourceCategory>>(2)
        val mlLoads = ArrayList<String>(2)
        val mlExecs = ArrayList<String>(2)
        val netCalls = ArrayList<String>(2)
        val serializers = ArrayList<String>(2)
        val persistence = ArrayList<String>(2)
        val constStrings = ArrayList<String>(4)
        var hasBranch = false
        var hasProvenDefUse = false
        var lastInvokeWasSignal = false
        val taintedRegs = HashSet<Int>(8)

        var wordIdx = 0
        while (wordIdx < safeWords) {
            val unit = buf.getShort(insnsStart + wordIdx * 2).toInt() and 0xFFFF
            val opcode = unit and 0xFF
            val width = dalvikOpcodeWidthWords(opcode, bytes, insnsStart + wordIdx * 2, limit)
            if (width <= 0 || wordIdx + width > safeWords) break

            when (opcode) {
                0x01, 0x04, 0x07 -> { // move vA, vB
                    val dst = (unit ushr 8) and 0x0F
                    val src = (unit ushr 12) and 0x0F
                    if (taintedRegs.contains(src)) taintedRegs.add(dst) else taintedRegs.remove(dst)
                    lastInvokeWasSignal = false
                }
                0x0A, 0x0B, 0x0C -> { // move-result* vAA
                    val dst = (unit ushr 8) and 0xFF
                    if (lastInvokeWasSignal) taintedRegs.add(dst) else taintedRegs.remove(dst)
                    lastInvokeWasSignal = false
                }
                0x1A -> { // const-string vAA, string@BBBB
                    val dst = (unit ushr 8) and 0xFF
                    taintedRegs.remove(dst)
                    val strIdx = buf.getShort(insnsStart + (wordIdx + 1) * 2).toInt() and 0xFFFF
                    strings[strIdx]?.let { if (constStrings.size < 8) constStrings += it }
                    lastInvokeWasSignal = false
                }
                0x1B -> { // const-string/jumbo vAA, string@BBBBBBBB
                    val dst = (unit ushr 8) and 0xFF
                    taintedRegs.remove(dst)
                    if (wordIdx + 2 < safeWords) {
                        val strIdx = buf.getInt(insnsStart + (wordIdx + 1) * 2)
                        strings[strIdx]?.let { if (constStrings.size < 8) constStrings += it }
                    }
                    lastInvokeWasSignal = false
                }
                in 0x32..0x3D -> { // if-eq..if-lez
                    hasBranch = true
                    lastInvokeWasSignal = false
                }
                in 0x6E..0x72, in 0x74..0x78 -> { // invoke-* and invoke-*/range
                    val mIdx = buf.getShort(insnsStart + (wordIdx + 1) * 2).toInt() and 0xFFFF
                    val argRegs = extractInvokeArgRegs(opcode, unit, buf, insnsStart + (wordIdx + 2) * 2)
                    val sig = readMethodSignature(strings, buf, limit, typeIdsSize, typeIdsOff, methodIdsSize, methodIdsOff, mIdx)
                    lastInvokeWasSignal = false
                    if (sig != null) {
                        val full = "${sig.className}->${sig.methodName}"
                        val sigMatch = SIGNAL_APIS.firstOrNull { sig.className.startsWith(it.first) }
                        if (sigMatch != null) {
                            signals += full to sigMatch.second
                            lastInvokeWasSignal = true
                        }
                        if (ML_LOAD_SYMBOLS.any { sig.className.startsWith(it.first) && sig.methodName.startsWith(it.second) }) {
                            mlLoads += full
                        }
                        val isMlExec = ML_EXEC_SYMBOLS.any { sig.className.startsWith(it.first) && sig.methodName == it.second }
                        val isNet = NETWORK_SYMBOLS.any { sig.className.startsWith(it.first) && sig.methodName == it.second }
                        val isSer = SERIALIZER_SYMBOLS.any { sig.className.startsWith(it.first) && sig.methodName.startsWith(it.second) }
                        val isPers = PERSISTENCE_SYMBOLS.any { sig.className.startsWith(it.first) && sig.methodName.startsWith(it.second) }
                        if (isMlExec) mlExecs += full
                        if (isNet) netCalls += full
                        if (isSer) serializers += full
                        if (isPers) persistence += full
                        if ((isMlExec || isNet || isSer || isPers) && argRegs.any { taintedRegs.contains(it) }) {
                            hasProvenDefUse = true
                        }
                        if (isSer && argRegs.isNotEmpty() && argRegs.any { taintedRegs.contains(it) }) {
                            // Serializer output propagates taint to receiver object (argRegs[0])
                            taintedRegs.add(argRegs[0])
                        }
                    }
                }
                else -> {
                    lastInvokeWasSignal = false
                }
            }
            wordIdx += width
        }

        return MethodCodeInsights(signals, mlLoads, mlExecs, netCalls, serializers, persistence, constStrings, hasBranch, hasProvenDefUse)
    }

    private fun extractInvokeArgRegs(opcode: Int, unit: Int, buf: ByteBuffer, word2Off: Int): List<Int> {
        if (word2Off + 2 > buf.limit()) return emptyList()
        val word2 = buf.getShort(word2Off).toInt() and 0xFFFF
        return if (opcode in 0x74..0x78) {
            val count = (unit ushr 8) and 0xFF
            if (count <= 0 || count > 32) emptyList() else (word2 until (word2 + count)).toList()
        } else {
            val count = (unit ushr 12) and 0x0F
            val vA = (unit ushr 8) and 0x0F
            val vC = word2 and 0x0F
            val vD = (word2 ushr 4) and 0x0F
            val vE = (word2 ushr 8) and 0x0F
            val vF = (word2 ushr 12) and 0x0F
            listOf(vC, vD, vE, vF, vA).take(count.coerceAtMost(5))
        }
    }

    private fun dalvikOpcodeWidthWords(opcode: Int, bytes: ByteArray, off: Int, limit: Int): Int {
        // Handle nop payloads (packed-switch 0x0100, sparse-switch 0x0200, fill-array-data 0x0300)
        if (opcode == 0x00 && off + 2 <= limit) {
            val high = bytes[off + 1].toInt() and 0xFF
            if (high == 0x01 && off + 4 <= limit) {
                val size = (bytes[off + 2].toInt() and 0xFF) or ((bytes[off + 3].toInt() and 0xFF) shl 8)
                return 4 + size * 2
            }
            if (high == 0x02 && off + 4 <= limit) {
                val size = (bytes[off + 2].toInt() and 0xFF) or ((bytes[off + 3].toInt() and 0xFF) shl 8)
                return 2 + size * 4
            }
            if (high == 0x03 && off + 8 <= limit) {
                val elemWidth = (bytes[off + 2].toInt() and 0xFF) or ((bytes[off + 3].toInt() and 0xFF) shl 8)
                val size = (bytes[off + 4].toInt() and 0xFF) or
                    ((bytes[off + 5].toInt() and 0xFF) shl 8) or
                    ((bytes[off + 6].toInt() and 0xFF) shl 16) or
                    ((bytes[off + 7].toInt() and 0xFF) shl 24)
                return 4 + (size * elemWidth + 1) / 2
            }
        }
        return when (opcode) {
            0x00, 0x01, 0x04, 0x07, in 0x0A..0x12, in 0x1D..0x1E, 0x21, 0x27, 0x28, in 0x3E..0x43, in 0x7B..0x8F, in 0xB0..0xCF -> 1
            0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20, 0x22, 0x23, 0x29, in 0x2D..0x3D, in 0x44..0x6D, in 0x90..0xAF, in 0xD0..0xE2 -> 2
            0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, in 0x24..0x26, in 0x2A..0x2C, in 0x6E..0x72, in 0x74..0x78, 0xFA, 0xFB, 0xFC, 0xFD -> 3
            0x18 -> 5
            0xFE, 0xFF -> 2
            else -> 1
        }
    }

    private fun parseClassData(bytes: ByteArray, offset: Int, limit: Int): ClassDataParsed? {
        var pos = offset
        val staticFields = readUleb128(bytes, pos, limit) ?: return null; pos = staticFields.second
        val instanceFields = readUleb128(bytes, pos, limit) ?: return null; pos = instanceFields.second
        val directMethods = readUleb128(bytes, pos, limit) ?: return null; pos = directMethods.second
        val virtualMethods = readUleb128(bytes, pos, limit) ?: return null; pos = virtualMethods.second

        repeat(staticFields.first + instanceFields.first) {
            val f = readUleb128(bytes, pos, limit) ?: return null; pos = f.second
            val a = readUleb128(bytes, pos, limit) ?: return null; pos = a.second
        }

        val methods = ArrayList<MethodRef>(minOf(directMethods.first + virtualMethods.first, 512))
        for (count in listOf(directMethods.first, virtualMethods.first)) {
            var runningIdx = 0
            repeat(minOf(count, 512)) {
                val idxDiff = readUleb128(bytes, pos, limit) ?: return null; pos = idxDiff.second
                val acc = readUleb128(bytes, pos, limit) ?: return null; pos = acc.second
                val codeOff = readUleb128(bytes, pos, limit) ?: return null; pos = codeOff.second
                runningIdx += idxDiff.first
                if (codeOff.first > 0) {
                    methods += MethodRef(runningIdx, codeOff.first)
                }
            }
        }
        return ClassDataParsed(methods)
    }

    private fun readUleb128(bytes: ByteArray, start: Int, limit: Int): Pair<Int, Int>? {
        var result = 0
        var shift = 0
        var pos = start
        while (pos < limit && shift <= 28) {
            val b = bytes[pos++].toInt() and 0xFF
            result = result or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0) return result to pos
            shift += 7
        }
        return null
    }

    private fun readTypeDescriptor(
        strings: LazyDexStrings,
        buf: ByteBuffer,
        limit: Int,
        typeIdsSize: Int,
        typeIdsOff: Int,
        typeIdx: Int
    ): String? {
        if (typeIdx !in 0 until typeIdsSize) return null
        val off = typeIdsOff + typeIdx * 4
        if (off < 0 || off + 4 > limit) return null
        val strIdx = buf.getInt(off)
        return strings[strIdx]
    }

    private fun readMethodSignature(
        strings: LazyDexStrings,
        buf: ByteBuffer,
        limit: Int,
        typeIdsSize: Int,
        typeIdsOff: Int,
        methodIdsSize: Int,
        methodIdsOff: Int,
        methodIdx: Int
    ): MethodSig? {
        if (methodIdx !in 0 until methodIdsSize) return null
        val off = methodIdsOff + methodIdx * 8
        if (off < 0 || off + 8 > limit) return null
        val classIdx = buf.getShort(off).toInt() and 0xFFFF
        val nameIdx = buf.getInt(off + 4)
        val className = readTypeDescriptor(strings, buf, limit, typeIdsSize, typeIdsOff, classIdx) ?: return null
        val methodName = strings[nameIdx] ?: return null
        return MethodSig(className, methodName)
    }

    private class LazyDexStrings(
        private val bytes: ByteArray,
        private val buf: ByteBuffer,
        private val limit: Int,
        private val size: Int,
        private val off: Int
    ) {
        private val cache = HashMap<Int, String>(2048)

        operator fun get(index: Int): String? {
            if (index !in 0 until size) return null
            cache[index]?.let { return it }
            val ptrOff = off + index * 4
            if (ptrOff < 0 || ptrOff + 4 > limit) return null
            val dataOff = buf.getInt(ptrOff)
            if (dataOff <= 0 || dataOff >= limit) return null
            var pos = dataOff
            var shiftCount = 0
            while (pos < limit && shiftCount < 5) {
                val b = bytes[pos++].toInt() and 0xFF
                shiftCount++
                if ((b and 0x80) == 0) break
            }
            val endLimit = minOf(limit, pos + 1024)
            var end = pos
            while (end < endLimit && bytes[end] != 0.toByte()) end++
            if (end <= pos) return null
            val value = String(bytes, pos, end - pos, Charsets.UTF_8)
            if (cache.size < 16_384) cache[index] = value
            return value
        }
    }
}
