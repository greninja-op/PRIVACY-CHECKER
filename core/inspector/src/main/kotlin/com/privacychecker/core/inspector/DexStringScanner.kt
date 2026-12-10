package com.privacychecker.core.inspector

import com.privacychecker.core.model.EvidenceSource
import com.privacychecker.core.model.TrackerSignatureMatch
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Safely scans DEX string_ids table for class descriptor prefixes without executing any bytecode.
 */
object DexStringScanner {
    private const val MAX_STRING_IDS = 500_000
    private const val MAX_SINGLE_STRING_BYTES = 1024

    fun scanDexBytes(
        dexBytes: ByteArray,
        artifactName: String,
        rules: List<TrackerRuleDefinition>
    ): List<TrackerSignatureMatch> {
        if (dexBytes.size < 112 || rules.isEmpty()) return emptyList()
        if (dexBytes[0] != 'd'.code.toByte() ||
            dexBytes[1] != 'e'.code.toByte() ||
            dexBytes[2] != 'x'.code.toByte() ||
            dexBytes[3] != '\n'.code.toByte()
        ) {
            return emptyList()
        }

        val buf = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
        val fileSize = buf.getInt(32)
        val limit = minOf(dexBytes.size, if (fileSize > 0) fileSize else dexBytes.size)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        if (stringIdsSize <= 0 || stringIdsSize > MAX_STRING_IDS) return emptyList()
        if (stringIdsOff < 112 || stringIdsOff.toLong() + stringIdsSize.toLong() * 4L > limit) {
            return emptyList()
        }

        val matchedByRuleId = LinkedHashMap<String, TrackerSignatureMatch>()

        for (i in 0 until stringIdsSize) {
            val strDataOff = buf.getInt(stringIdsOff + i * 4)
            if (strDataOff <= 0 || strDataOff >= limit) continue
            val text = readDexString(dexBytes, strDataOff, limit) ?: continue
            if (!text.startsWith("L") || !text.endsWith(";")) continue
            val normalized = text.substring(1, text.length - 1)

            for (rule in rules) {
                if (matchedByRuleId.containsKey(rule.id)) continue
                val matchedPrefix = rule.prefixes.firstOrNull { prefix ->
                    normalized.startsWith(prefix) || "$normalized/".startsWith(prefix)
                }
                if (matchedPrefix != null) {
                    matchedByRuleId[rule.id] = TrackerSignatureMatch(
                        trackerId = rule.id,
                        trackerName = rule.name,
                        category = rule.category,
                        matchedSignature = matchedPrefix,
                        matchedArtifact = artifactName,
                        associatedDomains = rule.associatedDomains,
                        evidenceSource = EvidenceSource.CODE_MATCH
                    )
                }
            }
            if (matchedByRuleId.size == rules.size) break
        }
        return matchedByRuleId.values.toList()
    }

    private fun readDexString(bytes: ByteArray, start: Int, limit: Int): String? {
        var pos = start
        // Skip ULEB128 utf16_size (up to 5 bytes)
        var shiftCount = 0
        while (pos < limit && shiftCount < 5) {
            val b = bytes[pos++].toInt() and 0xFF
            shiftCount++
            if ((b and 0x80) == 0) break
        }
        val endSearchLimit = minOf(limit, pos + MAX_SINGLE_STRING_BYTES)
        var end = pos
        while (end < endSearchLimit && bytes[end] != 0.toByte()) {
            end++
        }
        if (end <= pos || end >= limit && bytes[end - 1] != 0.toByte()) return null
        return String(bytes, pos, end - pos, Charsets.UTF_8)
    }
}
