package com.privacychecker.core.inspector

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ParsedApkManifest(
    val packageName: String?,
    val versionName: String?,
    val versionCode: Long?,
    val requestedPermissions: List<String>,
    val declaredServices: List<DeclaredComponentInfo>,
    val declaredReceivers: List<DeclaredComponentInfo>,
    val splitName: String? = null
)

data class DeclaredComponentInfo(
    val name: String,
    val permission: String?
)

/**
 * Pure-Kotlin bounded parser for Android binary XML (AXML) manifests.
 * Treats input as untrusted bytes and enforces strict chunk and string bounds.
 */
object BinaryXmlManifestParser {
    private const val CHUNK_AXML_FILE = 0x0003
    private const val CHUNK_STRING_POOL = 0x0001
    private const val CHUNK_START_ELEMENT = 0x0102
    private const val MAX_STRINGS = 100_000
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11

    fun parse(bytes: ByteArray): ParsedApkManifest? {
        if (bytes.size < 8) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val fileType = buf.getShort(0).toInt() and 0xFFFF
        if (fileType != CHUNK_AXML_FILE) return null

        val declaredTotalSize = buf.getInt(4)
        val limit = minOf(bytes.size, if (declaredTotalSize > 0) declaredTotalSize else bytes.size)

        var offset = buf.getShort(2).toInt() and 0xFFFF
        if (offset < 8 || offset > limit) offset = 8

        var strings: List<String> = emptyList()
        var packageName: String? = null
        var versionName: String? = null
        var versionCode: Long? = null
        var splitName: String? = null
        val permissions = linkedSetOf<String>()
        val services = mutableListOf<DeclaredComponentInfo>()
        val receivers = mutableListOf<DeclaredComponentInfo>()

        var guardIterations = 0
        while (offset + 8 <= limit && guardIterations++ < 200_000) {
            val chunkType = buf.getShort(offset).toInt() and 0xFFFF
            val headerSize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(offset + 4)
            if (chunkSize < 8 || offset + chunkSize > limit) break

            when (chunkType) {
                CHUNK_STRING_POOL -> {
                    strings = parseStringPool(bytes, offset, chunkSize, headerSize)
                }
                CHUNK_START_ELEMENT -> {
                    if (chunkSize >= 36) {
                        val nameIdx = buf.getInt(offset + 20)
                        val attrStart = buf.getShort(offset + 24).toInt() and 0xFFFF
                        val attrSize = buf.getShort(offset + 26).toInt() and 0xFFFF
                        val attrCount = buf.getShort(offset + 28).toInt() and 0xFFFF
                        val tagName = strings.getOrNull(nameIdx)
                        val attrsBase = offset + maxOf(headerSize, 16) + attrStart
                        if (tagName != null && attrSize >= 20 && attrCount in 0..256) {
                            val attrs = readAttributes(buf, attrsBase, attrSize, attrCount, offset + chunkSize, strings)
                            when (tagName) {
                                "manifest" -> {
                                    packageName = attrs["package"] ?: packageName
                                    versionName = attrs["versionName"] ?: versionName
                                    val codeLow = attrs["versionCode"]?.toLongOrNull()
                                    val codeHigh = attrs["versionCodeMajor"]?.toLongOrNull()
                                    versionCode = when {
                                        codeLow != null && codeHigh != null -> (codeHigh shl 32) or (codeLow and 0xFFFFFFFFL)
                                        codeLow != null -> codeLow and 0xFFFFFFFFL
                                        else -> versionCode
                                    }
                                    splitName = attrs["split"] ?: splitName
                                }
                                "uses-permission", "uses-permission-sdk-23" -> {
                                    attrs["name"]?.let { permissions += it }
                                }
                                "service" -> {
                                    attrs["name"]?.let {
                                        services += DeclaredComponentInfo(it, attrs["permission"])
                                    }
                                }
                                "receiver" -> {
                                    attrs["name"]?.let {
                                        receivers += DeclaredComponentInfo(it, attrs["permission"])
                                    }
                                }
                            }
                        }
                    }
                }
            }
            offset += chunkSize
        }

        if (packageName == null && permissions.isEmpty() && services.isEmpty()) return null
        return ParsedApkManifest(
            packageName = packageName,
            versionName = versionName,
            versionCode = versionCode,
            requestedPermissions = permissions.toList(),
            declaredServices = services,
            declaredReceivers = receivers,
            splitName = splitName
        )
    }

    private fun parseStringPool(bytes: ByteArray, offset: Int, chunkSize: Int, headerSize: Int): List<String> {
        if (offset + 28 > offset + chunkSize) return emptyList()
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringCount = buf.getInt(offset + 8)
        if (stringCount <= 0 || stringCount > MAX_STRINGS) return emptyList()
        val flags = buf.getInt(offset + 16)
        val isUtf8 = (flags and (1 shl 8)) != 0
        val stringsStart = buf.getInt(offset + 20)
        val poolDataBase = offset + stringsStart
        val chunkEnd = offset + chunkSize
        val indexTableStart = offset + maxOf(headerSize, 28)
        if (indexTableStart + stringCount * 4 > chunkEnd || poolDataBase > chunkEnd) return emptyList()

        val result = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val strRelOffset = buf.getInt(indexTableStart + i * 4)
            val strPos = poolDataBase + strRelOffset
            if (strPos < poolDataBase || strPos >= chunkEnd) {
                result.add("")
                continue
            }
            result.add(
                if (isUtf8) readUtf8String(bytes, strPos, chunkEnd)
                else readUtf16String(bytes, strPos, chunkEnd)
            )
        }
        return result
    }

    private fun readUtf8String(bytes: ByteArray, start: Int, limit: Int): String {
        var pos = start
        if (pos >= limit) return ""
        // skip char count (1 or 2 bytes)
        val c1 = bytes[pos++].toInt() and 0xFF
        if ((c1 and 0x80) != 0 && pos < limit) pos++
        if (pos >= limit) return ""
        var byteLen = bytes[pos++].toInt() and 0xFF
        if ((byteLen and 0x80) != 0 && pos < limit) {
            byteLen = ((byteLen and 0x7F) shl 8) or (bytes[pos++].toInt() and 0xFF)
        }
        val safeLen = minOf(byteLen, maxOf(0, limit - pos))
        return String(bytes, pos, safeLen, Charsets.UTF_8)
    }

    private fun readUtf16String(bytes: ByteArray, start: Int, limit: Int): String {
        if (start + 2 > limit) return ""
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        var pos = start
        var charLen = buf.getShort(pos).toInt() and 0xFFFF
        pos += 2
        if ((charLen and 0x8000) != 0 && pos + 2 <= limit) {
            charLen = ((charLen and 0x7FFF) shl 16) or (buf.getShort(pos).toInt() and 0xFFFF)
            pos += 2
        }
        val byteLen = minOf(charLen * 2, maxOf(0, limit - pos))
        return String(bytes, pos, byteLen, Charsets.UTF_16LE)
    }

    private fun readAttributes(
        buf: ByteBuffer,
        attrsBase: Int,
        attrSize: Int,
        attrCount: Int,
        chunkEnd: Int,
        strings: List<String>
    ): Map<String, String> {
        val out = LinkedHashMap<String, String>(attrCount)
        for (i in 0 until attrCount) {
            val pos = attrsBase + i * attrSize
            if (pos + 20 > chunkEnd) break
            val nameIdx = buf.getInt(pos + 4)
            val rawValueIdx = buf.getInt(pos + 8)
            val dataType = (buf.getInt(pos + 12) ushr 24) and 0xFF
            val data = buf.getInt(pos + 16)
            val attrName = strings.getOrNull(nameIdx) ?: continue
            val value = when {
                rawValueIdx >= 0 -> strings.getOrNull(rawValueIdx)
                dataType == 0x03 -> strings.getOrNull(data)
                dataType == TYPE_INT_DEC || dataType == TYPE_INT_HEX -> data.toString()
                else -> null
            }
            if (value != null) {
                out[attrName] = value
            }
        }
        return out
    }
}
