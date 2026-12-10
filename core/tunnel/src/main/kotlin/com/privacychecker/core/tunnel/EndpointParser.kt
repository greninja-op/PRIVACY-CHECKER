package com.privacychecker.core.tunnel

import com.privacychecker.core.model.IpFamily

data class ParsedEndpoint(
    val ip: String,
    val port: Int,
    val ipFamily: IpFamily
)

/**
 * Parses Go/netip formatted endpoints such as "1.2.3.4:443", "[2001:db8::1]:443", or "1.2.3.4".
 */
object EndpointParser {
    fun parseHostPort(raw: String?): ParsedEndpoint? {
        val text = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val hostPart: String
        val portPart: Int

        if (text.startsWith("[")) {
            val closeIdx = text.indexOf(']')
            if (closeIdx <= 1) return null
            hostPart = text.substring(1, closeIdx)
            portPart = if (closeIdx + 1 < text.length && text[closeIdx + 1] == ':') {
                text.substring(closeIdx + 2).toIntOrNull() ?: 0
            } else {
                0
            }
        } else {
            val colonCount = text.count { it == ':' }
            if (colonCount == 1) {
                val idx = text.indexOf(':')
                hostPart = text.substring(0, idx)
                portPart = text.substring(idx + 1).toIntOrNull() ?: 0
            } else {
                hostPart = text
                portPart = 0
            }
        }

        val cleanIp = hostPart.substringBefore('%').trim()
        if (cleanIp.isEmpty() || !isValidIpLiteral(cleanIp)) return null
        val family = if (cleanIp.contains(':')) IpFamily.IPV6 else IpFamily.IPV4
        return ParsedEndpoint(ip = cleanIp, port = portPart, ipFamily = family)
    }

    /**
     * Pure-Kotlin numeric IPv4/IPv6 literal check. Never triggers DNS resolution.
     */
    fun isValidIpLiteral(raw: String): Boolean {
        val s = raw.trim().substringBefore('%')
        if (s.isEmpty()) return false
        return if (s.contains(':')) {
            isValidIpv6Literal(s)
        } else {
            isValidIpv4Literal(s)
        }
    }

    private fun isValidIpv4Literal(s: String): Boolean {
        val parts = s.split('.')
        if (parts.size != 4) return false
        for (part in parts) {
            if (part.isEmpty() || part.length > 3) return false
            if (part.length > 1 && part[0] == '0') return false
            val num = part.toIntOrNull() ?: return false
            if (num !in 0..255) return false
        }
        return true
    }

    private fun isValidIpv6Literal(s: String): Boolean {
        if (s.length < 2 || s.length > 45) return false
        val doubleColonCount = s.windowed(2).count { it == "::" }
        if (doubleColonCount > 1) return false
        if (s.contains(":::")) return false

        val hasCompression = doubleColonCount == 1
        val halves = if (hasCompression) s.split("::", limit = 2) else listOf(s)
        val leftGroups = if (halves[0].isEmpty()) emptyList() else halves[0].split(':')
        val rightGroups = if (halves.size == 2 && halves[1].isNotEmpty()) halves[1].split(':') else emptyList()

        // Allow embedded IPv4 in the final group (e.g. ::ffff:192.0.2.1)
        val allGroups = leftGroups + rightGroups
        if (allGroups.isEmpty() && !hasCompression) return false

        var hextetCount = 0
        for (idx in allGroups.indices) {
            val g = allGroups[idx]
            if (g.isEmpty()) return false
            val isLast = idx == allGroups.lastIndex && (rightGroups.isNotEmpty() || !hasCompression)
            if (g.contains('.')) {
                if (!isLast || !isValidIpv4Literal(g)) return false
                hextetCount += 2
            } else {
                if (g.length > 4 || !g.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return false
                hextetCount += 1
            }
        }
        return if (hasCompression) hextetCount < 8 else hextetCount == 8
    }

    fun firstIpFromCsv(csv: String?): String? {
        if (csv.isNullOrBlank()) return null
        return csv.split(',')
            .mapNotNull { token ->
                val ep = parseHostPort(token)
                ep?.ip?.takeIf { it != "0.0.0.0" && it != "::" }
            }
            .firstOrNull()
    }

    fun firstDomainFromCsv(csv: String?): String? {
        if (csv.isNullOrBlank()) return null
        return csv.split(',')
            .map { it.trim().trimEnd('.').lowercase() }
            .firstOrNull { it.isNotEmpty() && it != "localhost" }
    }
}
