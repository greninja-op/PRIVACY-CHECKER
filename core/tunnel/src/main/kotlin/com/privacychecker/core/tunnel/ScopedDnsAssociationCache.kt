package com.privacychecker.core.tunnel

import com.privacychecker.core.model.HostnameEvidenceType
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

data class ScopedDnsLookupResult(
    val hostname: String?,
    val evidence: HostnameEvidenceType
)

/**
 * Bounded, TTL-aware, network-epoch and owner-scoped DNS association cache.
 *
 * Unlike a global IP -> last-hostname map, this:
 * 1. Scopes observations by (networkEpoch, ownerKey, ip).
 * 2. Expires entries using bounded DNS TTLs and invalidates all prior associations
 *    on underlying network transitions (onNetworkTransition).
 * 3. Detects competing/shared-IP answers and marks them [HostnameEvidenceType.DNS_AMBIGUOUS]
 *    so tentative or ambiguous answers never silently enforce verified host rules.
 */
class ScopedDnsAssociationCache(
    private val maxEntries: Int = 2048,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    private data class CacheKey(
        val epoch: Long,
        val ownerKey: String,
        val ip: String
    )

    private data class CacheEntry(
        val hostnames: LinkedHashSet<String>,
        val expiresAtMs: Long
    )

    private val networkEpoch = AtomicLong(1L)
    private val entries = ConcurrentHashMap<CacheKey, CacheEntry>()

    fun currentEpoch(): Long = networkEpoch.get()

    fun onNetworkTransition() {
        networkEpoch.incrementAndGet()
        entries.clear()
    }

    fun clear() {
        entries.clear()
    }

    fun record(
        ownerUid: Int,
        ip: String,
        qname: String,
        ttlSeconds: Long
    ) {
        val cleanIp = ip.trim().lowercase()
        val cleanHost = qname.trim().trimEnd('.').lowercase()
        if (cleanIp.isEmpty() || cleanIp == "0.0.0.0" || cleanIp == "::" || cleanHost.isEmpty()) return

        if (entries.size >= maxEntries) {
            pruneExpired()
            if (entries.size >= maxEntries) {
                entries.clear()
            }
        }

        val now = clockMs()
        val boundedTtlMs = ttlSeconds.coerceIn(5L, 300L) * 1000L
        val expiresAt = now + boundedTtlMs
        val ownerKey = if (ownerUid >= 0) "uid:$ownerUid" else "unattributed"
        val key = CacheKey(networkEpoch.get(), ownerKey, cleanIp)

        entries.compute(key) { _, existing ->
            if (existing == null || existing.expiresAtMs < now) {
                CacheEntry(LinkedHashSet<String>().apply { add(cleanHost) }, expiresAt)
            } else {
                existing.hostnames.add(cleanHost)
                CacheEntry(existing.hostnames, maxOf(existing.expiresAtMs, expiresAt))
            }
        }
    }

    fun lookup(ownerUid: Int, ip: String): ScopedDnsLookupResult {
        val cleanIp = ip.trim().lowercase()
        if (cleanIp.isEmpty()) return ScopedDnsLookupResult(null, HostnameEvidenceType.NONE)

        val now = clockMs()
        val epoch = networkEpoch.get()
        val ownerKey = if (ownerUid >= 0) "uid:$ownerUid" else "unattributed"
        val key = CacheKey(epoch, ownerKey, cleanIp)

        val entry = entries[key] ?: return ScopedDnsLookupResult(null, HostnameEvidenceType.NONE)
        if (entry.expiresAtMs < now) {
            entries.remove(key, entry)
            return ScopedDnsLookupResult(null, HostnameEvidenceType.NONE)
        }

        return when {
            entry.hostnames.size > 1 -> ScopedDnsLookupResult(
                hostname = null,
                evidence = HostnameEvidenceType.DNS_AMBIGUOUS
            )
            entry.hostnames.size == 1 -> ScopedDnsLookupResult(
                hostname = entry.hostnames.first(),
                evidence = HostnameEvidenceType.DNS_CANDIDATE
            )
            else -> ScopedDnsLookupResult(null, HostnameEvidenceType.NONE)
        }
    }

    private fun pruneExpired() {
        val now = clockMs()
        entries.entries.removeIf { it.value.expiresAtMs < now }
    }
}
