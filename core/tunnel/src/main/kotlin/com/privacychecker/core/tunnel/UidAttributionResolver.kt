package com.privacychecker.core.tunnel

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import com.privacychecker.core.model.UidAttributionStatus
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

data class UidAttributionResult(
    val uid: Int,
    val primaryPackageName: String?,
    val sharedPackages: List<String>,
    val status: UidAttributionStatus
)

/**
 * Expiring and package-event-invalidated UID -> package cache so a recycled UID never inherits
 * the previous uninstalled app's firewall rules.
 */
class UidAttributionCache(
    private val ttlMs: Long = 30_000L,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val lookupPackagesForUid: (Int) -> List<String>
) {
    private data class CacheEntry(
        val packages: List<String>,
        val resolvedAtMs: Long
    )

    private val entries = ConcurrentHashMap<Int, CacheEntry>()

    fun resolvePackages(uid: Int): UidAttributionResult {
        if (uid == Process.INVALID_UID || uid < 0) {
            return UidAttributionResult(
                uid = uid,
                primaryPackageName = null,
                sharedPackages = emptyList(),
                status = UidAttributionStatus.UNKNOWN_OWNER
            )
        }
        val now = clockMs()
        val cached = entries[uid]
        val packages = if (cached != null && (now - cached.resolvedAtMs) <= ttlMs) {
            cached.packages
        } else {
            val fresh = lookupPackagesForUid(uid).distinct().sorted()
            entries[uid] = CacheEntry(fresh, now)
            fresh
        }

        return when {
            packages.isEmpty() -> UidAttributionResult(
                uid = uid,
                primaryPackageName = null,
                sharedPackages = emptyList(),
                status = UidAttributionStatus.UNKNOWN_OWNER
            )
            packages.size == 1 -> UidAttributionResult(
                uid = uid,
                primaryPackageName = packages.first(),
                sharedPackages = packages,
                status = UidAttributionStatus.UNIQUE_OWNER
            )
            else -> UidAttributionResult(
                uid = uid,
                primaryPackageName = null,
                sharedPackages = packages,
                status = UidAttributionStatus.SHARED_UID
            )
        }
    }

    fun invalidateUid(uid: Int) {
        entries.remove(uid)
    }

    fun invalidateAll() {
        entries.clear()
    }
}

class AndroidUidAttributionResolver(
    context: Context
) {
    private val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val pm: PackageManager = context.packageManager

    val cache = UidAttributionCache { uid ->
        pm.getPackagesForUid(uid)?.toList().orEmpty()
    }

    fun attributeFlow(
        protocolNumber: Int, // 6 = TCP, 17 = UDP
        localIp: String,
        localPort: Int,
        remoteIp: String,
        remotePort: Int
    ): UidAttributionResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return UidAttributionResult(-1, null, emptyList(), UidAttributionStatus.UNAVAILABLE)
        }
        return try {
            val local = InetSocketAddress(InetAddress.getByName(localIp), localPort)
            val remote = InetSocketAddress(InetAddress.getByName(remoteIp), remotePort)
            val uid = cm.getConnectionOwnerUid(protocolNumber, local, remote)
            if (uid == Process.INVALID_UID) {
                UidAttributionResult(uid, null, emptyList(), UidAttributionStatus.UNKNOWN_OWNER)
            } else {
                cache.resolvePackages(uid)
            }
        } catch (_: SecurityException) {
            UidAttributionResult(-1, null, emptyList(), UidAttributionStatus.UNAVAILABLE)
        } catch (_: Throwable) {
            UidAttributionResult(-1, null, emptyList(), UidAttributionStatus.UNKNOWN_OWNER)
        }
    }
}
