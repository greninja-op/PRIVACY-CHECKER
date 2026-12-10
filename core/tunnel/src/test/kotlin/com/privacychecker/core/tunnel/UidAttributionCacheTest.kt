package com.privacychecker.core.tunnel

import com.privacychecker.core.model.UidAttributionStatus
import org.junit.Assert.*
import org.junit.Test

class UidAttributionCacheTest {

    @Test
    fun `invalidated uid does not inherit previous uninstalled package`() {
        var now = 1_000L
        var currentOwner = listOf("com.old.app")
        val cache = UidAttributionCache(
            ttlMs = 30_000L,
            clockMs = { now },
            lookupPackagesForUid = { currentOwner }
        )

        val first = cache.resolvePackages(10123)
        assertEquals(UidAttributionStatus.UNIQUE_OWNER, first.status)
        assertEquals("com.old.app", first.primaryPackageName)

        // App uninstalled and UID recycled to a new app
        currentOwner = listOf("com.new.app")
        cache.invalidateUid(10123)

        val afterReuse = cache.resolvePackages(10123)
        assertEquals(UidAttributionStatus.UNIQUE_OWNER, afterReuse.status)
        assertEquals("com.new.app", afterReuse.primaryPackageName)
    }

    @Test
    fun `shared uid returns SHARED_UID with null primary package`() {
        val cache = UidAttributionCache(
            lookupPackagesForUid = { listOf("com.shared.a", "com.shared.b") }
        )
        val res = cache.resolvePackages(10150)
        assertEquals(UidAttributionStatus.SHARED_UID, res.status)
        assertNull(res.primaryPackageName)
        assertEquals(listOf("com.shared.a", "com.shared.b"), res.sharedPackages)
    }
}
