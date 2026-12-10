package com.privacychecker.core.tunnel

import android.os.Process
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.privacychecker.core.model.UidAttributionStatus
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class TunnelAndroidRuntimeTest {

    @Test
    fun tunnelEngineFactory_matchesBuildFirestackFlagAndProvidesFallback() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val resolver = AndroidUidAttributionResolver(context)

        val primary = TunnelEngineFactory.create(
            appContext = context,
            attributionResolver = resolver,
            rulesProvider = { emptyList() },
            monitorOnlyProvider = { true },
            networkTransportProvider = { "Wi-Fi" },
            systemDnsProvider = { emptyList() }
        )
        assertEquals(BuildConfig.FIRESTACK_ENABLED, FirestackEngineSpec.isFirestackBundledInBuild)
        if (BuildConfig.FIRESTACK_ENABLED) {
            assertTrue(primary.engineName.contains("Firestack", ignoreCase = true))
        } else {
            assertTrue(primary is LocalSocketProxyTunEngine)
        }

        val fallback = TunnelEngineFactory.createFallback(
            attributionResolver = resolver,
            rulesProvider = { emptyList() },
            monitorOnlyProvider = { true },
            networkTransportProvider = { "Wi-Fi" }
        )
        assertTrue(fallback is LocalSocketProxyTunEngine)
        assertTrue(fallback.supportsFullTcpForwarding)
    }

    @Test
    fun uidAttributionResolver_resolvesSelfUidAndHandlesUnknownSocketSafely() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val resolver = AndroidUidAttributionResolver(context)

        val selfResult = resolver.cache.resolvePackages(Process.myUid())
        assertTrue(selfResult.sharedPackages.contains(context.packageName))
        assertTrue(
            selfResult.status == UidAttributionStatus.UNIQUE_OWNER ||
                selfResult.status == UidAttributionStatus.SHARED_UID
        )

        // Querying a nonexistent local socket tuple should never throw
        val socketResult = resolver.attributeFlow(
            protocolNumber = 6,
            localIp = "127.0.0.1",
            localPort = 65432,
            remoteIp = "192.0.2.1",
            remotePort = 443
        )
        assertTrue(
            socketResult.status == UidAttributionStatus.UNKNOWN_OWNER ||
                socketResult.status == UidAttributionStatus.UNAVAILABLE
        )
    }
}
