package com.privacychecker.core.tunnel

import android.content.Context
import com.privacychecker.core.model.FirewallRule

object TunnelEngineFactory {
    fun create(
        appContext: Context,
        attributionResolver: AndroidUidAttributionResolver,
        rulesProvider: () -> List<FirewallRule>,
        monitorOnlyProvider: () -> Boolean,
        networkTransportProvider: () -> String,
        systemDnsProvider: () -> List<String>
    ): TunnelEngine = FirestackTunnelEngine(
        appContext = appContext,
        attributionResolver = attributionResolver,
        rulesProvider = rulesProvider,
        monitorOnlyProvider = monitorOnlyProvider,
        networkTransportProvider = networkTransportProvider,
        systemDnsProvider = systemDnsProvider
    )

    fun createFallback(
        attributionResolver: AndroidUidAttributionResolver,
        rulesProvider: () -> List<FirewallRule>,
        monitorOnlyProvider: () -> Boolean,
        networkTransportProvider: () -> String
    ): TunnelEngine = LocalSocketProxyTunEngine(
        attributionResolver = attributionResolver,
        rulesProvider = rulesProvider,
        monitorOnlyProvider = monitorOnlyProvider,
        networkTransportProvider = networkTransportProvider
    )
}
