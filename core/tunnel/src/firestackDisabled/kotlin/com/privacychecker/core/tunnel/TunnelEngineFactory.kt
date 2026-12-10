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
    ): TunnelEngine = LocalSocketProxyTunEngine(
        attributionResolver = attributionResolver,
        rulesProvider = rulesProvider,
        monitorOnlyProvider = monitorOnlyProvider,
        networkTransportProvider = networkTransportProvider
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
