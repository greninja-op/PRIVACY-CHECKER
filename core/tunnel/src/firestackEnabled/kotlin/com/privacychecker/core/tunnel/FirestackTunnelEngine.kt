package com.privacychecker.core.tunnel

import android.content.Context
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import com.celzero.firestack.backend.Backend
import com.celzero.firestack.backend.DNSOpts
import com.celzero.firestack.backend.DNSSummary
import com.celzero.firestack.backend.Gostr
import com.celzero.firestack.backend.ServerSummary
import com.celzero.firestack.backend.Tab
import com.celzero.firestack.intra.Bridge
import com.celzero.firestack.intra.Intra
import com.celzero.firestack.intra.Mark
import com.celzero.firestack.intra.PreMark
import com.celzero.firestack.intra.SocketSummary
import com.celzero.firestack.intra.Tunnel
import com.celzero.firestack.settings.Settings
import com.privacychecker.core.model.*
import go.Seq
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Local-only Firestack (gVisor/netstack) [TunnelEngine] backed by `com.celzero:firestack:8134609734@aar`.
 *
 * - Strictly local-only: no remote VPN server, no proxy hops, no third-party cloud DNS override.
 * - Uses the underlying network's system DNS (`Intra.setSystemDNS`) with Goos fallback.
 * - Enforces [FirewallRuleEngine] inside Firestack's `Bridge.flow()` and `Bridge.onQuery()`,
 *   and closes newly blocked active CIDs via `Tunnel.closeConns()` on rule updates.
 * - Routes outbound protected FDs through [SocketProtector.protectFd] so traffic never loops back into TUN.
 */
class FirestackTunnelEngine(
    private val appContext: Context,
    private val attributionResolver: AndroidUidAttributionResolver,
    private val rulesProvider: () -> List<FirewallRule>,
    private val monitorOnlyProvider: () -> Boolean,
    private val networkTransportProvider: () -> String,
    private val systemDnsProvider: () -> List<String>
) : TunnelEngine {

    override val engineName: String =
        "Firestack (gVisor/netstack local-only TCP + UDP)"
    override val supportsFullTcpForwarding: Boolean = true

    companion object {
        private const val TUN_IFADDRS = "10.215.0.1/30,fd00:215::1/126"
        private const val FAKE_DNS = "10.215.0.2:53,fd00:215::2:53"
        private const val TUN_MTU = 1500L
        private const val MAX_DNS_CACHE_ENTRIES = 2048
    }

    private data class DnsCacheEntry(
        val hostname: String,
        val expiresAtMs: Long
    )

    private data class ActiveFlowMeta(
        val cid: String,
        val attribution: UidAttributionResult,
        val protocol: TransportProtocol,
        val ipFamily: IpFamily,
        val srcIp: String,
        val srcPort: Int,
        val dstIp: String,
        val dstPort: Int,
        val hostname: String?,
        val hostnameEvidence: HostnameEvidenceType,
        val decision: FlowDecision,
        val decisionReason: String,
        val ruleId: String?
    )

    private val running = AtomicBoolean(false)
    private val cidCounter = AtomicLong(1L)
    @Volatile
    private var tunnel: Tunnel? = null
    @Volatile
    private var activeProtector: SocketProtector? = null
    @Volatile
    private var activeCallbacks: TunnelCallbacks? = null
    @Volatile
    private var currentSystemDnsIps: List<String> = emptyList()

    private val dnsCache = ScopedDnsAssociationCache(MAX_DNS_CACHE_ENTRIES)
    private val recentQueryOwners = ConcurrentHashMap<String, Int>()
    private val activeFlows = ConcurrentHashMap<String, ActiveFlowMeta>()
    @Volatile
    private var activeRulesSnapshot: List<FirewallRule> = emptyList()
    @Volatile
    private var acknowledgedRevision: Long = 0L

    override fun start(
        tunFd: ParcelFileDescriptor,
        protector: SocketProtector,
        callbacks: TunnelCallbacks
    ): VpnEnforcementState {
        running.set(true)
        activeProtector = protector
        activeCallbacks = callbacks
        activeRulesSnapshot = rulesProvider().toList()
        currentSystemDnsIps = systemDnsProvider()

        Seq.setContext(appContext.applicationContext)
        Intra.touch()
        Settings.dupTunFd(true)
        Settings.setTunMode(Settings.DNSModePort, Settings.BlockModeFilter, Settings.PtModeAuto)

        val bridge = LocalFirewallBridge()
        val connectedTunnel = Intra.connect(
            tunFd.fd.toLong(),
            TUN_MTU,
            TUN_MTU,
            TUN_IFADDRS,
            FAKE_DNS,
            null,
            bridge
        )
        tunnel = connectedTunnel
        applySystemDns(connectedTunnel, currentSystemDnsIps)

        val state = if (monitorOnlyProvider()) {
            VpnEnforcementState.MONITORING
        } else {
            VpnEnforcementState.ACTIVE_ENFORCEMENT
        }
        callbacks.onStateChanged(state, engineName)
        return state
    }

    override fun onSystemDnsUpdated(dnsIps: List<String>) {
        currentSystemDnsIps = dnsIps
        dnsCache.onNetworkTransition()
        val t = tunnel ?: return
        if (running.get()) {
            applySystemDns(t, dnsIps)
        }
    }

    override fun applyRules(revision: Long, rules: List<FirewallRule>): RuleApplyResult {
        val immutableSnapshot = rules.toList()
        if (!running.get()) {
            return RuleApplyResult(
                status = RuleApplyStatus.ENFORCEMENT_INTERRUPTED,
                acknowledgedRevision = acknowledgedRevision,
                activeConnectionScopeNote = "Firestack tunnel is not running.",
                errorMessage = "Engine stopped"
            )
        }
        return try {
            activeRulesSnapshot = immutableSnapshot
            acknowledgedRevision = revision
            onRulesUpdated(immutableSnapshot)
            RuleApplyResult(
                status = RuleApplyStatus.ACTIVE,
                acknowledgedRevision = revision,
                activeConnectionScopeNote = "Matching active Firestack flows closed via Tunnel.closeConns(); new connections evaluated."
            )
        } catch (t: Throwable) {
            RuleApplyResult(
                status = RuleApplyStatus.FAILED,
                acknowledgedRevision = acknowledgedRevision,
                activeConnectionScopeNote = "Kept previous effective rule snapshot (rev $acknowledgedRevision).",
                errorMessage = t.message ?: "Failed to apply Firestack rules"
            )
        }
    }

    override fun onRulesUpdated(rules: List<FirewallRule>) {
        activeRulesSnapshot = rules.toList()
        if (!running.get() || monitorOnlyProvider()) return
        val t = tunnel ?: return
        val now = System.currentTimeMillis()
        val elapsed = SystemClock.elapsedRealtime()
        val toClose = mutableListOf<String>()

        activeFlows.values.forEach { flow ->
            val eval = FirewallRuleEngine.evaluate(
                rules = activeRulesSnapshot,
                packageName = flow.attribution.primaryPackageName,
                attributionStatus = flow.attribution.status,
                destinationIp = flow.dstIp,
                hostname = flow.hostname,
                hostnameEvidence = flow.hostnameEvidence,
                nowEpochMs = now,
                nowElapsedMs = elapsed,
                monitorOnly = false
            )
            if (eval.blocked) {
                toClose += flow.cid
            }
        }
        if (toClose.isNotEmpty()) {
            runCatching { t.closeConns(toClose.joinToString(",")) }
        }
    }

    override fun stop() {
        running.set(false)
        val t = tunnel
        tunnel = null
        runCatching { t?.disconnect() }
        activeFlows.clear()
        dnsCache.clear()
        recentQueryOwners.clear()
        activeProtector = null
        activeCallbacks = null
    }

    private fun applySystemDns(t: Tunnel, dnsIps: List<String>) {
        val cleanCsv = dnsIps
            .map { it.substringBefore('%').trim() }
            .filter { it.isNotEmpty() && EndpointParser.isValidIpLiteral(it) }
            .distinct()
            .joinToString(",")
        runCatching {
            Intra.setSystemDNS(t, Backend.strOf(cleanCsv))
        }
    }

    private fun putDnsCandidate(ipsCsv: String?, qname: String?, ttlSeconds: Long) {
        val host = qname?.trim()?.trimEnd('.')?.lowercase()?.takeIf { it.isNotEmpty() } ?: return
        val ownerUid = recentQueryOwners[host] ?: -1
        val rawIps = ipsCsv?.split(',').orEmpty()
        rawIps.forEach { token ->
            val ip = EndpointParser.parseHostPort(token)?.ip
            if (!ip.isNullOrEmpty() && ip != "0.0.0.0" && ip != "::") {
                dnsCache.record(ownerUid = ownerUid, ip = ip, qname = host, ttlSeconds = ttlSeconds)
            }
        }
    }

    private fun lookupDnsCandidate(ownerUid: Int, ip: String): ScopedDnsLookupResult {
        val scoped = dnsCache.lookup(ownerUid, ip)
        if (scoped.evidence != HostnameEvidenceType.NONE) return scoped
        return if (ownerUid >= 0) dnsCache.lookup(-1, ip) else scoped
    }

    private fun resolveAttribution(protocol: Int, uid: Int, src: String, dst: String): UidAttributionResult {
        if (uid >= 0 && uid != Process.INVALID_UID) {
            return attributionResolver.cache.resolvePackages(uid)
        }
        val srcEp = EndpointParser.parseHostPort(src)
        val dstEp = EndpointParser.parseHostPort(dst)
        if (srcEp != null && dstEp != null) {
            return attributionResolver.attributeFlow(
                protocolNumber = protocol,
                localIp = srcEp.ip,
                localPort = srcEp.port,
                remoteIp = dstEp.ip,
                remotePort = dstEp.port
            )
        }
        return UidAttributionResult(-1, null, emptyList(), UidAttributionStatus.UNKNOWN_OWNER)
    }

    private inner class LocalFirewallBridge : Bridge {

        override fun protect(who: String?, fd: Long) {
            activeProtector?.protectFd(fd.toInt())
        }

        override fun bind4(who: String?, addrPort: String?, fid: Long) {
            activeProtector?.protectFd(fid.toInt())
        }

        override fun bind6(who: String?, addrPort: String?, fid: Long) {
            activeProtector?.protectFd(fid.toInt())
        }

        override fun preflow(protocol: Int, uid: Int, src: Gostr?, dst: Gostr?): PreMark {
            val resolved = resolveAttribution(
                protocol = protocol,
                uid = uid,
                src = src?.v().orEmpty(),
                dst = dst?.v().orEmpty()
            )
            return PreMark().apply {
                this.uid = resolved.uid.toString()
                isUidSelf = resolved.uid == Process.myUid()
            }
        }

        override fun flow(
            protocol: Int,
            uid: Int,
            src: Gostr?,
            dst: Gostr?,
            origdsts: Gostr?,
            domains: Gostr?,
            probableDomains: Gostr?,
            blocklists: Gostr?
        ): Mark {
            val srcStr = src?.v().orEmpty()
            val dstStr = dst?.v().orEmpty()
            val origStr = origdsts?.v().orEmpty()
            val domStr = domains?.v().orEmpty()
            val probDomStr = probableDomains?.v().orEmpty()

            val srcEp = EndpointParser.parseHostPort(srcStr)
            val dstEp = EndpointParser.parseHostPort(dstStr)
            val resolvedDstIp = EndpointParser.firstIpFromCsv(origStr) ?: dstEp?.ip ?: "0.0.0.0"
            val dstPort = dstEp?.port ?: 0
            val srcIp = srcEp?.ip ?: "10.215.0.2"
            val srcPort = srcEp?.port ?: 0
            val ipFamily = dstEp?.ipFamily ?: if (resolvedDstIp.contains(':')) IpFamily.IPV6 else IpFamily.IPV4

            val transportProto = when (protocol) {
                6 -> TransportProtocol.TCP
                17 -> TransportProtocol.UDP
                1, 58 -> TransportProtocol.ICMP
                else -> TransportProtocol.OTHER
            }

            val attribution = resolveAttribution(protocol, uid, srcStr, dstStr)
            val firestackDomain = EndpointParser.firstDomainFromCsv(domStr)
                ?: EndpointParser.firstDomainFromCsv(probDomStr)
            val scopedLookup = lookupDnsCandidate(attribution.uid, resolvedDstIp)
            val candidateDomain = firestackDomain ?: scopedLookup.hostname
            val evidence = when {
                scopedLookup.evidence == HostnameEvidenceType.DNS_AMBIGUOUS && firestackDomain == null ->
                    HostnameEvidenceType.DNS_AMBIGUOUS
                candidateDomain != null ->
                    HostnameEvidenceType.DNS_CANDIDATE
                else ->
                    HostnameEvidenceType.NONE
            }

            val eval = FirewallRuleEngine.evaluate(
                rules = activeRulesSnapshot,
                packageName = attribution.primaryPackageName,
                attributionStatus = attribution.status,
                destinationIp = resolvedDstIp,
                hostname = candidateDomain,
                hostnameEvidence = evidence,
                nowElapsedMs = SystemClock.elapsedRealtime(),
                monitorOnly = monitorOnlyProvider()
            )

            val cid = "fs-${cidCounter.getAndIncrement()}"
            val reason = when {
                transportProto == TransportProtocol.UDP && dstPort == 443 && candidateDomain == null && !eval.blocked ->
                    "${eval.reason} (UDP/443 probable QUIC: TLS/QUIC inner SNI inspection unavailable on gVisor socket path.)"
                transportProto == TransportProtocol.TCP && dstPort == 443 && !eval.blocked ->
                    "${eval.reason} (TCP/443: TLS inner SNI/ECH payload inspection unavailable on gVisor socket path.)"
                else -> eval.reason
            }

            val now = System.currentTimeMillis()
            activeCallbacks?.onFlowObserved(
                FlowObservation(
                    uid = attribution.uid,
                    packageName = attribution.primaryPackageName,
                    sharedPackages = attribution.sharedPackages,
                    attributionStatus = attribution.status,
                    protocol = transportProto,
                    ipFamily = ipFamily,
                    sourceIp = srcIp,
                    sourcePort = srcPort,
                    destinationIp = resolvedDstIp,
                    destinationPort = dstPort,
                    hostname = candidateDomain,
                    hostnameEvidence = evidence,
                    decision = eval.decision,
                    decisionReason = reason,
                    ruleId = eval.matchedRuleId,
                    bytesOut = 0L,
                    bytesIn = 0L,
                    hitCount = 1L,
                    windowStartEpochMs = now,
                    windowEndEpochMs = now,
                    networkTransport = networkTransportProvider()
                )
            )

            if (!eval.blocked) {
                activeFlows[cid] = ActiveFlowMeta(
                    cid = cid,
                    attribution = attribution,
                    protocol = transportProto,
                    ipFamily = ipFamily,
                    srcIp = srcIp,
                    srcPort = srcPort,
                    dstIp = resolvedDstIp,
                    dstPort = dstPort,
                    hostname = candidateDomain,
                    hostnameEvidence = evidence,
                    decision = eval.decision,
                    decisionReason = reason,
                    ruleId = eval.matchedRuleId
                )
            }

            val pid = when {
                eval.blocked -> Backend.Block
                dstPort == 53 && (protocol == 17 || protocol == 6) -> Backend.Base
                else -> Backend.Exit
            }

            return Mark().apply {
                pidcsv = pid
                this.cid = cid
                this.uid = attribution.uid.toString()
            }
        }

        override fun inflow(protocol: Int, uid: Int, src: Gostr?, dst: Gostr?): Mark {
            return Mark().apply {
                pidcsv = Backend.Block
                cid = "fs-in-${cidCounter.getAndIncrement()}"
                this.uid = uid.toString()
            }
        }

        override fun postFlow(mark: Mark?) {
            // No-op: flow observation emitted on decision and finalized onSocketClosed.
        }

        override fun onSocketClosed(summary: SocketSummary?) {
            if (summary == null) return
            val meta = activeFlows.remove(summary.id) ?: return
            if (summary.rx <= 0L && summary.tx <= 0L) return

            val now = System.currentTimeMillis()
            activeCallbacks?.onFlowObserved(
                FlowObservation(
                    uid = meta.attribution.uid,
                    packageName = meta.attribution.primaryPackageName,
                    sharedPackages = meta.attribution.sharedPackages,
                    attributionStatus = meta.attribution.status,
                    protocol = meta.protocol,
                    ipFamily = meta.ipFamily,
                    sourceIp = meta.srcIp,
                    sourcePort = meta.srcPort,
                    destinationIp = meta.dstIp,
                    destinationPort = meta.dstPort,
                    hostname = meta.hostname,
                    hostnameEvidence = meta.hostnameEvidence,
                    decision = meta.decision,
                    decisionReason = meta.decisionReason,
                    ruleId = meta.ruleId,
                    bytesOut = summary.tx.coerceAtLeast(0L),
                    bytesIn = summary.rx.coerceAtLeast(0L),
                    hitCount = 0L,
                    windowStartEpochMs = now,
                    windowEndEpochMs = now,
                    networkTransport = networkTransportProvider()
                )
            )
        }

        override fun onQuery(uidGostr: Gostr?, qnameGostr: Gostr?, qtype: Long): DNSOpts {
            val uid = uidGostr?.v()?.toIntOrNull() ?: -1
            val qname = qnameGostr?.v()?.trim()?.trimEnd('.')?.lowercase().orEmpty()
            val attribution = if (uid >= 0 && uid != Process.INVALID_UID) {
                attributionResolver.cache.resolvePackages(uid)
            } else {
                UidAttributionResult(-1, null, emptyList(), UidAttributionStatus.UNKNOWN_OWNER)
            }

            if (qname.isNotEmpty()) {
                val queryOwnerKnown = attribution.status == UidAttributionStatus.UNIQUE_OWNER && attribution.uid >= 0
                if (queryOwnerKnown) {
                    if (recentQueryOwners.size > MAX_DNS_CACHE_ENTRIES) recentQueryOwners.clear()
                    recentQueryOwners[qname] = attribution.uid
                }
                val queryEvidence = if (queryOwnerKnown) {
                    HostnameEvidenceType.DNS_QUERY_ATTRIBUTED
                } else {
                    HostnameEvidenceType.DNS_CANDIDATE
                }
                val eval = FirewallRuleEngine.evaluate(
                    rules = activeRulesSnapshot,
                    packageName = attribution.primaryPackageName,
                    attributionStatus = attribution.status,
                    destinationIp = "0.0.0.0",
                    hostname = qname,
                    hostnameEvidence = queryEvidence,
                    nowElapsedMs = SystemClock.elapsedRealtime(),
                    monitorOnly = monitorOnlyProvider()
                )
                if (eval.blocked) {
                    val now = System.currentTimeMillis()
                    activeCallbacks?.onFlowObserved(
                        FlowObservation(
                            uid = attribution.uid,
                            packageName = attribution.primaryPackageName,
                            sharedPackages = attribution.sharedPackages,
                            attributionStatus = attribution.status,
                            protocol = TransportProtocol.UDP,
                            ipFamily = IpFamily.IPV4,
                            sourceIp = "10.215.0.2",
                            sourcePort = 0,
                            destinationIp = currentSystemDnsIps.firstOrNull() ?: "0.0.0.0",
                            destinationPort = 53,
                            hostname = qname,
                            hostnameEvidence = queryEvidence,
                            decision = eval.decision,
                            decisionReason = eval.reason,
                            ruleId = eval.matchedRuleId,
                            bytesOut = 0L,
                            bytesIn = 0L,
                            hitCount = 1L,
                            windowStartEpochMs = now,
                            windowEndEpochMs = now,
                            networkTransport = networkTransportProvider()
                        )
                    )
                    return DNSOpts().apply {
                        tidcsv = Backend.BlockAll
                        pidcsv = Backend.Block
                        noblock = false
                    }
                }
            }

            val hasSysDns = currentSystemDnsIps.any { EndpointParser.isValidIpLiteral(it.substringBefore('%')) }
            return DNSOpts().apply {
                tidcsv = if (hasSysDns) Backend.System else Backend.Goos
                tidseccsv = if (hasSysDns) Backend.Goos else ""
                pidcsv = Backend.Exit
                noblock = true
            }
        }

        override fun onUpstreamAnswer(summary: DNSSummary?, realips: Gostr?): DNSOpts {
            if (summary != null) {
                putDnsCandidate(realips?.v()?.takeIf { it.isNotBlank() } ?: summary.rData, summary.qName, summary.rTtl)
            }
            return DNSOpts().apply {
                noblock = true
            }
        }

        override fun onResponse(summary: DNSSummary?) {
            if (summary == null) return
            putDnsCandidate(summary.rData, summary.qName, summary.rTtl)
        }

        override fun onDNSAdded(id: Gostr?) {}
        override fun onDNSRemoved(id: Gostr?) {}
        override fun onDNSStopped() {}
        override fun onProxiesStopped() {}
        override fun onProxyAdded(id: Gostr?) {}
        override fun onProxyRemoved(id: Gostr?) {}
        override fun onProxyStopped(id: Gostr?) {}
        override fun onSvcComplete(summary: ServerSummary?) {}
        override fun svcRoute(sid: String?, pid: String?, network: String?, sipport: String?, dipport: String?): Tab = Tab()
        override fun log(level: Int, msg: Gostr?) {}
    }
}
