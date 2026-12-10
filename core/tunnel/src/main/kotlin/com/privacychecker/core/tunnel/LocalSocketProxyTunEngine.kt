package com.privacychecker.core.tunnel

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import com.privacychecker.core.model.*
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Pure-Kotlin dual-stack (IPv4 + IPv6) TUN packet inspector and protected TCP/UDP forwarder.
 *
 * - Forwards allowed IPv4 and IPv6 TCP streams via protected outbound [Socket]s (3-way handshake,
 *   TLS SNI/ECH inspection before forwarding ClientHello, stream relay, FIN/RST, active-flow
 *   termination when a blocking rule is added).
 * - Forwards allowed IPv4 and IPv6 UDP datagrams (including DNS) via protected [DatagramSocket]s on
 *   worker threads so the TUN read loop never stalls.
 * - Preserves original destination IPs (no forced third-party cloud DNS override).
 * - Uses [AndroidUidAttributionResolver] (`getConnectionOwnerUid`) and deterministic [FirewallRuleEngine].
 */
class LocalSocketProxyTunEngine(
    private val attributionResolver: AndroidUidAttributionResolver,
    private val rulesProvider: () -> List<FirewallRule>,
    private val monitorOnlyProvider: () -> Boolean,
    private val networkTransportProvider: () -> String
) : TunnelEngine {

    override val engineName: String =
        "LocalTunRelay (IPv4/IPv6 TCP + UDP forwarded via protected sockets)"
    override val supportsFullTcpForwarding: Boolean = true

    companion object {
        private const val MAX_TCP_SESSIONS = 256
        private const val MAX_UDP_SESSIONS = 128
        private const val MAX_DNS_CACHE_ENTRIES = 2048
        private const val TCP_MSS = 1360
        private const val CONNECT_TIMEOUT_MS = 5_000
        private const val UDP_IDLE_TIMEOUT_MS = 30_000
    }

    private data class SessionKey(
        val ipFamily: IpFamily,
        val protoNum: Int,
        val srcIp: String,
        val srcPort: Int,
        val dstIp: String,
        val dstPort: Int
    )

    private data class DnsCacheEntry(
        val hostname: String,
        val expiresAtMs: Long
    )

    private class TcpSession(
        val key: SessionKey,
        val pktTemplate: ParsedIpTransportPacket,
        val attribution: UidAttributionResult,
        @Volatile var hostname: String?,
        @Volatile var hostnameEvidence: HostnameEvidenceType,
        @Volatile var echObserved: Boolean,
        @Volatile var expectedClientSeq: Long,
        @Volatile var mySeq: Long,
        @Volatile var myAck: Long
    ) {
        val lock = Any()
        @Volatile var socket: Socket? = null
        @Volatile var socketOut: OutputStream? = null
        @Volatile var tlsInspected: Boolean = false
        @Volatile var closed: Boolean = false
        val lastActiveMs = System.currentTimeMillis()
    }

    private class UdpSession(
        val key: SessionKey,
        val pktTemplate: ParsedIpTransportPacket,
        val socket: DatagramSocket,
        val attribution: UidAttributionResult,
        @Volatile var hostname: String?,
        @Volatile var hostnameEvidence: HostnameEvidenceType
    ) {
        @Volatile var closed: Boolean = false
        @Volatile var lastActiveMs: Long = System.currentTimeMillis()
    }

    private val running = AtomicBoolean(false)
    private var readerThread: Thread? = null
    private var tunDescriptor: ParcelFileDescriptor? = null
    @Volatile
    private var tunOutStream: FileOutputStream? = null
    @Volatile
    private var activeCallbacks: TunnelCallbacks? = null
    private var executor: ExecutorService? = null
    private val ipIdCounter = AtomicInteger(1)

    private val dnsCache = ScopedDnsAssociationCache(MAX_DNS_CACHE_ENTRIES)
    private val tcpSessions = ConcurrentHashMap<SessionKey, TcpSession>()
    private val udpSessions = ConcurrentHashMap<SessionKey, UdpSession>()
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
        tunDescriptor = tunFd
        activeCallbacks = callbacks
        activeRulesSnapshot = rulesProvider().toList()
        executor = Executors.newCachedThreadPool()

        val initialState = if (monitorOnlyProvider()) {
            VpnEnforcementState.MONITORING
        } else {
            VpnEnforcementState.ACTIVE_ENFORCEMENT
        }
        callbacks.onStateChanged(initialState, engineName)

        readerThread = thread(start = true, name = "PrivacyChecker-TunLoop") {
            val input = FileInputStream(tunFd.fileDescriptor)
            val output = FileOutputStream(tunFd.fileDescriptor)
            tunOutStream = output
            val buffer = ByteArray(32_768)

            while (running.get()) {
                val readBytes = try {
                    input.read(buffer)
                } catch (_: Throwable) {
                    break
                }
                if (readBytes <= 0) continue
                val rawPacket = buffer.copyOf(readBytes)
                val parsed = PacketCodec.parse(rawPacket, readBytes) ?: continue
                when (parsed.protocolNumber) {
                    PacketCodec.PROTO_TCP -> handleTcpPacket(rawPacket, parsed, output, protector, callbacks)
                    PacketCodec.PROTO_UDP -> handleUdpPacket(rawPacket, parsed, output, protector, callbacks)
                }
            }
        }
        return initialState
    }

    override fun applyRules(revision: Long, rules: List<FirewallRule>): RuleApplyResult {
        val immutableSnapshot = rules.toList()
        if (!running.get()) {
            return RuleApplyResult(
                status = RuleApplyStatus.ENFORCEMENT_INTERRUPTED,
                acknowledgedRevision = acknowledgedRevision,
                activeConnectionScopeNote = "Local tunnel is not running.",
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
                activeConnectionScopeNote = "Existing matching TCP sessions terminated with RST, UDP sockets closed, and new connections evaluated."
            )
        } catch (t: Throwable) {
            RuleApplyResult(
                status = RuleApplyStatus.FAILED,
                acknowledgedRevision = acknowledgedRevision,
                activeConnectionScopeNote = "Kept previous effective rule snapshot (rev $acknowledgedRevision).",
                errorMessage = t.message ?: "Failed to apply rules"
            )
        }
    }

    override fun onRulesUpdated(rules: List<FirewallRule>) {
        activeRulesSnapshot = rules.toList()
        if (!running.get() || monitorOnlyProvider()) return
        val tunOut = tunOutStream ?: return
        val now = System.currentTimeMillis()
        val elapsed = SystemClock.elapsedRealtime()

        tcpSessions.values.forEach { session ->
            val eval = FirewallRuleEngine.evaluate(
                rules = activeRulesSnapshot,
                packageName = session.attribution.primaryPackageName,
                attributionStatus = session.attribution.status,
                destinationIp = session.key.dstIp,
                hostname = session.hostname,
                hostnameEvidence = session.hostnameEvidence,
                nowEpochMs = now,
                nowElapsedMs = elapsed,
                monitorOnly = false
            )
            if (eval.blocked) {
                terminateTcpSessionWithRst(
                    session = session,
                    tunOut = tunOut,
                    callbacks = activeCallbacks,
                    overrideDecision = eval.decision,
                    overrideReason = "Existing TCP flow terminated after rule update: ${eval.reason}",
                    ruleId = eval.matchedRuleId
                )
            }
        }

        udpSessions.values.forEach { session ->
            val eval = FirewallRuleEngine.evaluate(
                rules = rules,
                packageName = session.attribution.primaryPackageName,
                attributionStatus = session.attribution.status,
                destinationIp = session.key.dstIp,
                hostname = session.hostname,
                hostnameEvidence = session.hostnameEvidence,
                nowEpochMs = now,
                monitorOnly = false
            )
            if (eval.blocked) {
                closeUdpSession(session)
            }
        }
    }

    override fun stop() {
        running.set(false)
        tcpSessions.values.forEach { closeTcpSessionQuietly(it) }
        tcpSessions.clear()
        udpSessions.values.forEach { closeUdpSession(it) }
        udpSessions.clear()
        runCatching { tunDescriptor?.close() }
        tunDescriptor = null
        tunOutStream = null
        activeCallbacks = null
        readerThread?.interrupt()
        readerThread = null
        runCatching { executor?.shutdownNow() }
        executor = null
    }

    private fun handleUdpPacket(
        rawPacket: ByteArray,
        pkt: ParsedIpTransportPacket,
        tunOut: FileOutputStream,
        protector: SocketProtector,
        callbacks: TunnelCallbacks
    ) {
        val key = SessionKey(pkt.ipFamily, PacketCodec.PROTO_UDP, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort)
        val attribution = attributionResolver.attributeFlow(
            protocolNumber = PacketCodec.PROTO_UDP,
            localIp = pkt.srcIp,
            localPort = pkt.srcPort,
            remoteIp = pkt.dstIp,
            remotePort = pkt.dstPort
        )

        var hostname: String? = null
        var hostnameEvidence = HostnameEvidenceType.NONE
        if (pkt.dstPort == 53 && pkt.payloadLength >= 12) {
            val qname = DnsPacketParser.parseQueryName(rawPacket, pkt.payloadOffset, pkt.payloadLength)
            if (!qname.isNullOrBlank()) {
                hostname = qname.lowercase()
                hostnameEvidence = if (attribution.status == UidAttributionStatus.UNIQUE_OWNER && attribution.uid >= 0) {
                    HostnameEvidenceType.DNS_QUERY_ATTRIBUTED
                } else {
                    HostnameEvidenceType.DNS_CANDIDATE
                }
            }
        }
        if (hostname == null) {
            val scoped = lookupDnsCandidate(attribution.uid, pkt.dstIp)
            hostname = scoped.hostname
            hostnameEvidence = scoped.evidence
        }

        val eval = FirewallRuleEngine.evaluate(
            rules = activeRulesSnapshot,
            packageName = attribution.primaryPackageName,
            attributionStatus = attribution.status,
            destinationIp = pkt.dstIp,
            hostname = hostname,
            hostnameEvidence = hostnameEvidence,
            nowElapsedMs = SystemClock.elapsedRealtime(),
            monitorOnly = monitorOnlyProvider()
        )

        val reason = if (pkt.dstPort == 443 && hostname == null && !eval.blocked) {
            "${eval.reason} (UDP/443 probable QUIC: SNI/payload opaque without QUIC Initial decryption.)"
        } else {
            eval.reason
        }

        val now = System.currentTimeMillis()
        callbacks.onFlowObserved(
            FlowObservation(
                uid = attribution.uid,
                packageName = attribution.primaryPackageName,
                sharedPackages = attribution.sharedPackages,
                attributionStatus = attribution.status,
                protocol = TransportProtocol.UDP,
                ipFamily = pkt.ipFamily,
                sourceIp = pkt.srcIp,
                sourcePort = pkt.srcPort,
                destinationIp = pkt.dstIp,
                destinationPort = pkt.dstPort,
                hostname = hostname,
                hostnameEvidence = hostnameEvidence,
                decision = eval.decision,
                decisionReason = reason,
                ruleId = eval.matchedRuleId,
                bytesOut = rawPacket.size.toLong(),
                bytesIn = 0L,
                hitCount = 1L,
                windowStartEpochMs = now,
                windowEndEpochMs = now,
                networkTransport = networkTransportProvider()
            )
        )

        if (eval.blocked) {
            udpSessions.remove(key)?.let { closeUdpSession(it) }
            return
        }
        if (pkt.payloadLength <= 0) return

        val payloadCopy = rawPacket.copyOfRange(pkt.payloadOffset, pkt.payloadOffset + pkt.payloadLength)
        val exec = executor ?: return
        exec.execute {
            val session = getOrCreateUdpSession(key, pkt, attribution, hostname, hostnameEvidence, protector, tunOut, callbacks)
                ?: return@execute
            session.lastActiveMs = System.currentTimeMillis()
            runCatching {
                val targetAddr = InetAddress.getByAddress(pkt.dstIpBytes)
                session.socket.send(DatagramPacket(payloadCopy, payloadCopy.size, targetAddr, pkt.dstPort))
            }
        }
    }

    private fun getOrCreateUdpSession(
        key: SessionKey,
        pkt: ParsedIpTransportPacket,
        attribution: UidAttributionResult,
        hostname: String?,
        hostnameEvidence: HostnameEvidenceType,
        protector: SocketProtector,
        tunOut: FileOutputStream,
        callbacks: TunnelCallbacks
    ): UdpSession? {
        udpSessions[key]?.let { existing ->
            if (!existing.closed && !existing.socket.isClosed) return existing
            udpSessions.remove(key, existing)
        }

        if (udpSessions.size >= MAX_UDP_SESSIONS) {
            udpSessions.values.minByOrNull { it.lastActiveMs }?.let { closeUdpSession(it) }
        }

        val sock = runCatching { DatagramSocket() }.getOrNull() ?: return null
        if (!protector.protectDatagram(sock)) {
            runCatching { sock.close() }
            return null
        }
        sock.soTimeout = UDP_IDLE_TIMEOUT_MS
        val created = UdpSession(key, pkt, sock, attribution, hostname, hostnameEvidence)
        val prior = udpSessions.putIfAbsent(key, created)
        if (prior != null) {
            runCatching { sock.close() }
            return prior
        }

        executor?.execute {
            val recvBuf = ByteArray(4096)
            val dp = DatagramPacket(recvBuf, recvBuf.size)
            try {
                while (running.get() && !created.closed && !sock.isClosed) {
                    sock.receive(dp)
                    val len = dp.length
                    if (len <= 0) continue
                    created.lastActiveMs = System.currentTimeMillis()
                    val respData = recvBuf.copyOf(len)

                    if (pkt.dstPort == 53) {
                        DnsPacketParser.parseResponseAnswers(respData)?.let { ans ->
                            putDnsCandidate(attribution.uid, ans.resolvedIps, ans.qname, ans.ttlSeconds)
                            if (created.hostname == null) {
                                created.hostname = ans.qname
                                created.hostnameEvidence = if (attribution.status == UidAttributionStatus.UNIQUE_OWNER && attribution.uid >= 0) {
                                    HostnameEvidenceType.DNS_QUERY_ATTRIBUTED
                                } else {
                                    HostnameEvidenceType.DNS_CANDIDATE
                                }
                            }
                        }
                    }

                    val replyPacket = PacketCodec.buildUdpPacket(
                        ipFamily = pkt.ipFamily,
                        srcIpBytes = pkt.dstIpBytes,
                        srcPort = pkt.dstPort,
                        dstIpBytes = pkt.srcIpBytes,
                        dstPort = pkt.srcPort,
                        payload = respData,
                        payloadLength = len,
                        ipId = ipIdCounter.getAndIncrement()
                    )
                    writeToTun(tunOut, replyPacket)

                    val ts = System.currentTimeMillis()
                    callbacks.onFlowObserved(
                        FlowObservation(
                            uid = created.attribution.uid,
                            packageName = created.attribution.primaryPackageName,
                            sharedPackages = created.attribution.sharedPackages,
                            attributionStatus = created.attribution.status,
                            protocol = TransportProtocol.UDP,
                            ipFamily = pkt.ipFamily,
                            sourceIp = pkt.srcIp,
                            sourcePort = pkt.srcPort,
                            destinationIp = pkt.dstIp,
                            destinationPort = pkt.dstPort,
                            hostname = created.hostname,
                            hostnameEvidence = created.hostnameEvidence,
                            decision = if (monitorOnlyProvider()) FlowDecision.LOGGED_MONITOR_ONLY else FlowDecision.ALLOWED,
                            decisionReason = "Forwarded protected UDP response.",
                            bytesOut = 0L,
                            bytesIn = replyPacket.size.toLong(),
                            hitCount = 0L,
                            windowStartEpochMs = ts,
                            windowEndEpochMs = ts,
                            networkTransport = networkTransportProvider()
                        )
                    )
                }
            } catch (_: Throwable) {
                // Idle timeout or closed
            } finally {
                closeUdpSession(created)
            }
        }
        return created
    }

    private fun handleTcpPacket(
        rawPacket: ByteArray,
        pkt: ParsedIpTransportPacket,
        tunOut: FileOutputStream,
        protector: SocketProtector,
        callbacks: TunnelCallbacks
    ) {
        val key = SessionKey(pkt.ipFamily, PacketCodec.PROTO_TCP, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort)
        val isSyn = (pkt.tcpFlags and PacketCodec.TCP_SYN) != 0 && (pkt.tcpFlags and PacketCodec.TCP_ACK) == 0
        val isFin = (pkt.tcpFlags and PacketCodec.TCP_FIN) != 0
        val isRst = (pkt.tcpFlags and PacketCodec.TCP_RST) != 0

        if (isRst) {
            tcpSessions.remove(key)?.let { closeTcpSessionQuietly(it) }
            return
        }

        if (isSyn) {
            tcpSessions.remove(key)?.let { closeTcpSessionQuietly(it) }

            val attribution = attributionResolver.attributeFlow(
                protocolNumber = PacketCodec.PROTO_TCP,
                localIp = pkt.srcIp,
                localPort = pkt.srcPort,
                remoteIp = pkt.dstIp,
                remotePort = pkt.dstPort
            )
            val scoped = lookupDnsCandidate(attribution.uid, pkt.dstIp)
            val cachedHost = scoped.hostname
            val evidence = scoped.evidence
            val eval = FirewallRuleEngine.evaluate(
                rules = activeRulesSnapshot,
                packageName = attribution.primaryPackageName,
                attributionStatus = attribution.status,
                destinationIp = pkt.dstIp,
                hostname = cachedHost,
                hostnameEvidence = evidence,
                nowElapsedMs = SystemClock.elapsedRealtime(),
                monitorOnly = monitorOnlyProvider()
            )

            val now = System.currentTimeMillis()
            if (eval.blocked) {
                callbacks.onFlowObserved(
                    FlowObservation(
                        uid = attribution.uid,
                        packageName = attribution.primaryPackageName,
                        sharedPackages = attribution.sharedPackages,
                        attributionStatus = attribution.status,
                        protocol = TransportProtocol.TCP,
                        ipFamily = pkt.ipFamily,
                        sourceIp = pkt.srcIp,
                        sourcePort = pkt.srcPort,
                        destinationIp = pkt.dstIp,
                        destinationPort = pkt.dstPort,
                        hostname = cachedHost,
                        hostnameEvidence = evidence,
                        decision = eval.decision,
                        decisionReason = eval.reason,
                        ruleId = eval.matchedRuleId,
                        bytesOut = rawPacket.size.toLong(),
                        bytesIn = 0L,
                        hitCount = 1L,
                        windowStartEpochMs = now,
                        windowEndEpochMs = now,
                        networkTransport = networkTransportProvider()
                    )
                )
                val rst = PacketCodec.buildTcpPacket(
                    ipFamily = pkt.ipFamily,
                    srcIpBytes = pkt.dstIpBytes,
                    srcPort = pkt.dstPort,
                    dstIpBytes = pkt.srcIpBytes,
                    dstPort = pkt.srcPort,
                    seqNum = 0L,
                    ackNum = (pkt.tcpSeq + 1L) and 0xFFFFFFFFL,
                    flags = PacketCodec.TCP_RST or PacketCodec.TCP_ACK,
                    ipId = ipIdCounter.getAndIncrement()
                )
                writeToTun(tunOut, rst)
                return
            }

            if (tcpSessions.size >= MAX_TCP_SESSIONS) {
                tcpSessions.values.minByOrNull { it.lastActiveMs }?.let { closeTcpSessionQuietly(it) }
            }

            val initialSeq = ((System.nanoTime() xor key.hashCode().toLong()) and 0x7FFFFFFFL).coerceAtLeast(1L)
            val initialAck = (pkt.tcpSeq + 1L) and 0xFFFFFFFFL
            val session = TcpSession(
                key = key,
                pktTemplate = pkt,
                attribution = attribution,
                hostname = cachedHost,
                hostnameEvidence = evidence,
                echObserved = false,
                expectedClientSeq = initialAck,
                mySeq = initialSeq,
                myAck = initialAck
            )
            tcpSessions[key] = session

            executor?.execute {
                connectAndPumpTcpSession(session, rawPacket.size.toLong(), eval, tunOut, protector, callbacks)
            }
            return
        }

        val session = tcpSessions[key] ?: return
        val payloadBytes = if (pkt.payloadLength > 0) {
            rawPacket.copyOfRange(pkt.payloadOffset, pkt.payloadOffset + pkt.payloadLength)
        } else {
            ByteArray(0)
        }

        synchronized(session.lock) {
            if (session.closed) return

            if (payloadBytes.isNotEmpty()) {
                if (pkt.tcpSeq != session.expectedClientSeq) {
                    // Retransmit or out-of-order: re-ACK expected sequence so kernel stays synchronized.
                    val dupAck = PacketCodec.buildTcpPacket(
                        ipFamily = pkt.ipFamily,
                        srcIpBytes = pkt.dstIpBytes,
                        srcPort = pkt.dstPort,
                        dstIpBytes = pkt.srcIpBytes,
                        dstPort = pkt.srcPort,
                        seqNum = session.mySeq,
                        ackNum = session.myAck,
                        flags = PacketCodec.TCP_ACK,
                        ipId = ipIdCounter.getAndIncrement()
                    )
                    writeToTun(tunOut, dupAck)
                    return
                }

                var sniNewlyDiscovered = false
                if (!session.tlsInspected && payloadBytes.size >= 5) {
                    val tls = TlsClientHelloParser.extractSni(payloadBytes)
                    if (tls != null) {
                        session.tlsInspected = true
                        if (tls.echExtensionObserved) {
                            session.echObserved = true
                            if (tls.serverName != null) {
                                session.hostname = tls.serverName
                                session.hostnameEvidence = HostnameEvidenceType.TLS_OUTER_SNI_WITH_ECH
                            }
                        } else if (tls.serverName != null) {
                            session.hostname = tls.serverName
                            session.hostnameEvidence = HostnameEvidenceType.TLS_SNI
                            sniNewlyDiscovered = true
                        }
                    }
                }

                val eval = FirewallRuleEngine.evaluate(
                    rules = activeRulesSnapshot,
                    packageName = session.attribution.primaryPackageName,
                    attributionStatus = session.attribution.status,
                    destinationIp = pkt.dstIp,
                    hostname = session.hostname,
                    hostnameEvidence = session.hostnameEvidence,
                    nowElapsedMs = SystemClock.elapsedRealtime(),
                    monitorOnly = monitorOnlyProvider()
                )
                val reasonWithEch = if (session.echObserved) {
                    "${eval.reason} (ECH extension present. Inner hostname unverified; can also be GREASE.)"
                } else {
                    eval.reason
                }

                if (eval.blocked) {
                    val now = System.currentTimeMillis()
                    callbacks.onFlowObserved(
                        FlowObservation(
                            uid = session.attribution.uid,
                            packageName = session.attribution.primaryPackageName,
                            sharedPackages = session.attribution.sharedPackages,
                            attributionStatus = session.attribution.status,
                            protocol = TransportProtocol.TCP,
                            ipFamily = pkt.ipFamily,
                            sourceIp = pkt.srcIp,
                            sourcePort = pkt.srcPort,
                            destinationIp = pkt.dstIp,
                            destinationPort = pkt.dstPort,
                            hostname = session.hostname,
                            hostnameEvidence = session.hostnameEvidence,
                            decision = eval.decision,
                            decisionReason = reasonWithEch,
                            ruleId = eval.matchedRuleId,
                            bytesOut = rawPacket.size.toLong(),
                            bytesIn = 0L,
                            hitCount = 1L,
                            windowStartEpochMs = now,
                            windowEndEpochMs = now,
                            networkTransport = networkTransportProvider(),
                            echObserved = session.echObserved
                        )
                    )
                    sendTcpRstLocked(session, tunOut)
                    closeTcpSessionQuietly(session)
                    return
                }

                val outStream = session.socketOut
                if (outStream != null) {
                    val written = runCatching {
                        outStream.write(payloadBytes)
                        outStream.flush()
                        true
                    }.getOrDefault(false)
                    if (!written) {
                        sendTcpRstLocked(session, tunOut)
                        closeTcpSessionQuietly(session)
                        return
                    }
                }

                session.expectedClientSeq = (session.expectedClientSeq + payloadBytes.size.toLong()) and 0xFFFFFFFFL
                session.myAck = session.expectedClientSeq

                val ackPkt = PacketCodec.buildTcpPacket(
                    ipFamily = pkt.ipFamily,
                    srcIpBytes = pkt.dstIpBytes,
                    srcPort = pkt.dstPort,
                    dstIpBytes = pkt.srcIpBytes,
                    dstPort = pkt.srcPort,
                    seqNum = session.mySeq,
                    ackNum = session.myAck,
                    flags = PacketCodec.TCP_ACK,
                    ipId = ipIdCounter.getAndIncrement()
                )
                writeToTun(tunOut, ackPkt)

                val now = System.currentTimeMillis()
                callbacks.onFlowObserved(
                    FlowObservation(
                        uid = session.attribution.uid,
                        packageName = session.attribution.primaryPackageName,
                        sharedPackages = session.attribution.sharedPackages,
                        attributionStatus = session.attribution.status,
                        protocol = TransportProtocol.TCP,
                        ipFamily = pkt.ipFamily,
                        sourceIp = pkt.srcIp,
                        sourcePort = pkt.srcPort,
                        destinationIp = pkt.dstIp,
                        destinationPort = pkt.dstPort,
                        hostname = session.hostname,
                        hostnameEvidence = session.hostnameEvidence,
                        decision = eval.decision,
                        decisionReason = reasonWithEch,
                        ruleId = eval.matchedRuleId,
                        bytesOut = payloadBytes.size.toLong(),
                        bytesIn = 0L,
                        hitCount = if (sniNewlyDiscovered) 1L else 0L,
                        windowStartEpochMs = now,
                        windowEndEpochMs = now,
                        networkTransport = networkTransportProvider(),
                        echObserved = session.echObserved
                    )
                )
            }

            val seqForFin = (pkt.tcpSeq + payloadBytes.size.toLong()) and 0xFFFFFFFFL
            if (isFin && seqForFin == session.expectedClientSeq) {
                session.expectedClientSeq = (session.expectedClientSeq + 1L) and 0xFFFFFFFFL
                session.myAck = session.expectedClientSeq
                val ackFin = PacketCodec.buildTcpPacket(
                    ipFamily = pkt.ipFamily,
                    srcIpBytes = pkt.dstIpBytes,
                    srcPort = pkt.dstPort,
                    dstIpBytes = pkt.srcIpBytes,
                    dstPort = pkt.srcPort,
                    seqNum = session.mySeq,
                    ackNum = session.myAck,
                    flags = PacketCodec.TCP_ACK,
                    ipId = ipIdCounter.getAndIncrement()
                )
                writeToTun(tunOut, ackFin)
                runCatching { session.socket?.shutdownOutput() }
            }
        }
    }

    private fun connectAndPumpTcpSession(
        session: TcpSession,
        synPacketBytes: Long,
        initialEval: RuleEvaluationResult,
        tunOut: FileOutputStream,
        protector: SocketProtector,
        callbacks: TunnelCallbacks
    ) {
        val sock = Socket()
        try {
            if (!protector.protectSocket(sock)) {
                synchronized(session.lock) { sendTcpRstLocked(session, tunOut) }
                closeTcpSessionQuietly(session)
                return
            }
            sock.tcpNoDelay = true
            val targetAddr = InetSocketAddress(InetAddress.getByAddress(session.pktTemplate.dstIpBytes), session.key.dstPort)
            sock.connect(targetAddr, CONNECT_TIMEOUT_MS)

            synchronized(session.lock) {
                if (session.closed || !running.get()) {
                    runCatching { sock.close() }
                    return
                }
                session.socket = sock
                session.socketOut = sock.getOutputStream()
                val synAck = PacketCodec.buildTcpPacket(
                    ipFamily = session.pktTemplate.ipFamily,
                    srcIpBytes = session.pktTemplate.dstIpBytes,
                    srcPort = session.key.dstPort,
                    dstIpBytes = session.pktTemplate.srcIpBytes,
                    dstPort = session.key.srcPort,
                    seqNum = session.mySeq,
                    ackNum = session.myAck,
                    flags = PacketCodec.TCP_SYN or PacketCodec.TCP_ACK,
                    mssOption = TCP_MSS,
                    ipId = ipIdCounter.getAndIncrement()
                )
                session.mySeq = (session.mySeq + 1L) and 0xFFFFFFFFL
                writeToTun(tunOut, synAck)
            }

            val connectTs = System.currentTimeMillis()
            callbacks.onFlowObserved(
                FlowObservation(
                    uid = session.attribution.uid,
                    packageName = session.attribution.primaryPackageName,
                    sharedPackages = session.attribution.sharedPackages,
                    attributionStatus = session.attribution.status,
                    protocol = TransportProtocol.TCP,
                    ipFamily = session.pktTemplate.ipFamily,
                    sourceIp = session.key.srcIp,
                    sourcePort = session.key.srcPort,
                    destinationIp = session.key.dstIp,
                    destinationPort = session.key.dstPort,
                    hostname = session.hostname,
                    hostnameEvidence = session.hostnameEvidence,
                    decision = initialEval.decision,
                    decisionReason = initialEval.reason,
                    ruleId = initialEval.matchedRuleId,
                    bytesOut = synPacketBytes,
                    bytesIn = 0L,
                    hitCount = 1L,
                    windowStartEpochMs = connectTs,
                    windowEndEpochMs = connectTs,
                    networkTransport = networkTransportProvider()
                )
            )

            val inStream = sock.getInputStream()
            val readBuf = ByteArray(TCP_MSS)
            while (running.get() && !session.closed) {
                val n = inStream.read(readBuf)
                if (n == -1) {
                    synchronized(session.lock) {
                        if (!session.closed) {
                            val finPkt = PacketCodec.buildTcpPacket(
                                ipFamily = session.pktTemplate.ipFamily,
                                srcIpBytes = session.pktTemplate.dstIpBytes,
                                srcPort = session.key.dstPort,
                                dstIpBytes = session.pktTemplate.srcIpBytes,
                                dstPort = session.key.srcPort,
                                seqNum = session.mySeq,
                                ackNum = session.myAck,
                                flags = PacketCodec.TCP_FIN or PacketCodec.TCP_ACK,
                                ipId = ipIdCounter.getAndIncrement()
                            )
                            session.mySeq = (session.mySeq + 1L) and 0xFFFFFFFFL
                            writeToTun(tunOut, finPkt)
                        }
                    }
                    break
                }
                if (n > 0) {
                    synchronized(session.lock) {
                        if (session.closed) break
                        val dataPkt = PacketCodec.buildTcpPacket(
                            ipFamily = session.pktTemplate.ipFamily,
                            srcIpBytes = session.pktTemplate.dstIpBytes,
                            srcPort = session.key.dstPort,
                            dstIpBytes = session.pktTemplate.srcIpBytes,
                            dstPort = session.key.srcPort,
                            seqNum = session.mySeq,
                            ackNum = session.myAck,
                            flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
                            payload = readBuf,
                            payloadOffset = 0,
                            payloadLength = n,
                            ipId = ipIdCounter.getAndIncrement()
                        )
                        session.mySeq = (session.mySeq + n.toLong()) and 0xFFFFFFFFL
                        writeToTun(tunOut, dataPkt)
                    }

                    val ts = System.currentTimeMillis()
                    callbacks.onFlowObserved(
                        FlowObservation(
                            uid = session.attribution.uid,
                            packageName = session.attribution.primaryPackageName,
                            sharedPackages = session.attribution.sharedPackages,
                            attributionStatus = session.attribution.status,
                            protocol = TransportProtocol.TCP,
                            ipFamily = session.pktTemplate.ipFamily,
                            sourceIp = session.key.srcIp,
                            sourcePort = session.key.srcPort,
                            destinationIp = session.key.dstIp,
                            destinationPort = session.key.dstPort,
                            hostname = session.hostname,
                            hostnameEvidence = session.hostnameEvidence,
                            decision = if (monitorOnlyProvider()) FlowDecision.LOGGED_MONITOR_ONLY else FlowDecision.ALLOWED,
                            decisionReason = "Forwarded protected TCP response.",
                            bytesOut = 0L,
                            bytesIn = n.toLong(),
                            hitCount = 0L,
                            windowStartEpochMs = ts,
                            windowEndEpochMs = ts,
                            networkTransport = networkTransportProvider(),
                            echObserved = session.echObserved
                        )
                    )
                }
            }
        } catch (_: Throwable) {
            synchronized(session.lock) {
                if (!session.closed && running.get()) {
                    sendTcpRstLocked(session, tunOut)
                }
            }
        } finally {
            closeTcpSessionQuietly(session)
        }
    }

    private fun terminateTcpSessionWithRst(
        session: TcpSession,
        tunOut: FileOutputStream,
        callbacks: TunnelCallbacks?,
        overrideDecision: FlowDecision,
        overrideReason: String,
        ruleId: String?
    ) {
        synchronized(session.lock) {
            if (session.closed) return
            sendTcpRstLocked(session, tunOut)
        }
        closeTcpSessionQuietly(session)
        if (callbacks != null) {
            val now = System.currentTimeMillis()
            callbacks.onFlowObserved(
                FlowObservation(
                    uid = session.attribution.uid,
                    packageName = session.attribution.primaryPackageName,
                    sharedPackages = session.attribution.sharedPackages,
                    attributionStatus = session.attribution.status,
                    protocol = TransportProtocol.TCP,
                    ipFamily = session.pktTemplate.ipFamily,
                    sourceIp = session.key.srcIp,
                    sourcePort = session.key.srcPort,
                    destinationIp = session.key.dstIp,
                    destinationPort = session.key.dstPort,
                    hostname = session.hostname,
                    hostnameEvidence = session.hostnameEvidence,
                    decision = overrideDecision,
                    decisionReason = overrideReason,
                    ruleId = ruleId,
                    bytesOut = 0L,
                    bytesIn = 0L,
                    hitCount = 1L,
                    windowStartEpochMs = now,
                    windowEndEpochMs = now,
                    networkTransport = networkTransportProvider()
                )
            )
        }
    }

    private fun sendTcpRstLocked(session: TcpSession, tunOut: FileOutputStream) {
        val rst = PacketCodec.buildTcpPacket(
            ipFamily = session.pktTemplate.ipFamily,
            srcIpBytes = session.pktTemplate.dstIpBytes,
            srcPort = session.key.dstPort,
            dstIpBytes = session.pktTemplate.srcIpBytes,
            dstPort = session.key.srcPort,
            seqNum = session.mySeq,
            ackNum = session.myAck,
            flags = PacketCodec.TCP_RST or PacketCodec.TCP_ACK,
            ipId = ipIdCounter.getAndIncrement()
        )
        writeToTun(tunOut, rst)
    }

    private fun closeTcpSessionQuietly(session: TcpSession) {
        session.closed = true
        tcpSessions.remove(session.key, session)
        runCatching { session.socket?.close() }
        session.socket = null
        session.socketOut = null
    }

    private fun closeUdpSession(session: UdpSession) {
        session.closed = true
        udpSessions.remove(session.key, session)
        runCatching { session.socket.close() }
    }

    private fun writeToTun(tunOut: FileOutputStream, bytes: ByteArray) {
        synchronized(tunOut) {
            runCatching { tunOut.write(bytes) }
        }
    }

    override fun onSystemDnsUpdated(dnsIps: List<String>) {
        dnsCache.onNetworkTransition()
    }

    private fun lookupDnsCandidate(ownerUid: Int, ip: String): ScopedDnsLookupResult {
        val scoped = dnsCache.lookup(ownerUid, ip)
        if (scoped.evidence != HostnameEvidenceType.NONE) return scoped
        return if (ownerUid >= 0) dnsCache.lookup(-1, ip) else scoped
    }

    private fun putDnsCandidate(ownerUid: Int, ips: List<String>, hostname: String, ttlSeconds: Long) {
        ips.forEach { ip ->
            dnsCache.record(ownerUid = ownerUid, ip = ip, qname = hostname, ttlSeconds = ttlSeconds)
        }
    }
}
