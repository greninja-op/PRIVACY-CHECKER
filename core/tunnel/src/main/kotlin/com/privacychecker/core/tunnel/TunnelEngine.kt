package com.privacychecker.core.tunnel

import android.os.ParcelFileDescriptor
import com.privacychecker.core.model.FirewallRule
import com.privacychecker.core.model.FlowObservation
import com.privacychecker.core.model.RuleApplyStatus
import com.privacychecker.core.model.VpnEnforcementState
import java.net.DatagramSocket
import java.net.Socket

data class RuleApplyResult(
    val status: RuleApplyStatus,
    val acknowledgedRevision: Long,
    val activeConnectionScopeNote: String,
    val errorMessage: String? = null
)

/**
 * Narrow app-owned interface separating lifecycle, counters, attribution, and rule decisions
 * from the underlying forwarding engine (Firestack or LocalSocketProxy fallback).
 */
interface TunnelEngine {
    val engineName: String
    val supportsFullTcpForwarding: Boolean

    fun start(
        tunFd: ParcelFileDescriptor,
        protector: SocketProtector,
        callbacks: TunnelCallbacks
    ): VpnEnforcementState

    fun applyRules(revision: Long, rules: List<FirewallRule>): RuleApplyResult {
        onRulesUpdated(rules)
        return RuleApplyResult(
            status = RuleApplyStatus.ACTIVE,
            acknowledgedRevision = revision,
            activeConnectionScopeNote = "New connections evaluated against revision $revision."
        )
    }

    fun onRulesUpdated(rules: List<FirewallRule>) {}

    fun onSystemDnsUpdated(dnsIps: List<String>) {}

    fun stop()
}

interface SocketProtector {
    fun protectSocket(socket: Socket): Boolean
    fun protectDatagram(socket: DatagramSocket): Boolean
    fun protectFd(fd: Int): Boolean
}

interface TunnelCallbacks {
    fun onFlowObserved(observation: FlowObservation)
    fun onStateChanged(state: VpnEnforcementState, detail: String)
}
