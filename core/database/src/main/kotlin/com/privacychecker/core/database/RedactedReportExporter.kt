package com.privacychecker.core.database

import com.privacychecker.core.model.DiagnosticExportOptions
import com.privacychecker.core.model.DiagnosticSupportReport
import com.privacychecker.core.model.DiagnosticTransitionSummary
import com.privacychecker.core.model.ExportRedactionOptions
import com.privacychecker.core.model.FlowObservation
import com.privacychecker.core.model.GuidedSession
import com.privacychecker.core.model.HealthTransitionEvent
import com.privacychecker.core.model.ProtectionHealthSummary
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

@Serializable
data class RedactedFlowReportItem(
    val packageName: String,
    val attributionStatus: String,
    val protocol: String,
    val ipFamily: String,
    val sourceIp: String,
    val destinationIp: String,
    val destinationPort: Int,
    val hostname: String?,
    val hostnameEvidence: String,
    val decision: String,
    val decisionReason: String,
    val bytesOut: Long,
    val bytesIn: Long,
    val hitCount: Long,
    val timeWindowLabel: String,
    val encryptedPayloadNote: String
)

@Serializable
data class RedactedAuditReport(
    val exportedAtLabel: String,
    val redactionOptions: ExportRedactionOptions,
    val totalAggregatedFlows: Int,
    val flows: List<RedactedFlowReportItem>
)

@Serializable
data class RedactedGuidedSessionReport(
    val exportedAtLabel: String,
    val sessionId: String,
    val packageName: String,
    val appLabel: String,
    val actionLabel: String,
    val phase: String,
    val changeKind: String?,
    val intendedChangeDescription: String,
    val actualChangeResult: String,
    val baselineAppVersion: String,
    val baselineNetworkTransport: String,
    val baselineCoverageLabel: String,
    val baselineFlowCount: Int,
    val repeatAppVersion: String?,
    val repeatNetworkTransport: String?,
    val repeatCoverageLabel: String?,
    val repeatFlowCount: Int,
    val repeatMatchedBlockedCount: Int,
    val repeatUnresolvedCount: Int,
    val repeatUnknownOwnerCount: Int,
    val userFeatureOutcome: String,
    val compatibilityWarnings: List<String>,
    val plainLanguageReceipt: String,
    val windowLabel: String
)

object RedactedReportExporter {
    private val json = Json { prettyPrint = true }

    fun buildReportJson(
        flows: List<FlowObservation>,
        options: ExportRedactionOptions = ExportRedactionOptions(),
        exportedAtEpochMs: Long = System.currentTimeMillis()
    ): String {
        val items = flows.map { flow ->
            RedactedFlowReportItem(
                packageName = flow.packageName ?: "<unknown-owner-uid-${flow.uid}>",
                attributionStatus = flow.attributionStatus.displayLabel,
                protocol = flow.protocol.name,
                ipFamily = flow.ipFamily.name,
                sourceIp = if (options.redactLocalIps) "[REDACTED_LOCAL_IP]" else flow.sourceIp,
                destinationIp = if (options.redactDestinations) redactIp(flow.destinationIp) else flow.destinationIp,
                destinationPort = flow.destinationPort,
                hostname = if (options.redactDestinations) {
                    flow.hostname?.let { "[REDACTED_HOST]" }
                } else {
                    flow.hostname
                },
                hostnameEvidence = flow.hostnameEvidence.displayLabel,
                decision = flow.decision.displayLabel,
                decisionReason = flow.decisionReason,
                bytesOut = flow.bytesOut,
                bytesIn = flow.bytesIn,
                hitCount = flow.hitCount,
                timeWindowLabel = if (options.redactTimestamps) {
                    "[REDACTED_TIMESTAMP]"
                } else {
                    "${flow.windowStartEpochMs}..${flow.windowEndEpochMs}"
                },
                encryptedPayloadNote = flow.encryptedPayloadBlindSpotNote
            )
        }
        val report = RedactedAuditReport(
            exportedAtLabel = if (options.redactTimestamps) "[REDACTED_TIMESTAMP]" else exportedAtEpochMs.toString(),
            redactionOptions = options,
            totalAggregatedFlows = items.size,
            flows = items
        )
        return json.encodeToString(report)
    }

    /**
     * Opt-in redacted export for a single guided before-and-after session receipt.
     * Omits full app inventories and unnecessary hostnames/timestamps by default.
     */
    fun buildGuidedSessionReportJson(
        session: GuidedSession,
        options: ExportRedactionOptions = ExportRedactionOptions(),
        exportedAtEpochMs: Long = System.currentTimeMillis()
    ): String {
        val rawReceipt = session.buildPlainLanguageReceipt()
        val safeIntended = if (options.redactDestinations && session.changeKind?.name == "FIREWALL_RULE") {
            session.intendedChangeDescription.replace(Regex("target=[^,\\s)]+"), "target=[REDACTED_TARGET]")
        } else {
            session.intendedChangeDescription
        }
        val windowLabel = if (options.redactTimestamps) {
            "[REDACTED_TIMESTAMP]"
        } else {
            "${session.createdAtEpochMs}..${session.updatedAtEpochMs}"
        }
        val report = RedactedGuidedSessionReport(
            exportedAtLabel = if (options.redactTimestamps) "[REDACTED_TIMESTAMP]" else exportedAtEpochMs.toString(),
            sessionId = session.sessionId,
            packageName = session.packageName,
            appLabel = session.appLabel,
            actionLabel = session.actionLabel,
            phase = session.phase.displayLabel,
            changeKind = session.changeKind?.displayLabel,
            intendedChangeDescription = safeIntended,
            actualChangeResult = session.actualChangeResult,
            baselineAppVersion = session.baselineAppVersion,
            baselineNetworkTransport = session.baselineNetworkTransport,
            baselineCoverageLabel = session.baselineCoverageLabel,
            baselineFlowCount = session.baselineFlowCount,
            repeatAppVersion = session.repeatAppVersion,
            repeatNetworkTransport = session.repeatNetworkTransport,
            repeatCoverageLabel = session.repeatCoverageLabel,
            repeatFlowCount = session.repeatFlowCount,
            repeatMatchedBlockedCount = session.repeatMatchedBlockedCount,
            repeatUnresolvedCount = session.repeatUnresolvedCount,
            repeatUnknownOwnerCount = session.repeatUnknownOwnerCount,
            userFeatureOutcome = session.userFeatureOutcome.displayLabel,
            compatibilityWarnings = session.compatibilityWarnings,
            plainLanguageReceipt = rawReceipt,
            windowLabel = windowLabel
        )
        return json.encodeToString(report)
    }

    /**
     * Privacy-safe diagnostic export: excludes app inventory, raw hostnames/IPs,
     * traffic contents, precise timestamps, account details, and device identifiers.
     */
    fun buildDiagnosticReportJson(
        appVersionName: String,
        appVersionCode: Long,
        osMajorVersion: Int,
        sdkInt: Int,
        buildVariant: String,
        health: ProtectionHealthSummary,
        flows: List<FlowObservation>,
        transitions: List<HealthTransitionEvent>,
        options: DiagnosticExportOptions = DiagnosticExportOptions()
    ): String {
        val allowed = flows.filter { !it.decision.name.startsWith("BLOCKED") }.sumOf { it.hitCount }
        val blocked = flows.filter { it.decision.name.startsWith("BLOCKED") }.sumOf { it.hitCount }
        val report = DiagnosticSupportReport(
            appVersionName = appVersionName,
            appVersionCode = appVersionCode,
            osMajorVersion = osMajorVersion,
            sdkInt = sdkInt,
            buildVariant = buildVariant,
            engineName = if (options.includeEngineAndCoverage) health.engineName else "[OMITTED_BY_USER]",
            vpnState = health.vpnState.displayLabel,
            lockdownStatus = health.lockdownStatus.displayLabel,
            activeRuleCount = health.activeRuleCount,
            coverageSummary = if (options.includeEngineAndCoverage) {
                "${health.profileScope} | ${health.trafficFamiliesScope} | ${health.lanScope}"
            } else {
                "[OMITTED_BY_USER]"
            },
            aggregateAllowedFlows = if (options.includeAggregateCounters) allowed else 0L,
            aggregateBlockedFlows = if (options.includeAggregateCounters) blocked else 0L,
            aggregateUnknownOwnerFlows = if (options.includeAggregateCounters) health.attributionGapCount else 0L,
            aggregateUnresolvedHostFlows = if (options.includeAggregateCounters) health.unresolvedHostCount else 0L,
            droppedDiagnosticsCount = if (options.includeAggregateCounters) health.droppedDiagnosticsCount else 0L,
            transitionSummaries = if (options.includeTransitionReasonCodes) {
                transitions.map {
                    DiagnosticTransitionSummary(
                        reasonCode = it.reasonCode.name,
                        vpnState = it.vpnState.name,
                        occurrenceCount = it.occurrenceCount
                    )
                }
            } else {
                emptyList()
            }
        )
        return json.encodeToString(report)
    }

    private fun redactIp(ip: String): String {
        return if (ip.contains(':')) {
            val parts = ip.split(':').filter { it.isNotEmpty() }
            if (ip.startsWith("::") || parts.isEmpty()) {
                "[REDACTED_IPV6]"
            } else {
                "${parts.take(2).joinToString(":")}::/32[REDACTED]"
            }
        } else {
            val parts = ip.split('.')
            if (parts.size == 4) "${parts[0]}.${parts[1]}.x.x" else "[REDACTED_IP]"
        }
    }
}
