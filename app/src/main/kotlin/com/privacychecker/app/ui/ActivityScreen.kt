package com.privacychecker.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.privacychecker.app.PrivacyAuditorUiState
import com.privacychecker.core.model.*

@Composable
fun ActivityScreen(
    state: PrivacyAuditorUiState,
    onStartMonitoring: () -> Unit,
    onStartFirewall: () -> Unit,
    onPauseResume: () -> Unit,
    onStopVpn: () -> Unit,
    onSelectComparisonApp: (String) -> Unit,
    onUpdateActionLabel: (String) -> Unit,
    onCompleteBaseline: () -> Unit = {},
    onApplyGuidedRule: (RuleTargetType, String, Int) -> Unit = { _, _, _ -> },
    onOpenGuidedSettings: (SettingsActionType, String) -> Unit = { _, _ -> },
    onRecordGuidedOutcome: (FeatureOutcomeStatus, String, Boolean) -> Unit = { _, _, _ -> },
    onUndoGuidedRule: () -> Unit = {},
    onKeepGuidedRule: () -> Unit = {},
    onCompleteRecovery: (FeatureOutcomeStatus) -> Unit = {},
    onCancelGuidedSession: () -> Unit = {},
    onExportGuidedSession: (GuidedSession) -> Unit = {},
    onUndo: () -> Unit = {}
) {
    var outcomeNotes by remember { mutableStateOf("") }
    var selectedTrialMinutes by remember { mutableIntStateOf(10) }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Text("Network Activity & Guided Test", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }

        item {
            VpnStatusBanner(
                vpnState = state.vpnState,
                vpnDetail = state.vpnDetail,
                networkTransport = state.networkTransport,
                firestackBundled = state.firestackBundled
            )
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(
                        text = "Engine Rule Sync: ${state.ruleApplyStatus.displayLabel} (configured rev ${state.configuredRuleRevision} / ack rev ${state.acknowledgedRuleRevision})",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text("Scope: ${state.activeConnectionScopeNote}", style = MaterialTheme.typography.bodySmall)
                    Text("Android Always-on Lockdown: ${state.lockdownStatus.displayLabel}", style = MaterialTheme.typography.bodySmall)
                    if (!state.lastEngineError.isNullOrBlank()) {
                        Text("Last engine error: ${state.lastEngineError}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }

        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onStartMonitoring) { Text("Monitor") }
                Button(onClick = onStartFirewall) { Text("Enforce Rules") }
                OutlinedButton(onClick = onPauseResume) {
                    Text(if (state.loggingPaused) "Resume" else "Pause")
                }
                OutlinedButton(onClick = onStopVpn) { Text("Stop") }
            }
        }

        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Blind-Spot & Scope Reminders", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(
                        "• Loopback (127.0.0.1 / Bridges-to-Self), Binder IPC, other profiles, and privileged system daemons bypass VpnService.\n" +
                            "• Encrypted payloads (TLS/QUIC/ECH) cannot reveal field values or ranking signals.\n" +
                            "• Unknown UID owner traffic is never attributed to the foreground app.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Guided Check (Before & After)", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    val session = state.activeGuidedSession
                    if (session == null) {
                        Text("Pick an app from Apps -> Controls -> Check a change, or start a guided check for the first visible non-system app:", style = MaterialTheme.typography.bodySmall)
                        val firstApp = state.apps.firstOrNull { !it.isSystemApp }
                        if (firstApp != null) {
                            Button(onClick = { onSelectComparisonApp(firstApp.packageName) }) {
                                Text("Check a change: ${firstApp.appLabel}")
                            }
                        }
                    } else {
                        Text("${session.appLabel} • ${session.phase.displayLabel}", fontWeight = FontWeight.SemiBold)
                        Text(
                            "Baseline: v${session.baselineAppVersion} | ${session.baselineNetworkTransport} | ${session.baselineCoverageLabel} | ${session.baselineFlowCount} flow(s)",
                            style = MaterialTheme.typography.bodySmall
                        )
                        when (session.phase) {
                            GuidedSessionPhase.BASELINE -> {
                                OutlinedTextField(
                                    value = session.actionLabel,
                                    onValueChange = onUpdateActionLabel,
                                    label = { Text("Action to test (e.g. open Explore or send message)") },
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Text("1. Perform '${session.actionLabel}' in ${session.appLabel} as your baseline, then mark it complete.", style = MaterialTheme.typography.bodySmall)
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(onClick = onCompleteBaseline) { Text("Baseline Action Complete") }
                                    OutlinedButton(onClick = onCancelGuidedSession) { Text("Cancel") }
                                }
                            }
                            GuidedSessionPhase.CHANGE_APPLIED -> {
                                Text("2. Apply one temporary firewall rule (default 10m) or open Android settings:", style = MaterialTheme.typography.bodySmall)
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(5, 10, 15, 30).forEach { mins ->
                                        FilterChip(
                                            selected = selectedTrialMinutes == mins,
                                            onClick = { selectedTrialMinutes = mins },
                                            label = { Text("${mins}m") }
                                        )
                                    }
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(onClick = {
                                        onApplyGuidedRule(RuleTargetType.APP_OFFLINE, session.packageName, selectedTrialMinutes)
                                    }) {
                                        Text("Offline ${selectedTrialMinutes}m")
                                    }
                                    val candidateHost = state.recentFlows
                                        .firstOrNull { it.packageName == session.packageName && !it.hostname.isNullOrBlank() }
                                        ?.hostname
                                    if (candidateHost != null) {
                                        OutlinedButton(onClick = {
                                            onApplyGuidedRule(RuleTargetType.EXACT_HOST, candidateHost, selectedTrialMinutes)
                                        }) {
                                            Text("Block $candidateHost")
                                        }
                                    }
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(onClick = { onOpenGuidedSettings(SettingsActionType.APP_DETAILS, "App Details") }) {
                                        Text("Open App Settings")
                                    }
                                    OutlinedButton(onClick = onCancelGuidedSession) { Text("Cancel") }
                                }
                            }
                            GuidedSessionPhase.REPEAT_ACTION -> {
                                Text("Change applied: ${session.actualChangeResult}", style = MaterialTheme.typography.bodySmall)
                                Text("3. Repeat '${session.actionLabel}' in ${session.appLabel}, then report whether the feature worked:", style = MaterialTheme.typography.bodySmall)
                                OutlinedTextField(
                                    value = outcomeNotes,
                                    onValueChange = { outcomeNotes = it },
                                    label = { Text("Observed feature notes") },
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Button(onClick = { onRecordGuidedOutcome(FeatureOutcomeStatus.WORKING, outcomeNotes, false) }) { Text("Worked") }
                                    OutlinedButton(onClick = { onRecordGuidedOutcome(FeatureOutcomeStatus.DEGRADED, outcomeNotes, false) }) { Text("Degraded") }
                                    OutlinedButton(onClick = { onRecordGuidedOutcome(FeatureOutcomeStatus.BROKEN, outcomeNotes, false) }) { Text("Stopped") }
                                }
                                OutlinedButton(onClick = { onRecordGuidedOutcome(FeatureOutcomeStatus.NOT_TESTED, outcomeNotes, true) }) {
                                    Text("Log & Repeat Again")
                                }
                            }
                            GuidedSessionPhase.REVIEW -> {
                                Text(
                                    "4. Review: Baseline ${session.baselineFlowCount} flow(s) (${session.baselineBytesOut}B) -> Repeat ${session.repeatFlowCount} flow(s) (${session.repeatBytesOut}B), Matched blocks=${session.repeatMatchedBlockedCount}, Unresolved=${session.repeatUnresolvedCount}",
                                    style = MaterialTheme.typography.bodySmall
                                )
                                session.compatibilityWarnings.forEach { warn ->
                                    Text("⚠ $warn", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary)
                                }
                                Text(session.buildPlainLanguageReceipt(), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Medium)
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    if (session.changeKind == GuidedChangeKind.FIREWALL_RULE) {
                                        Button(onClick = onUndoGuidedRule) { Text("Undo Rule") }
                                        OutlinedButton(onClick = onKeepGuidedRule) { Text("Keep Rule") }
                                    } else {
                                        OutlinedButton(onClick = { onOpenGuidedSettings(session.settingsActionType, "Re-open Settings") }) {
                                            Text("Re-open Settings")
                                        }
                                        Button(onClick = { onCompleteRecovery(session.userFeatureOutcome) }) { Text("Finish Receipt") }
                                    }
                                }
                            }
                            GuidedSessionPhase.CONFIRM_RECOVERY -> {
                                Text("5. Rule undone. Repeat '${session.actionLabel}' briefly and confirm recovery:", style = MaterialTheme.typography.bodySmall)
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(onClick = { onCompleteRecovery(FeatureOutcomeStatus.WORKING) }) { Text("Recovered (Working)") }
                                    OutlinedButton(onClick = { onCompleteRecovery(FeatureOutcomeStatus.BROKEN) }) { Text("Still Broken") }
                                }
                            }
                            else -> {
                                Text(session.buildPlainLanguageReceipt(), style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }
        }

        if (state.guidedSessions.isNotEmpty()) {
            item {
                Text("Session Receipts (${state.guidedSessions.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            }
            items(state.guidedSessions.take(10), key = { it.sessionId }) { sess ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text("${sess.appLabel} • ${sess.phase.displayLabel}", fontWeight = FontWeight.SemiBold)
                            Text(sess.actionLabel, style = MaterialTheme.typography.labelSmall)
                        }
                        Text(
                            "${EvidenceOrigin.SYSTEM_REPORTED.displayLabel}: v${sess.baselineAppVersion} (${sess.baselineNetworkTransport}) | " +
                                "${EvidenceOrigin.FIREWALL_OBSERVED.displayLabel}: blocks=${sess.repeatMatchedBlockedCount}, unresolved=${sess.repeatUnresolvedCount} | " +
                                "${EvidenceOrigin.USER_REPORTED.displayLabel}: ${sess.userFeatureOutcome.displayLabel}",
                            style = MaterialTheme.typography.labelSmall
                        )
                        Text(sess.buildPlainLanguageReceipt(), style = MaterialTheme.typography.bodySmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = { onExportGuidedSession(sess) }) {
                                Text("Export Redacted Receipt")
                            }
                        }
                    }
                }
            }
        }

        item {
            val totalWithheldHits = state.recentFlows.filter { it.decision.name.startsWith("BLOCKED") }.sumOf { it.hitCount }
            val totalWithheldBytes = state.recentFlows.filter { it.decision.name.startsWith("BLOCKED") }.sumOf { it.bytesOut }
            Text(
                "Aggregated Flow Events (${state.recentFlows.size}) • Withheld: $totalWithheldHits hit(s), ${totalWithheldBytes}B",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
        }

        items(state.recentFlows, key = { "${it.id}-${it.uid}-${it.destinationIp}-${it.destinationPort}-${it.decision}" }) { flow ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(flow.packageName ?: "Unknown owner (UID ${flow.uid})", fontWeight = FontWeight.SemiBold)
                        EvidenceBadge(EvidenceSource.OBSERVED_CONNECTION)
                    }
                    Text("${flow.protocol.name}/${flow.ipFamily.name} -> ${flow.hostname ?: flow.destinationIp}:${flow.destinationPort}", style = MaterialTheme.typography.bodySmall)
                    Text("Hostname evidence: ${flow.hostnameEvidence.displayLabel} | Attribution: ${flow.attributionStatus.displayLabel}", style = MaterialTheme.typography.bodySmall)
                    Text("Decision: ${flow.decision.displayLabel} — ${flow.decisionReason}", style = MaterialTheme.typography.bodySmall)
                    if (flow.echObserved || flow.hostnameEvidence == HostnameEvidenceType.TLS_OUTER_SNI_WITH_ECH) {
                        Text(
                            "ECH extension present. Inner hostname unverified (outer SNI cannot confirm inner host; can also be GREASE).",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.tertiary
                        )
                    }
                    Text("Hits: ${flow.hitCount} | Out ${flow.bytesOut}B / In ${flow.bytesIn}B", style = MaterialTheme.typography.labelSmall)
                }
            }
        }
    }
}
