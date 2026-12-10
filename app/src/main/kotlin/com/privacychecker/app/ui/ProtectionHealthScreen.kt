package com.privacychecker.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.privacychecker.app.PrivacyAuditorUiState
import com.privacychecker.core.model.*

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProtectionHealthScreen(
    state: PrivacyAuditorUiState,
    diagnosticPreviewJson: String,
    diagnosticOptions: DiagnosticExportOptions,
    onUpdateDiagnosticOptions: (DiagnosticExportOptions) -> Unit,
    onExportDiagnostic: () -> Unit,
    onResumeVpn: () -> Unit,
    onOpenAndroidVpnSettings: () -> Unit,
    onResetCorruptedRules: () -> Unit,
    onBack: () -> Unit
) {
    val health = state.protectionHealth
    var confirmResetRules by remember { mutableStateOf(false) }

    if (confirmResetRules) {
        AlertDialog(
            onDismissRequest = { confirmResetRules = false },
            title = { Text("Reset firewall rules only?") },
            text = {
                Text(
                    "Impact summary: This clears your ${state.rules.size} configured firewall rule(s) while keeping your flow history, session receipts, and app inventory intact."
                )
            },
            confirmButton = {
                Button(onClick = {
                    confirmResetRules = false
                    onResetCorruptedRules()
                }) { Text("Reset Rules") }
            },
            dismissButton = {
                OutlinedButton(onClick = { confirmResetRules = false }) { Text("Cancel") }
            }
        )
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            TopAppBar(
                title = { Text("Protection Health") },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    scrolledContainerColor = MaterialTheme.colorScheme.surface
                ),
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { pad ->
        LazyColumn(
            modifier = Modifier
                .padding(pad)
                .fillMaxSize()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = when {
                            health.vpnState == VpnEnforcementState.ACTIVE_ENFORCEMENT && health.engineAvailable ->
                                MaterialTheme.colorScheme.primaryContainer
                            health.vpnState == VpnEnforcementState.STOPPED || !health.engineAvailable ->
                                MaterialTheme.colorScheme.errorContainer
                            else -> MaterialTheme.colorScheme.tertiaryContainer
                        }
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(health.headline, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text("Tunnel state: ${health.vpnState.displayLabel}", style = MaterialTheme.typography.bodySmall)
                        Text(
                            "Forwarding engine: ${health.engineName} (${if (health.engineAvailable) "Available" else "Unavailable"})",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text(
                            "Android Always-on Lockdown: ${health.lockdownStatus.displayLabel} (separate from local engine enforcement)",
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (!health.lastDegradationReason.isNullOrBlank()) {
                            Text("Last degradation: ${health.lastDegradationReason}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }

            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Rule Jurisdiction & Status", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                        Text(
                            "Active rules: ${health.activeRuleCount} | Sync: ${health.ruleApplyStatus.displayLabel} (configured rev ${health.configuredRuleRevision} / ack rev ${health.acknowledgedRuleRevision})",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text("Profile scope: ${health.profileScope}", style = MaterialTheme.typography.bodySmall)
                        Text("Traffic scope: ${health.trafficFamiliesScope} (${health.lanScope})", style = MaterialTheme.typography.bodySmall)
                        Text(
                            "Evaluation gaps: ${health.attributionGapCount} unknown-owner flow(s) and ${health.unresolvedHostCount} unresolved-host flow(s) could not match app/domain rules.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text(
                            "Diagnostics queue drops: ${health.droppedDiagnosticsCount} (full statistics queue never alters enforcement).",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }

            health.coverageBreakdown?.let { cov ->
                item {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Coverage Breakdown", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            Text("Routed traffic: ${cov.routedTrafficScope}", style = MaterialTheme.typography.bodySmall)
                            Text("Observed attribution: ${cov.observedAttributionSummary}", style = MaterialTheme.typography.bodySmall)
                            Text("Excluded routes: ${cov.excludedRoutesSummary}", style = MaterialTheme.typography.bodySmall)
                            Text("Current profile: ${cov.currentProfileSummary}", style = MaterialTheme.typography.bodySmall)
                            Text("Work profile: ${cov.workProfileStatus}", style = MaterialTheme.typography.bodySmall)
                            Text("Private Space: ${cov.privateSpaceStatus}", style = MaterialTheme.typography.bodySmall)
                            Text("Unavailable paths: ${cov.unavailablePathsSummary}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }

            if (health.capabilityStatuses.isNotEmpty()) {
                item {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("Device Capability Status", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            health.capabilityStatuses.forEach { cap ->
                                Text("${cap.feature}: ${cap.status.displayLabel}", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                                Text(cap.detail, style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
            }

            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Contextual Recovery Actions", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                        if (health.actionGuidance.isNotBlank()) {
                            Text(health.actionGuidance, style = MaterialTheme.typography.bodySmall)
                        }
                        if (health.lockdownStatus == SystemVpnLockdownStatus.ENABLED && health.vpnState == VpnEnforcementState.STOPPED) {
                            Text(
                                "Android Lockdown ('Block connections without VPN') is active while PrivacyChecker is stopped. Open Android VPN settings to reconnect or disable Lockdown if you need connectivity.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.tertiary
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (state.loggingPaused) {
                                Button(onClick = onResumeVpn) { Text("Resume") }
                            }
                            OutlinedButton(onClick = onOpenAndroidVpnSettings) {
                                Text("Android VPN Settings")
                            }
                            OutlinedButton(onClick = { confirmResetRules = true }) {
                                Text("Reset Rules Only")
                            }
                        }
                    }
                }
            }

            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Privacy-Safe Diagnostic Preview & Export", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                        Text(
                            "Excludes app inventory, raw hostnames/IPs, traffic contents, precise timestamps, and device identifiers by default.",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Row {
                            Checkbox(
                                checked = diagnosticOptions.includeTransitionReasonCodes,
                                onCheckedChange = { onUpdateDiagnosticOptions(diagnosticOptions.copy(includeTransitionReasonCodes = it)) }
                            )
                            Text("Include transition reason codes", modifier = Modifier.padding(top = 12.dp))
                        }
                        Row {
                            Checkbox(
                                checked = diagnosticOptions.includeAggregateCounters,
                                onCheckedChange = { onUpdateDiagnosticOptions(diagnosticOptions.copy(includeAggregateCounters = it)) }
                            )
                            Text("Include aggregate counters", modifier = Modifier.padding(top = 12.dp))
                        }
                        Row {
                            Checkbox(
                                checked = diagnosticOptions.includeEngineAndCoverage,
                                onCheckedChange = { onUpdateDiagnosticOptions(diagnosticOptions.copy(includeEngineAndCoverage = it)) }
                            )
                            Text("Include engine & coverage scope", modifier = Modifier.padding(top = 12.dp))
                        }
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceVariant,
                            shape = MaterialTheme.shapes.small,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = diagnosticPreviewJson,
                                style = MaterialTheme.typography.labelSmall,
                                modifier = Modifier.padding(8.dp)
                            )
                        }
                        Button(onClick = onExportDiagnostic) {
                            Text("Export Diagnostic JSON (SAF Picker)")
                        }
                    }
                }
            }

            item {
                Text("Aggregated Transitions (${state.healthTransitions.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            }
            if (state.healthTransitions.isEmpty()) {
                item {
                    Text("No VPN or engine transitions recorded yet.", style = MaterialTheme.typography.bodySmall)
                }
            } else {
                items(state.healthTransitions, key = { it.id }) { evt ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                "${evt.reasonCode.displayLabel} • ${evt.vpnState.displayLabel} (x${evt.occurrenceCount})",
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(evt.detail, style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        }
    }
}
