package com.privacychecker.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.privacychecker.app.PrivacyAuditorUiState
import com.privacychecker.core.model.ExportRedactionOptions
import com.privacychecker.core.model.VpnEnforcementState

@Composable
fun SettingsScreen(
    state: PrivacyAuditorUiState,
    onSetRetention: (Int) -> Unit,
    onTogglePause: () -> Unit,
    onClearHistory: () -> Unit,
    onToggleBypassLan: (Boolean) -> Unit,
    onUpdateRedaction: (ExportRedactionOptions) -> Unit,
    onExportReport: () -> Unit,
    onOpenSystemVpnSettings: () -> Unit,
    onOpenHealthDiagnostics: () -> Unit = {},
    onToggleInternalsRefresh: (Boolean) -> Unit = {},
    motionMode: MotionMode = MotionMode.SYSTEM,
    onSetMotionMode: (MotionMode) -> Unit = {}
) {
    var optInInternalsRefresh by remember { mutableStateOf(false) }
    var confirmClearHistory by remember { mutableStateOf(false) }

    if (confirmClearHistory) {
        AlertDialog(
            onDismissRequest = { confirmClearHistory = false },
            title = { Text("Clear flow history?") },
            text = { Text("This deletes observed flow metadata, diagnostics, and session receipts. Your firewall rules and exported files are kept.") },
            confirmButton = {
                Button(onClick = {
                    confirmClearHistory = false
                    onClearHistory()
                }) { Text("Clear History") }
            },
            dismissButton = {
                OutlinedButton(onClick = { confirmClearHistory = false }) { Text("Cancel") }
            }
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text("Settings, Retention & Safe Export", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Flow Retention Window (${state.retentionHours}h)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(6, 24, 72).forEach { hrs ->
                            FilterChip(
                                selected = state.retentionHours == hrs,
                                onClick = { onSetRetention(hrs) },
                                label = { Text("${hrs}h") }
                            )
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            enabled = state.vpnState != VpnEnforcementState.STOPPED,
                            onClick = onTogglePause
                        ) {
                            Text(if (state.loggingPaused) "Resume Logging" else "Pause Logging")
                        }
                        OutlinedButton(onClick = { confirmClearHistory = true }) {
                            Text("Clear History")
                        }
                    }
                    Text(
                        "Clear History erases flow metadata, diagnostics, and session receipts; your firewall rules and previously exported files are preserved.",
                        style = MaterialTheme.typography.labelSmall
                    )
                    Row {
                        Checkbox(
                            checked = state.bypassLan,
                            onCheckedChange = onToggleBypassLan
                        )
                        Text(
                            "Bypass local LAN subnets (API 33+). Leave OFF to audit/block local test endpoints (e.g. 192.168.x.x).",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(top = 8.dp)
                        )
                    }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))
                    Text("Display Motion (${motionMode.displayLabel})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(
                        "Respects Android's system animator scale at zero regardless of mode.",
                        style = MaterialTheme.typography.labelSmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MotionMode.entries.forEach { mode ->
                            FilterChip(
                                selected = motionMode == mode,
                                onClick = { onSetMotionMode(mode) },
                                label = { Text(mode.displayLabel) }
                            )
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Export Audit Report (SAF Picker)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text("Sensitive local fields are redacted by default before writing to user-selected storage.", style = MaterialTheme.typography.bodySmall)
                    val opts = state.redactionOptions
                    Row {
                        Checkbox(
                            checked = opts.redactLocalIps,
                            onCheckedChange = { onUpdateRedaction(opts.copy(redactLocalIps = it)) }
                        )
                        Text("Redact local IPs", modifier = Modifier.padding(top = 12.dp))
                    }
                    Row {
                        Checkbox(
                            checked = opts.redactTimestamps,
                            onCheckedChange = { onUpdateRedaction(opts.copy(redactTimestamps = it)) }
                        )
                        Text("Redact timestamps", modifier = Modifier.padding(top = 12.dp))
                    }
                    Row {
                        Checkbox(
                            checked = opts.redactDestinations,
                            onCheckedChange = { onUpdateRedaction(opts.copy(redactDestinations = it)) }
                        )
                        Text("Redact destination hosts & IP suffixes", modifier = Modifier.padding(top = 12.dp))
                    }
                    Button(onClick = onExportReport) { Text("Export JSON Report") }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Always-On & Lockdown VPN", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(
                        "When PrivacyChecker is stopped, local firewall enforcement is inactive unless Android's Always-on / Block connections without VPN setting is enabled.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedButton(onClick = onOpenSystemVpnSettings) {
                        Text("Open Android VPN Settings")
                    }
                    OutlinedButton(onClick = onOpenHealthDiagnostics) {
                        Text("Protection Health & Diagnostic Export")
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Charging & Idle Internals Refresh (Opt-in)", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                            Text("Refreshes App Internals only for newly installed or updated visible packages while charging and idle.", style = MaterialTheme.typography.labelSmall)
                        }
                        Switch(
                            checked = optInInternalsRefresh,
                            onCheckedChange = {
                                optInInternalsRefresh = it
                                onToggleInternalsRefresh(it)
                            }
                        )
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Build Variant & Guarantees", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text("Variant: ${state.variantLabel}", style = MaterialTheme.typography.bodySmall)
                    Text("• No root, ADB privileges, AccessibilityService, notification access, screen capture, or MitM CA certificate required.", style = MaterialTheme.typography.bodySmall)
                    Text("• No cloud backup (`allowBackup=false`), no remote VPN gateway, no analytics, no account.", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}
