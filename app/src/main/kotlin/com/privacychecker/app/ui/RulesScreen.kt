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
import com.privacychecker.core.model.RuleScope
import com.privacychecker.core.model.RuleTargetType

@Composable
fun RulesScreen(
    state: PrivacyAuditorUiState,
    onCreateRule: (RuleScope, RuleTargetType, String?, String, String, Int?, String?) -> Unit,
    onToggleOrReconfirm: (String, Boolean) -> Unit,
    onDeleteRule: (String) -> Unit,
    onUndo: () -> Unit
) {
    var targetInput by remember { mutableStateOf("") }
    var isDeviceWide by remember { mutableStateOf(false) }
    var isSubdomain by remember { mutableStateOf(false) }
    var durationMinutes by remember { mutableStateOf<Int?>(null) }
    var selectedAppPackage by remember { mutableStateOf<String?>(null) }
    var appMenuExpanded by remember { mutableStateOf(false) }

    val selectableApps = remember(state.apps) {
        state.apps.filter { !it.isImportedOnly }
    }
    val resolvedApp = selectableApps.firstOrNull { it.packageName == selectedAppPackage } ?: selectableApps.firstOrNull()

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("Firewall Rules", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                OutlinedButton(onClick = onUndo) { Text("Undo") }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Add Explicit Rule", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    OutlinedTextField(
                        value = targetInput,
                        onValueChange = { targetInput = it },
                        label = { Text("Hostname or IP (e.g. graph.example.com or 203.0.113.5)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Row {
                            Checkbox(checked = isDeviceWide, onCheckedChange = { isDeviceWide = it })
                            Text("Device-wide rule", modifier = Modifier.padding(top = 12.dp))
                        }
                        Row {
                            Checkbox(checked = isSubdomain, onCheckedChange = { isSubdomain = it })
                            Text("Include subdomains", modifier = Modifier.padding(top = 12.dp))
                        }
                    }

                    if (!isDeviceWide) {
                        Box {
                            OutlinedButton(onClick = { appMenuExpanded = true }) {
                                Text(
                                    text = resolvedApp?.let { "App: ${it.appLabel} (${it.packageName})" }
                                        ?: "No installed app visible"
                                )
                            }
                            DropdownMenu(
                                expanded = appMenuExpanded,
                                onDismissRequest = { appMenuExpanded = false }
                            ) {
                                selectableApps.take(50).forEach { app ->
                                    DropdownMenuItem(
                                        text = { Text("${app.appLabel} (${app.packageName})") },
                                        onClick = {
                                            selectedAppPackage = app.packageName
                                            appMenuExpanded = false
                                        }
                                    )
                                }
                            }
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(null to "Permanent", 15 to "15m", 60 to "1h").forEach { (mins, label) ->
                            FilterChip(
                                selected = durationMinutes == mins,
                                onClick = { durationMinutes = mins },
                                label = { Text(label) }
                            )
                        }
                    }

                    Text(
                        text = if (isDeviceWide) {
                            "Scope: DEVICE-WIDE — blocks matching traffic across ALL apps regardless of UID."
                        } else {
                            "Scope: APP-SPECIFIC — blocks matching traffic only for the selected app."
                        },
                        style = MaterialTheme.typography.bodySmall
                    )

                    val canCreate = targetInput.isNotBlank() && (isDeviceWide || resolvedApp != null)
                    Button(
                        enabled = canCreate,
                        onClick = {
                            val trimmed = targetInput.trim()
                            val isIp = trimmed.all { it.isDigit() || it == '.' || it == ':' }
                            val type = when {
                                isIp -> RuleTargetType.EXACT_IP
                                isSubdomain -> RuleTargetType.SUBDOMAIN
                                else -> RuleTargetType.EXACT_HOST
                            }
                            onCreateRule(
                                if (isDeviceWide) RuleScope.DEVICE_WIDE else RuleScope.APP_SPECIFIC,
                                type,
                                if (isDeviceWide) null else resolvedApp?.packageName,
                                trimmed,
                                if (isDeviceWide) "Explicit device-wide rule created by user" else "Explicit app-specific rule created by user",
                                durationMinutes,
                                if (isDeviceWide) {
                                    "Device-wide rules affect all apps using this destination."
                                } else {
                                    "First-party features and analytics can share this destination; test & undo if needed."
                                }
                            )
                            targetInput = ""
                        }
                    ) {
                        Text(if (isDeviceWide) "Create Device-Wide Rule" else "Create App Rule")
                    }
                }
            }
        }

        if (state.rules.isEmpty()) {
            item {
                Text("No firewall rules configured. Default policy is Allow.", style = MaterialTheme.typography.bodyMedium)
            }
        } else {
            items(state.rules, key = { it.id }) { rule ->
                val matchingBlocked = state.recentFlows.filter { it.ruleId == rule.id }
                val withheldHits = matchingBlocked.sumOf { it.hitCount }
                val withheldBytes = matchingBlocked.sumOf { it.bytesOut }
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(
                                text = "${rule.scope.name} • ${rule.targetType.name}: ${rule.targetValue}",
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f)
                            )
                            Switch(
                                checked = rule.enabled,
                                onCheckedChange = { onToggleOrReconfirm(rule.id, it) }
                            )
                        }
                        if (rule.packageName != null) {
                            Text(
                                text = "App: ${rule.packageName}" + (rule.profileScope?.let { " • $it" } ?: ""),
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Text("Reason: ${rule.reason}", style = MaterialTheme.typography.bodySmall)
                        Text("Traffic withheld: $withheldHits hit(s), ${withheldBytes}B", style = MaterialTheme.typography.labelSmall)
                        rule.compatibilityWarning?.let { warn ->
                            Text("Compatibility note: $warn", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary)
                        }
                        if (rule.requiresSignerReconfirmation) {
                            Text(
                                text = "PAUSED: App signing certificate changed! Re-enable to confirm.",
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        rule.expiresAtEpochMs?.let { exp ->
                            val remainingMin = ((exp - System.currentTimeMillis()) / 60_000L).coerceAtLeast(0L)
                            Text("Temporary rule: ~${remainingMin}m remaining", style = MaterialTheme.typography.labelSmall)
                        }
                        TextButton(onClick = { onDeleteRule(rule.id) }) {
                            Text("Delete Rule")
                        }
                    }
                }
            }
        }
    }
}
