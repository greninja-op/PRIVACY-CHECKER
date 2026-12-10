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
import com.privacychecker.core.model.*

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PreInstallAuditScreen(
    stage: String?,
    report: PreInstallAuditReport?,
    onCancelScan: () -> Unit,
    onImportLabReport: () -> Unit,
    onBack: () -> Unit
) {
    var showSupportingDetails by remember { mutableStateOf(false) }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            TopAppBar(
                title = { Text("Pre-Install APK Audit") },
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
            if (stage != null) {
                item {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Scanning APK without installing...", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            Text("Stage: $stage", style = MaterialTheme.typography.bodyMedium)
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                            OutlinedButton(onClick = onCancelScan) {
                                Text("Cancel")
                            }
                        }
                    }
                }
            }

            if (report != null) {
                item {
                    val containerColor = when (report.verdict) {
                        InstallVerdict.DO_NOT_INSTALL -> MaterialTheme.colorScheme.errorContainer
                        InstallVerdict.HOLD_FOR_REVIEW -> MaterialTheme.colorScheme.tertiaryContainer
                        InstallVerdict.LOWER_RISK_VERIFIED_SOURCE -> MaterialTheme.colorScheme.primaryContainer
                    }
                    Card(
                        colors = CardDefaults.cardColors(containerColor = containerColor),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = "Recommendation: ${report.verdict.displayLabel}",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(report.verdictSummary, style = MaterialTheme.typography.bodySmall)
                            if (report.apkNotInstalled) {
                                Text(
                                    "APK was not installed on this device.",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                }

                item {
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Identity, Integrity & Coverage", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            Text("${report.packageName} • v${report.versionName} (${report.versionCode})", style = MaterialTheme.typography.bodySmall)
                            Text("SDK: min ${report.minSdk ?: "?"} / target ${report.targetSdk ?: "?"}", style = MaterialTheme.typography.bodySmall)
                            Text("SHA-256: ${report.artifactSha256}", style = MaterialTheme.typography.labelSmall)
                            Text("Signature: ${report.signingSchemeSummary}", style = MaterialTheme.typography.bodySmall)
                            Text("Provenance: ${report.publisherTrustStatus.displayLabel}", style = MaterialTheme.typography.bodySmall)
                            Text("Engine & Feed: ${report.rulePackStatus}", style = MaterialTheme.typography.labelSmall)
                            Text("Coverage: ${report.scanCoverageSummary}", style = MaterialTheme.typography.bodySmall)
                            if (report.incompleteGaps.isNotEmpty()) {
                                Text("Coverage gaps: ${report.incompleteGaps.joinToString("; ")}", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }

                item {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { showSupportingDetails = !showSupportingDetails }) {
                            Text(if (showSupportingDetails) "Hide Supporting Details" else "Expand Supporting Details")
                        }
                        OutlinedButton(onClick = onImportLabReport) {
                            Text("Import Lab Report")
                        }
                    }
                }

                if (showSupportingDetails) {
                    item {
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("Android Version Implications & Decision Trace", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                                report.androidVersionImplications.forEach {
                                    Text("• $it", style = MaterialTheme.typography.bodySmall)
                                }
                                report.decisionTrace.forEach {
                                    Text("Trace: $it", style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }

                    val grouped = report.findings.groupBy { it.group }
                    FindingGroup.entries.forEach { group ->
                        val itemsInGroup = grouped[group].orEmpty()
                        if (itemsInGroup.isNotEmpty()) {
                            item {
                                Text(
                                    "${group.displayLabel} (${itemsInGroup.size})",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            items(itemsInGroup, key = { it.id }) { f ->
                                Card(modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                        Text("${f.severity.name} • ${f.condition}", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                                        Text("Part: ${f.apkPart} (${f.locator}) | Proof: ${f.proofType} (${f.confidence.name})", style = MaterialTheme.typography.labelSmall)
                                        Text("Impact: ${f.impact}", style = MaterialTheme.typography.bodySmall)
                                        Text("Condition/Consent: ${f.consentOrCondition}", style = MaterialTheme.typography.labelSmall)
                                        Text("Benign explanation: ${f.benignExplanation}", style = MaterialTheme.typography.labelSmall)
                                        Text("Next step: ${f.nextStep}", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Medium)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
