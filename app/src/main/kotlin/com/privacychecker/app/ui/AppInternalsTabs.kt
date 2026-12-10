package com.privacychecker.app.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.privacychecker.core.inspector.AppInternalsScanner
import com.privacychecker.core.model.*

@Composable
fun InternalsTab(
    report: AppInternalsReport?,
    isScanning: Boolean,
    onScanInternals: () -> Unit,
    onRecordRuntimeWindow: (RuntimeConditionWindow) -> Unit
) {
    var selectedPurpose by remember { mutableStateOf<InternalsPurpose?>(null) }
    var expandedId by remember { mutableStateOf<String?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("App Internals Audit", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        if (report != null) {
                            Text(
                                text = report.coverage.displayLabel,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                    Text(
                        text = "Inspects accessible APK parts for embedded ML models, feature builders, heuristics, and outbound/local dataflow paths without executing untrusted code. Purpose stays Unknown unless static or runtime evidence disambiguates it.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Button(
                        onClick = onScanInternals,
                        enabled = !isScanning
                    ) {
                        Text(if (isScanning) "Scanning in isolated worker..." else if (report == null) "Scan App Internals" else "Rescan App Internals")
                    }
                    if (report != null) {
                        Text(
                            text = "Scan duration: ${report.scanDurationMs}ms | Parts scanned: ${report.parts.count { it.scanned }}/${report.parts.size} | Schema v${report.schemaVersion}",
                            style = MaterialTheme.typography.labelSmall
                        )
                        Text(
                            text = "Candidates: ${report.counts.candidateEntries} | Unique verified model hashes: ${report.counts.uniqueVerifiedArtifactHashes} | Opaque: ${report.counts.opaqueOrUnsupportedPayloads} | Static paths: ${report.counts.staticDataflowPaths} | Cooperative invocations: ${report.counts.observedCooperativeInvocations}",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Medium
                        )
                        if (report.explicitOmissions.isNotEmpty()) {
                            Text(
                                text = "Omissions: ${report.explicitOmissions.joinToString("; ")}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.tertiary
                            )
                        }
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FilterChip(
                    selected = selectedPurpose == null,
                    onClick = { selectedPurpose = null },
                    label = { Text("All") }
                )
                InternalsPurpose.entries.forEach { purpose ->
                    FilterChip(
                        selected = selectedPurpose == purpose,
                        onClick = { selectedPurpose = purpose },
                        label = { Text(purpose.displayLabel) }
                    )
                }
            }
        }

        if (report == null) {
            item {
                Text("No App Internals snapshot recorded for this version yet. Tap 'Scan App Internals' to run a bounded on-device scan.", style = MaterialTheme.typography.bodyMedium)
            }
        } else {
            val filteredModels = report.validatedModels.filter { selectedPurpose == null || it.purpose == selectedPurpose }
            val filteredEdges = report.staticEdges.filter { selectedPurpose == null || it.purpose == selectedPurpose }
            val filteredCandidates = report.candidateArtifacts.filter { selectedPurpose == null || it.purpose == selectedPurpose }

            item {
                Text("Validated & Opaque Model Artifacts (${filteredModels.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            }
            if (filteredModels.isEmpty()) {
                item { Text("No model artifacts in this filter.", style = MaterialTheme.typography.bodySmall) }
            } else {
                items(filteredModels, key = { it.id }) { model ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(model.displayName, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                Text(model.status.displayLabel, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                            }
                            Text("${model.format.displayLabel} (${model.formatRevision}) | Purpose: ${model.purpose.displayLabel}", style = MaterialTheme.typography.bodySmall)
                            Text("Subgraphs: ${model.subgraphCount} | Ops: ${model.operatorCount} | Inputs: ${model.inputs.size} | Outputs: ${model.outputs.size}", style = MaterialTheme.typography.bodySmall)
                            if (model.familyGroupKey != null) {
                                Text("Family: ${model.familyGroupKey} (${model.familyGroupingReason ?: "grouped"})${model.backendVariant?.let { " | Backend: $it" } ?: ""}", style = MaterialTheme.typography.labelSmall)
                            }
                            TextButton(onClick = { expandedId = if (expandedId == model.id) null else model.id }) {
                                Text(if (expandedId == model.id) "Hide Locator & Tensors" else "Show Locator & Tensors")
                            }
                            if (expandedId == model.id) {
                                Text("SHA-256: ${model.artifactSha256}", style = MaterialTheme.typography.labelSmall)
                                Text("Locator: ${model.locator.splitName ?: "base"}:${model.locator.zipEntryPath}", style = MaterialTheme.typography.labelSmall)
                                model.inputs.take(6).forEach { t ->
                                    Text("  In: ${t.name} ${t.shape} ${t.elementType}", style = MaterialTheme.typography.labelSmall)
                                }
                                model.outputs.take(6).forEach { t ->
                                    Text("  Out: ${t.name} ${t.shape} ${t.elementType}", style = MaterialTheme.typography.labelSmall)
                                }
                            }
                        }
                    }
                }
            }

            item {
                Text("Static Dataflow Paths (${filteredEdges.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            }
            if (filteredEdges.isEmpty()) {
                item { Text("No static dataflow edges in this filter.", style = MaterialTheme.typography.bodySmall) }
            } else {
                items(filteredEdges, key = { it.id }) { edge ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(edge.summary, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                Text("${edge.confidence.displayLabel} | ${edge.status.displayLabel}", style = MaterialTheme.typography.labelSmall)
                            }
                            Text("Source: ${edge.sourceCategory.displayLabel} (${edge.sourceSymbol})", style = MaterialTheme.typography.bodySmall)
                            edge.triggerHook?.let { Text("Candidate trigger: $it", style = MaterialTheme.typography.bodySmall) }
                            edge.unresolvedBoundary?.let { Text("Boundary: $it", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary) }
                            Text("Locator: ${edge.locator.dexDescriptor ?: edge.locator.zipEntryPath} @ off=${edge.locator.methodOffset ?: -1}", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }

            item {
                Text("Tier 1 Candidates (${filteredCandidates.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            }
            items(filteredCandidates.take(40), key = { it.id }) { cand ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("${cand.candidateKind}: ${cand.name}", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                        Text(cand.matchedDetail, style = MaterialTheme.typography.labelSmall)
                        Text("${cand.status.displayLabel} | ${cand.locator.zipEntryPath}", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }

            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Runtime Observation Windows", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        Text("Record time-bounded VPN metadata for a specific condition window. Correlation does not prove model execution.", style = MaterialTheme.typography.bodySmall)
                        Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            RuntimeConditionWindow.entries.forEach { window ->
                                OutlinedButton(onClick = { onRecordRuntimeWindow(window) }) {
                                    Text(window.displayLabel)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun EvidenceChainTab(
    report: AppInternalsReport?,
    flows: List<FlowObservation>,
    onImportExternalEvidence: () -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Independent Evidence Chain", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text("Each layer is verified independently. An observed connection never upgrades static artifact presence into proven model execution.", style = MaterialTheme.typography.bodySmall)
                    val artifactStatus = when {
                        report == null -> InternalsEvidenceStatus.UNKNOWN.displayLabel
                        report.counts.uniqueVerifiedArtifactHashes > 0 -> InternalsEvidenceStatus.VALIDATED_ARTIFACT.displayLabel
                        report.counts.candidateEntries > 0 -> InternalsEvidenceStatus.FOUND_IN_CODE.displayLabel
                        else -> InternalsEvidenceStatus.UNKNOWN.displayLabel
                    }
                    val staticPathStatus = if ((report?.staticEdges?.size ?: 0) > 0) InternalsEvidenceStatus.STATED_STATIC_PATH.displayLabel else InternalsEvidenceStatus.UNKNOWN.displayLabel
                    val runtimeConnStatus = if (flows.isNotEmpty() || (report?.runtimeObservations?.any { it.observedConnectionsCount > 0 } == true)) {
                        InternalsEvidenceStatus.CONNECTION_OBSERVED.displayLabel
                    } else InternalsEvidenceStatus.UNKNOWN.displayLabel
                    val coopStatus = if ((report?.counts?.observedCooperativeInvocations ?: 0) > 0) {
                        InternalsEvidenceStatus.OBSERVED_IN_COOPERATIVE_TEST.displayLabel
                    } else InternalsEvidenceStatus.UNKNOWN.displayLabel

                    Text("• Artifact presence: $artifactStatus", style = MaterialTheme.typography.bodySmall)
                    Text("• Static source mapping: $staticPathStatus", style = MaterialTheme.typography.bodySmall)
                    Text("• In-process load / invocation: $coopStatus", style = MaterialTheme.typography.bodySmall)
                    Text("• Egress attribution: $runtimeConnStatus", style = MaterialTheme.typography.bodySmall)
                    Text("• Exact transmitted fields (TLS): Unknown (TLS preserved)", style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        item {
            OutlinedButton(onClick = onImportExternalEvidence) {
                Text("Import External Evidence JSON (Analyst / Disclosure)")
            }
        }

        val claims = report?.externalClaims.orEmpty()
        if (claims.isNotEmpty()) {
            item {
                Text("External Claims (${claims.size}) — Preserved Provenance", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            }
            items(claims, key = { it.id }) { claim ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(claim.title, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                            Text(claim.evidenceStatus.displayLabel, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.secondary)
                        }
                        Text(claim.summary, style = MaterialTheme.typography.bodySmall)
                        Text("Source: ${claim.sourceLabel} | Purpose: ${claim.purpose.displayLabel}", style = MaterialTheme.typography.labelSmall)
                        if (claim.claimedFields.isNotEmpty()) {
                            Text("Claimed fields: ${claim.claimedFields.joinToString()}", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        }

        val obs = report?.runtimeObservations.orEmpty()
        if (obs.isNotEmpty()) {
            item {
                Text("Recorded Runtime Windows (${obs.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            }
            items(obs, key = { it.sessionId }) { row ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("${row.conditionWindow.displayLabel} | ${row.status.displayLabel}", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                        Text("Connections: ${row.observedConnectionsCount} | Out: ${row.observedBytesOut}B | Attribution gaps: ${row.attributionGapCount}", style = MaterialTheme.typography.bodySmall)
                        Text(row.note, style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
    }
}

@Composable
fun VersionChangesTab(reports: List<AppInternalsReport>) {
    val diff = if (reports.size >= 2) {
        val current = reports[0]
        val previous = reports[1]
        remember(previous, current) { AppInternalsScanner.diffReports(previous, current) }
    } else null

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        if (diff == null) {
            item {
                Text("At least two App Internals snapshots for this package are needed to compute compatible version changes.", style = MaterialTheme.typography.bodyMedium)
            }
        } else {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Diff: v${diff.previousVersionName} (${diff.previousVersionCode}) -> v${diff.currentVersionName} (${diff.currentVersionCode})", fontWeight = FontWeight.Bold)
                        if (!diff.isCompatibleCoverage) {
                            Text(
                                text = diff.coverageChangeNote ?: "Incompatible scan coverage; diff suppressed.",
                                color = MaterialTheme.colorScheme.tertiary,
                                style = MaterialTheme.typography.bodySmall
                            )
                        } else {
                            Text("Added models (${diff.addedModels.size}): ${diff.addedModels.joinToString().ifEmpty { "None" }}", style = MaterialTheme.typography.bodySmall)
                            Text("Removed models (${diff.removedModels.size}): ${diff.removedModels.joinToString().ifEmpty { "None" }}", style = MaterialTheme.typography.bodySmall)
                            Text("Added static paths (${diff.addedStaticPaths.size}): ${diff.addedStaticPaths.joinToString().ifEmpty { "None" }}", style = MaterialTheme.typography.bodySmall)
                            Text("Removed static paths (${diff.removedStaticPaths.size}): ${diff.removedStaticPaths.joinToString().ifEmpty { "None" }}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
    }
}
