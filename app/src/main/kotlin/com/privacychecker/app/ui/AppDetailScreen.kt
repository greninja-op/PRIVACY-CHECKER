package com.privacychecker.app.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.privacychecker.core.inspector.AppInternalsScanner
import com.privacychecker.core.inspector.ReduceAccessPlanner
import com.privacychecker.core.model.*

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppDetailScreen(
    app: AppInventoryRecord?,
    flows: List<FlowObservation>,
    rules: List<FirewallRule>,
    testOutcomes: List<UserTestOutcome>,
    internalsReports: List<AppInternalsReport> = emptyList(),
    isScanningInternals: Boolean = false,
    bypassLan: Boolean = false,
    onScanInternals: () -> Unit = {},
    onRecordRuntimeWindow: (RuntimeConditionWindow) -> Unit = {},
    onImportExternalEvidence: () -> Unit = {},
    onBack: () -> Unit,
    onOpenSettings: (SettingsActionType) -> Unit,
    onCreateRule: (RuleScope, RuleTargetType, String?, String, String, Int?, String?) -> Unit,
    onStartComparison: () -> Unit
) {
    if (app == null) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.surface,
            topBar = {
                TopAppBar(
                    title = { Text("App Report") },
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
            Box(modifier = Modifier.padding(pad).padding(16.dp)) {
                Text("App record not found in current scan.")
            }
        }
        return
    }

    var selectedTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("Access", "Internals", "Evidence", "Version changes", "Connections", "Tracker code", "Controls")

    Scaffold(
        containerColor = MaterialTheme.colorScheme.surface,
        topBar = {
            TopAppBar(
                title = { Text(app.appLabel) },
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
        Column(
            modifier = Modifier
                .padding(pad)
                .fillMaxSize()
        ) {
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(
                        text = "${app.packageName} • v${app.versionName} (${app.versionCode})",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "UID: ${if (app.uid >= 0) app.uid else "N/A"} | Scope: ${app.profileScope} | Installer: ${app.installerPackageName ?: "Unknown"}",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        text = "Signer (${app.signingIdentity.verificationStatus.displayLabel}): ${app.signingIdentity.sha256Digests.firstOrNull()?.take(16) ?: "Unavailable"}...",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        text = "Scan Scope: ${app.artifactCoverage.coverageSummary}",
                        style = MaterialTheme.typography.bodySmall
                    )
                    val allDisagreements = remember(app, flows) {
                        val list = app.disagreements.toMutableList()
                        if (app.trackerMatches.isNotEmpty() && flows.isEmpty()) {
                            list += SourceDisagreement(
                                topic = "Tracker code present with 0 observed connections",
                                sourceA = EvidenceSource.CODE_MATCH,
                                claimA = "${app.trackerMatches.size} tracker SDK signature(s) found in DEX.",
                                sourceB = EvidenceSource.OBSERVED_CONNECTION,
                                claimB = "0 routed connections observed in the current window.",
                                reason = "Static SDK presence does not prove runtime execution or transmission during this test window."
                            )
                        }
                        list
                    }
                    if (allDisagreements.isNotEmpty()) {
                        allDisagreements.forEach { d ->
                            Text(
                                text = "Source disagreement (${d.topic}): ${d.sourceA.displayLabel} vs ${d.sourceB.displayLabel} — ${d.reason}",
                                color = MaterialTheme.colorScheme.tertiary,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }
            }

            ScrollableTabRow(selectedTabIndex = selectedTab, edgePadding = 8.dp) {
                tabs.forEachIndexed { idx, title ->
                    Tab(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        text = { Text(title, maxLines = 1) }
                    )
                }
            }

            when (selectedTab) {
                0 -> AccessTab(app = app, onOpenSettings = onOpenSettings)
                1 -> InternalsTab(
                    report = internalsReports.firstOrNull(),
                    isScanning = isScanningInternals,
                    onScanInternals = onScanInternals,
                    onRecordRuntimeWindow = onRecordRuntimeWindow
                )
                2 -> EvidenceChainTab(
                    report = internalsReports.firstOrNull(),
                    flows = flows,
                    onImportExternalEvidence = onImportExternalEvidence
                )
                3 -> VersionChangesTab(reports = internalsReports)
                4 -> ConnectionsTab(flows = flows, onCreateRule = onCreateRule, packageName = app.packageName)
                5 -> TrackerCodeTab(app = app)
                6 -> ControlsTab(
                    app = app,
                    flows = flows,
                    rules = rules,
                    testOutcomes = testOutcomes,
                    latestInternalsReport = internalsReports.firstOrNull(),
                    bypassLan = bypassLan,
                    onOpenSettings = onOpenSettings,
                    onCreateRule = onCreateRule,
                    onStartComparison = onStartComparison
                )
            }
        }
    }
}

@Composable
private fun AccessTab(app: AppInventoryRecord, onOpenSettings: (SettingsActionType) -> Unit) {
    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        items(app.capabilities, key = { it.id }) { item ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(item.category.displayName, style = MaterialTheme.typography.labelSmall)
                        EvidenceBadge(item.evidenceSource)
                    }
                    Text(item.name, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    Text("State: ${item.grantState.displayLabel}", style = MaterialTheme.typography.bodySmall)
                    Text(item.plainLanguageExplanation, style = MaterialTheme.typography.bodySmall)
                    if (item.settingsActionType != SettingsActionType.NONE) {
                        TextButton(onClick = { onOpenSettings(item.settingsActionType) }) {
                            Text("Open Android Control (${item.settingsActionType.name})")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ConnectionsTab(
    flows: List<FlowObservation>,
    packageName: String,
    onCreateRule: (RuleScope, RuleTargetType, String?, String, String, Int?, String?) -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        if (flows.isEmpty()) {
            item {
                Text(
                    text = "No routed connections observed for $packageName in the current monitoring window. Absence of observed traffic only reflects the tested window and excludes loopback/other profiles.",
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        } else {
            items(flows, key = { "${it.id}-${it.destinationIp}-${it.destinationPort}-${it.decision}" }) { flow ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text("${flow.protocol.name} (${flow.ipFamily.name}) -> ${flow.hostname ?: flow.destinationIp}:${flow.destinationPort}", fontWeight = FontWeight.SemiBold)
                            EvidenceBadge(EvidenceSource.OBSERVED_CONNECTION)
                        }
                        Text("Hostname evidence: ${flow.hostnameEvidence.displayLabel} | Attribution: ${flow.attributionStatus.displayLabel}", style = MaterialTheme.typography.bodySmall)
                        Text("Decision: ${flow.decision.displayLabel} — ${flow.decisionReason}", style = MaterialTheme.typography.bodySmall)
                        Text("Hits: ${flow.hitCount} | Out: ${flow.bytesOut}B | In: ${flow.bytesIn}B", style = MaterialTheme.typography.bodySmall)
                        if (flow.echObserved || flow.hostnameEvidence == HostnameEvidenceType.TLS_OUTER_SNI_WITH_ECH) {
                            Text(
                                "ECH extension present. Inner hostname unverified (outer SNI cannot confirm inner host; can also be GREASE).",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.tertiary
                            )
                        }
                        Text(flow.encryptedPayloadBlindSpotNote, style = MaterialTheme.typography.labelSmall)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (!flow.hostname.isNullOrBlank()) {
                                OutlinedButton(onClick = {
                                    onCreateRule(
                                        RuleScope.APP_SPECIFIC,
                                        RuleTargetType.EXACT_HOST,
                                        packageName,
                                        flow.hostname!!,
                                        "Reviewable candidate host block (shared first-party endpoints may break app features)",
                                        null,
                                        "First-party features and analytics can share this host; test & undo if needed."
                                    )
                                }) {
                                    Text("Block Host")
                                }
                                OutlinedButton(onClick = {
                                    onCreateRule(
                                        RuleScope.APP_SPECIFIC,
                                        RuleTargetType.SUBDOMAIN,
                                        packageName,
                                        flow.hostname!!,
                                        "Reviewable candidate subdomain block for ${flow.hostname}",
                                        15,
                                        "Temporary 15m subdomain block; test & undo if features break."
                                    )
                                }) {
                                    Text("Subdomain 15m")
                                }
                            }
                            OutlinedButton(onClick = {
                                onCreateRule(
                                    RuleScope.APP_SPECIFIC,
                                    RuleTargetType.EXACT_IP,
                                    packageName,
                                    flow.destinationIp,
                                    "Block destination IP for $packageName",
                                    null,
                                    "Blocking a CDN/shared IP may impact unrelated features."
                                )
                            }) {
                                Text("Block IP")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TrackerCodeTab(app: AppInventoryRecord) {
    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        item {
            Text(
                text = "Static DEX string matches establish that library code is present in the inspected artifact. Code presence alone does NOT prove runtime execution or payload contents.",
                style = MaterialTheme.typography.bodySmall
            )
        }
        if (app.trackerMatches.isEmpty()) {
            item {
                Text("No bundled tracker SDK signatures matched in scanned DEX artifacts.", style = MaterialTheme.typography.bodyMedium)
            }
        } else {
            items(app.trackerMatches, key = { it.trackerId }) { match ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(match.trackerName, fontWeight = FontWeight.SemiBold)
                            EvidenceBadge(match.evidenceSource)
                        }
                        Text("Category: ${match.category} | Artifact: ${match.matchedArtifact}", style = MaterialTheme.typography.bodySmall)
                        Text("Matched prefix: ${match.matchedSignature}", style = MaterialTheme.typography.bodySmall)
                        if (match.associatedDomains.isNotEmpty()) {
                            Text("Commonly associated domains (not yet observed): ${match.associatedDomains.joinToString()}", style = MaterialTheme.typography.bodySmall)
                        }
                        Text(match.explanation, style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
    }
}

@Composable
private fun ControlsTab(
    app: AppInventoryRecord,
    flows: List<FlowObservation>,
    rules: List<FirewallRule>,
    testOutcomes: List<UserTestOutcome>,
    latestInternalsReport: AppInternalsReport?,
    bypassLan: Boolean = false,
    onOpenSettings: (SettingsActionType) -> Unit,
    onCreateRule: (RuleScope, RuleTargetType, String?, String, String, Int?, String?) -> Unit,
    onStartComparison: () -> Unit
) {
    val blockedFlows = flows.filter { it.decision.name.startsWith("BLOCKED") }
    val withheldHits = blockedFlows.sumOf { it.hitCount }
    val withheldBytes = blockedFlows.sumOf { it.bytesOut }
    val reduceActions = remember(app, flows) { ReduceAccessPlanner.buildActions(app, flows) }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Text("Reduce Access (${reduceActions.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        }
        items(reduceActions, key = { it.id }) { action ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(action.title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                        Text(action.evidenceOrigin.displayLabel, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                    }
                    Text("Why offered: ${action.whyOffered}", style = MaterialTheme.typography.bodySmall)
                    Text("What will change: ${action.whatWillChange}", style = MaterialTheme.typography.bodySmall)
                    Text("What it may affect: ${action.whatMayAffect}", style = MaterialTheme.typography.bodySmall)
                    Text("How to undo: ${action.howToUndo}", style = MaterialTheme.typography.bodySmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (action.ruleTargetType != null && action.targetValue != null) {
                            Button(onClick = {
                                onCreateRule(
                                    RuleScope.APP_SPECIFIC,
                                    action.ruleTargetType!!,
                                    action.targetPackage,
                                    action.targetValue!!,
                                    "Reduce access: ${action.title}",
                                    10,
                                    action.whatMayAffect
                                )
                            }) {
                                Text(action.actionLabel)
                            }
                        } else if (action.settingsActionType != SettingsActionType.NONE) {
                            Button(onClick = { onOpenSettings(action.settingsActionType) }) {
                                Text(action.actionLabel)
                            }
                        }
                        OutlinedButton(onClick = onStartComparison) {
                            Text("Check a change")
                        }
                    }
                }
            }
        }
        item {
            HorizontalDivider()
        }
        item {
            Text("Local Firewall Controls for ${app.appLabel}", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        }
        item {
            Text(
                text = if (bypassLan) {
                    "LAN bypass is ON (API 33+): private/LAN subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7, fe80::/10) are excluded from the TUN. An App Offline rule will NOT cover excluded LAN destinations."
                } else {
                    "What this stops: routed IPv4/IPv6 TCP & UDP flows (including LAN) owned by UID ${app.uid}. What might break: login, feeds, messaging, or media if core services share connections. Undo anytime in Rules or Guided Test."
                },
                style = MaterialTheme.typography.bodySmall
            )
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    onCreateRule(
                        RuleScope.APP_SPECIFIC,
                        RuleTargetType.APP_OFFLINE,
                        app.packageName,
                        app.packageName,
                        "App-wide offline rule (highest precedence)",
                        null,
                        "All routed internet features for ${app.appLabel} will stop."
                    )
                }) {
                    Text("Block App Offline")
                }
                OutlinedButton(onClick = {
                    onCreateRule(
                        RuleScope.APP_SPECIFIC,
                        RuleTargetType.APP_OFFLINE,
                        app.packageName,
                        app.packageName,
                        "Temporary 15-minute app-wide offline test",
                        15,
                        "Temporary 15m offline rule; auto-expires."
                    )
                }) {
                    Text("Block 15m")
                }
            }
        }
        item {
            Button(onClick = onStartComparison) {
                Text("Start Guided Baseline vs Rule Comparison")
            }
        }
        item {
            Text(
                text = "Active rules affecting this app: ${rules.count { it.enabled }} | Traffic withheld: $withheldHits hit(s), ${withheldBytes}B",
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium
            )
        }
        if (latestInternalsReport != null && (latestInternalsReport.validatedModels.isNotEmpty() || latestInternalsReport.staticEdges.isNotEmpty())) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Local Model & Unmediated Signal Boundary", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        Text(
                            text = "No stock control for this specific signal or model. Local inference can still run offline and telemetry can queue; blocking a network host or download does not prove a cached model stopped.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }
        }
        item {
            HorizontalDivider()
        }
        item {
            Text("OS Settings & Layered Controls", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            Text(
                "Layered containment: Network rules stop routed egress now, whereas offline inference can still run locally and queued events may attempt upload after Undo. Use App Details for Force stop (suspends the app until relaunched) or Battery/Background restrictions (may delay sync or notifications).",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 4.dp)
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 6.dp)) {
                OutlinedButton(onClick = { onOpenSettings(SettingsActionType.APP_DETAILS) }) {
                    Text("App Details / Force Stop")
                }
                OutlinedButton(onClick = { onOpenSettings(SettingsActionType.PRIVACY_DASHBOARD) }) {
                    Text("Privacy Dashboard")
                }
            }
        }
        if (testOutcomes.isNotEmpty()) {
            item {
                HorizontalDivider()
                Text("Recorded Test Outcomes (${testOutcomes.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 6.dp))
            }
            items(testOutcomes, key = { it.id }) { outcome ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("${outcome.actionLabel} -> ${outcome.featureOutcome.displayLabel}", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                        Text("Baseline: ${outcome.baselineFlowsCount} | Post-rule: ${outcome.postRuleFlowsCount} | Blocked: ${outcome.blockedFlowsCount}", style = MaterialTheme.typography.labelSmall)
                        if (outcome.notes.isNotBlank()) {
                            Text(outcome.notes, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
    }
}
