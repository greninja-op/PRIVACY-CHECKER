package com.privacychecker.app.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.privacychecker.app.PrivacyAuditorUiState

@Composable
fun AppsScreen(
    state: PrivacyAuditorUiState,
    onSearchChange: (String) -> Unit,
    onToggleSystemApps: (Boolean) -> Unit,
    onRefresh: () -> Unit,
    onImportApk: () -> Unit,
    onCheckApk: () -> Unit = {},
    onImportSplitApks: () -> Unit,
    onRequestGetInstalledApps: () -> Unit,
    onOpenOwnAppPermissions: () -> Unit,
    onOpenHealth: () -> Unit = {},
    listState: LazyListState = rememberLazyListState(),
    onOpenApp: (String) -> Unit
) {
    val filteredApps = state.apps.filter { app ->
        (state.showSystemApps || !app.isSystemApp || app.isImportedOnly) &&
            (state.searchQuery.isBlank() ||
                app.appLabel.contains(state.searchQuery, ignoreCase = true) ||
                app.packageName.contains(state.searchQuery, ignoreCase = true))
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "App Privacy Inventory",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            Row {
                IconButton(onClick = onImportApk) {
                    Icon(Icons.Default.FileOpen, contentDescription = "Import APK")
                }
                IconButton(onClick = onRefresh) {
                    Icon(Icons.Default.Refresh, contentDescription = "Refresh scan")
                }
            }
        }

        Surface(
            color = if (state.protectionHealth.vpnState.isEnforcing && state.protectionHealth.engineAvailable) {
                MaterialTheme.colorScheme.primaryContainer
            } else {
                MaterialTheme.colorScheme.surfaceVariant
            },
            shape = MaterialTheme.shapes.large,
            modifier = Modifier
                .fillMaxWidth()
                .animateContentSize(animationSpec = LocalMotionSpecs.current.standardContainer)
                .clickable { onOpenHealth() }
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = state.protectionHealth.headline,
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = "Tap for Protection Health & Diagnostics",
                        style = MaterialTheme.typography.labelSmall
                    )
                }
                Text("Health", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
            }
        }

        Surface(
            color = MaterialTheme.colorScheme.secondaryContainer,
            shape = MaterialTheme.shapes.small,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "Visibility Scope: ${state.variantLabel}. " +
                        if (state.broadVisibility) {
                            "Broad installed package visibility enabled for sideload auditing."
                        } else {
                            "Targeted package visibility active; use Import APK or Import Split APKs to inspect unlisted APKs safely."
                        },
                    style = MaterialTheme.typography.bodySmall
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onCheckApk) {
                        Text("Check APK")
                    }
                    OutlinedButton(onClick = onImportApk) {
                        Text("Import APK")
                    }
                    OutlinedButton(onClick = onImportSplitApks) {
                        Text("Import Split APKs")
                    }
                }
            }
        }

        val diag = state.visibilityDiagnostics
        if (diag != null && diag.likelyRestrictedByMiui && !diag.guidanceMessage.isNullOrBlank()) {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer)) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Warning, contentDescription = null)
                        Text(
                            text = "Xiaomi / MIUI Package Visibility Notice",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    Text(
                        text = diag.guidanceMessage ?: "",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (diag.getInstalledAppsPermDefinedByOs && !diag.getInstalledAppsPermGranted) {
                            Button(onClick = onRequestGetInstalledApps) {
                                Text("Grant Visibility")
                            }
                        }
                        OutlinedButton(onClick = onOpenOwnAppPermissions) {
                            Text("Open App Info")
                        }
                    }
                }
            }
        }

        if (state.signerWarningPackages.isNotEmpty()) {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                Row(modifier = Modifier.padding(8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Default.Warning, contentDescription = null)
                    Text(
                        text = "Signer changed since last scan for ${state.signerWarningPackages.joinToString()}. Review and reconfirm rules.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        }

        OutlinedTextField(
            value = state.searchQuery,
            onValueChange = onSearchChange,
            label = { Text("Filter by app name or package") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Show visible system packages", style = MaterialTheme.typography.bodyMedium)
            Switch(checked = state.showSystemApps, onCheckedChange = onToggleSystemApps)
        }

        if (state.isScanningApps) {
            Text(
                text = "Scanning installed apps in background...",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary
            )
        }

        LazyColumn(
            state = listState,
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items(filteredApps, key = { it.packageName }) { app ->
                val activeRules = state.rules.count { it.packageName == app.packageName && it.enabled }
                val observedHits = state.recentFlows.count { it.packageName == app.packageName }
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpenApp(app.packageName) }
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = app.appLabel,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            if (app.signingIdentity.signerChangedSinceLastScan) {
                                Text(
                                    text = "SIGNER CHANGED",
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                        Text(
                            text = "${app.packageName} • v${app.versionName} (${app.versionCode})",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Text(
                            text = "Trackers (code match): ${app.trackerMatches.size} | Flows observed: $observedHits | Active rules: $activeRules",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }
        }
    }
}
