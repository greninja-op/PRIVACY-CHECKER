package com.privacychecker.app

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavType
import androidx.navigation.compose.*
import androidx.navigation.navArgument
import com.privacychecker.app.ui.*

class MainActivity : ComponentActivity() {
    private val viewModel: PrivacyAuditorViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val openHealth = intent?.getBooleanExtra(
            com.privacychecker.core.tunnel.PrivacyVpnService.EXTRA_OPEN_HEALTH,
            false
        ) ?: false
        setContent {
            PrivacyCheckerTheme {
                PrivacyCheckerRoot(viewModel = viewModel, initialOpenHealth = openHealth)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        // Re-check permissions/settings state when returning from Android Settings screens.
        viewModel.refreshInstalledApps(includeStaticDexScan = false)
        viewModel.onReturnedFromSettings()
    }
}

@Composable
private fun PrivacyCheckerRoot(
    viewModel: PrivacyAuditorViewModel,
    initialOpenHealth: Boolean = false
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }

    var pendingMonitorOnly by remember { mutableStateOf(true) }
    var showCompetingVpnDialog by remember { mutableStateOf(false) }
    var pendingExportSession by remember { mutableStateOf<com.privacychecker.core.model.GuidedSession?>(null) }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ ->
        // Foreground VPN notification works either way; proceed regardless of user choice.
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            viewModel.startVpn(pendingMonitorOnly)
        }
    }

    val checkApkLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.checkApkBeforeInstall(uri)
            navController.navigate("precheck") { launchSingleTop = true }
        }
    }

    val importLabReportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.importBehaviorLabReport(uri)
        }
    }

    val importApkLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.importApkUri(uri)
        }
    }

    val importSplitApksLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isNotEmpty()) {
            viewModel.importSplitApkUris(uris)
        }
    }

    val getInstalledAppsPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        viewModel.onGetInstalledAppsPermissionResult(granted)
    }

    val exportReportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) {
            viewModel.exportRedactedReportToUri(uri)
        }
    }

    val exportSessionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        val sess = pendingExportSession
        pendingExportSession = null
        if (uri != null && sess != null) {
            viewModel.exportGuidedSessionToUri(sess, uri)
        }
    }

    val exportDiagnosticLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) {
            viewModel.exportDiagnosticToUri(uri)
        }
    }

    LaunchedEffect(initialOpenHealth) {
        if (initialOpenHealth) {
            navController.navigate("health") { launchSingleTop = true }
        }
    }

    val proceedWithVpnConsent: (Boolean) -> Unit = { monitorOnly ->
        pendingMonitorOnly = monitorOnly
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val prepare = VpnService.prepare(context)
        if (prepare != null) {
            vpnPermissionLauncher.launch(prepare)
        } else {
            viewModel.startVpn(monitorOnly)
        }
    }

    val requestStartVpn: (Boolean) -> Unit = { monitorOnly ->
        pendingMonitorOnly = monitorOnly
        if (viewModel.hasCompetingActiveVpn()) {
            showCompetingVpnDialog = true
        } else {
            proceedWithVpnConsent(monitorOnly)
        }
    }

    if (showCompetingVpnDialog) {
        AlertDialog(
            onDismissRequest = { showCompetingVpnDialog = false },
            title = { Text("Another VPN is currently active") },
            text = {
                Text(
                    "Android allows only one active VPN at a time. Starting PrivacyChecker's local firewall will disconnect the active VPN. Do you want to continue?"
                )
            },
            confirmButton = {
                Button(onClick = {
                    showCompetingVpnDialog = false
                    proceedWithVpnConsent(pendingMonitorOnly)
                }) {
                    Text("Replace & Continue")
                }
            },
            dismissButton = {
                OutlinedButton(onClick = { showCompetingVpnDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    LaunchedEffect(state.statusMessage) {
        val msg = state.statusMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearStatusMessage()
        }
    }

    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = navBackStackEntry?.destination?.route

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            if (currentRoute != null && !currentRoute.startsWith("app/")) {
                NavigationBar {
                    NavigationBarItem(
                        selected = currentRoute == "apps",
                        onClick = { navController.navigate("apps") { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.Apps, contentDescription = "Apps") },
                        label = { Text("Apps") }
                    )
                    NavigationBarItem(
                        selected = currentRoute == "activity",
                        onClick = { navController.navigate("activity") { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.NetworkCheck, contentDescription = "Activity") },
                        label = { Text("Activity") }
                    )
                    NavigationBarItem(
                        selected = currentRoute == "rules",
                        onClick = { navController.navigate("rules") { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.Shield, contentDescription = "Rules") },
                        label = { Text("Rules") }
                    )
                    NavigationBarItem(
                        selected = currentRoute == "settings",
                        onClick = { navController.navigate("settings") { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.Settings, contentDescription = "Settings") },
                        label = { Text("Settings") }
                    )
                }
            }
        }
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = "apps",
            modifier = Modifier.padding(innerPadding)
        ) {
            composable("apps") {
                AppsScreen(
                    state = state,
                    onSearchChange = viewModel::setSearchQuery,
                    onToggleSystemApps = viewModel::setShowSystemApps,
                    onRefresh = { viewModel.refreshInstalledApps(includeStaticDexScan = true) },
                    onImportApk = {
                        importApkLauncher.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream"))
                    },
                    onCheckApk = {
                        checkApkLauncher.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream"))
                    },
                    onImportSplitApks = {
                        importSplitApksLauncher.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream"))
                    },
                    onRequestGetInstalledApps = {
                        getInstalledAppsPermissionLauncher.launch(
                            com.privacychecker.core.inspector.PackageInventoryScanner.PERM_GET_INSTALLED_APPS
                        )
                    },
                    onOpenOwnAppPermissions = {
                        SettingsNavigator.openSettings(
                            context,
                            com.privacychecker.core.model.SettingsActionType.APP_DETAILS,
                            context.packageName
                        )
                    },
                    onOpenHealth = { navController.navigate("health") { launchSingleTop = true } },
                    onOpenApp = { pkg -> navController.navigate("app/${Uri.encode(pkg)}") }
                )
            }
            composable("activity") {
                ActivityScreen(
                    state = state,
                    onStartMonitoring = { requestStartVpn(true) },
                    onStartFirewall = { requestStartVpn(false) },
                    onPauseResume = viewModel::toggleLoggingPaused,
                    onStopVpn = viewModel::stopVpn,
                    onSelectComparisonApp = { pkg -> viewModel.startGuidedSession(pkg) },
                    onUpdateActionLabel = viewModel::updateActiveGuidedActionLabel,
                    onCompleteBaseline = viewModel::completeBaselineStep,
                    onApplyGuidedRule = viewModel::applyGuidedFirewallChange,
                    onOpenGuidedSettings = { action, label ->
                        val pkg = state.activeGuidedSession?.packageName
                        viewModel.beginGuidedSettingsChange(action, label)
                        SettingsNavigator.openSettings(context, action, pkg)
                    },
                    onRecordGuidedOutcome = viewModel::recordGuidedRepeatOutcome,
                    onUndoGuidedRule = viewModel::undoGuidedTrialRule,
                    onKeepGuidedRule = viewModel::keepGuidedTrialRule,
                    onCompleteRecovery = viewModel::completeGuidedRecoveryCheck,
                    onCancelGuidedSession = { viewModel.cancelGuidedSession("Cancelled by user") },
                    onExportGuidedSession = { session ->
                        pendingExportSession = session
                        exportSessionLauncher.launch("privacychecker-session-${session.packageName}.json")
                    },
                    onUndo = viewModel::undoLastRuleChange
                )
            }
            composable("rules") {
                RulesScreen(
                    state = state,
                    onCreateRule = viewModel::createRule,
                    onToggleOrReconfirm = viewModel::toggleOrReconfirmRule,
                    onDeleteRule = viewModel::deleteRule,
                    onUndo = viewModel::undoLastRuleChange
                )
            }
            composable("settings") {
                SettingsScreen(
                    state = state,
                    onSetRetention = viewModel::setRetentionHours,
                    onTogglePause = viewModel::toggleLoggingPaused,
                    onClearHistory = viewModel::clearFlowHistory,
                    onToggleBypassLan = viewModel::setBypassLan,
                    onUpdateRedaction = viewModel::setRedactionOptions,
                    onExportReport = {
                        exportReportLauncher.launch("privacychecker-audit-report.json")
                    },
                    onOpenSystemVpnSettings = {
                        SettingsNavigator.openSettings(
                            context,
                            com.privacychecker.core.model.SettingsActionType.VPN_SETTINGS,
                            null
                        )
                    },
                    onOpenHealthDiagnostics = {
                        navController.navigate("health") { launchSingleTop = true }
                    },
                    onToggleInternalsRefresh = viewModel::setOptInInternalsRefresh
                )
            }
            composable("precheck") {
                val stage by viewModel.preInstallStage.collectAsState()
                val auditReport by viewModel.activePreInstallAudit.collectAsState()
                PreInstallAuditScreen(
                    stage = stage,
                    report = auditReport,
                    onCancelScan = viewModel::cancelPreInstallAudit,
                    onImportLabReport = {
                        importLabReportLauncher.launch(arrayOf("application/json", "text/plain"))
                    },
                    onBack = {
                        viewModel.dismissPreInstallAudit()
                        navController.popBackStack()
                    }
                )
            }
            composable("health") {
                ProtectionHealthScreen(
                    state = state,
                    diagnosticPreviewJson = viewModel.buildDiagnosticPreviewJson(),
                    diagnosticOptions = state.diagnosticOptions,
                    onUpdateDiagnosticOptions = viewModel::updateDiagnosticOptions,
                    onExportDiagnostic = {
                        exportDiagnosticLauncher.launch("privacychecker-diagnostics.json")
                    },
                    onResumeVpn = viewModel::toggleLoggingPaused,
                    onOpenAndroidVpnSettings = {
                        SettingsNavigator.openSettings(
                            context,
                            com.privacychecker.core.model.SettingsActionType.VPN_SETTINGS,
                            null
                        )
                    },
                    onResetCorruptedRules = viewModel::resetCorruptedRulesOnly,
                    onBack = { navController.popBackStack() }
                )
            }
            composable(
                route = "app/{packageName}",
                arguments = listOf(navArgument("packageName") { type = NavType.StringType })
            ) { entry ->
                val pkg = Uri.decode(entry.arguments?.getString("packageName").orEmpty())
                val detailed by viewModel.selectedAppDetail.collectAsStateWithLifecycle()
                val internalsReports by viewModel.selectedAppInternalsReports.collectAsStateWithLifecycle()
                val isScanningInternals by viewModel.isScanningInternals.collectAsStateWithLifecycle()
                val externalEvidencePicker = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.OpenDocument()
                ) { uri ->
                    if (uri != null) {
                        viewModel.importExternalEvidenceJson(pkg, uri)
                    }
                }
                val appRecord = detailed?.takeIf { it.packageName == pkg }
                    ?: state.apps.firstOrNull { it.packageName == pkg }
                LaunchedEffect(pkg) {
                    viewModel.inspectPackageDeep(pkg)
                    viewModel.selectPackageForInternals(pkg)
                }
                AppDetailScreen(
                    app = appRecord,
                    flows = state.recentFlows.filter { it.packageName == pkg },
                    rules = state.rules.filter { it.packageName == pkg || it.scope == com.privacychecker.core.model.RuleScope.DEVICE_WIDE },
                    testOutcomes = state.testOutcomes.filter { it.packageName == pkg },
                    internalsReports = internalsReports,
                    isScanningInternals = isScanningInternals,
                    bypassLan = state.bypassLan,
                    onScanInternals = { viewModel.scanAppInternals(pkg) },
                    onRecordRuntimeWindow = { window -> viewModel.recordRuntimeObservationWindow(pkg, window) },
                    onImportExternalEvidence = { externalEvidencePicker.launch(arrayOf("application/json", "*/*")) },
                    onBack = { navController.popBackStack() },
                    onOpenSettings = { action ->
                        SettingsNavigator.openSettings(context, action, pkg)
                    },
                    onCreateRule = viewModel::createRule,
                    onStartComparison = {
                        viewModel.startGuidedSession(pkg)
                        navController.navigate("activity")
                    }
                )
            }
        }
    }
}
