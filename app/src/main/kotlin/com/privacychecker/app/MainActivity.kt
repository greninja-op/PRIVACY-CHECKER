package com.privacychecker.app

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.core.content.ContextCompat
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.ui.Alignment
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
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
    private val openHealthTrigger = mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.auto(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.auto(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT)
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.isNavigationBarContrastEnforced = false
        }
        super.onCreate(savedInstanceState)
        if (intent?.getBooleanExtra(com.privacychecker.core.tunnel.PrivacyVpnService.EXTRA_OPEN_HEALTH, false) == true) {
            openHealthTrigger.intValue += 1
        }
        setContent {
            var motionMode by remember { mutableStateOf(MotionMode.SYSTEM) }
            PrivacyCheckerTheme(motionMode = motionMode) {
                PrivacyCheckerRoot(
                    viewModel = viewModel,
                    openHealthTrigger = openHealthTrigger.intValue,
                    motionMode = motionMode,
                    onSetMotionMode = { motionMode = it }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.getBooleanExtra(com.privacychecker.core.tunnel.PrivacyVpnService.EXTRA_OPEN_HEALTH, false)) {
            openHealthTrigger.intValue += 1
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
    openHealthTrigger: Int = 0,
    motionMode: MotionMode = MotionMode.SYSTEM,
    onSetMotionMode: (MotionMode) -> Unit = {}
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

    LaunchedEffect(openHealthTrigger) {
        if (openHealthTrigger > 0) {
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
    val appsListState = rememberLazyListState()
    val motionSpecs = LocalMotionSpecs.current
    val surfaceColor = MaterialTheme.colorScheme.surface
    val railItemColors = NavigationRailItemDefaults.colors(
        indicatorColor = Color.Transparent,
        selectedIconColor = MaterialTheme.colorScheme.primary,
        selectedTextColor = MaterialTheme.colorScheme.primary,
        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
        unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
    )

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(surfaceColor)
    ) {
        val isExpanded = maxWidth >= 600.dp
        val showPrimaryNav = currentRoute != null && !currentRoute.startsWith("app/")

        Row(modifier = Modifier.fillMaxSize()) {
            if (isExpanded && showPrimaryNav) {
                NavigationRail(containerColor = surfaceColor) {
                    NavigationRailItem(
                        selected = currentRoute == "apps",
                        onClick = { navController.navigate("apps") { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.Apps, contentDescription = "Apps") },
                        label = { Text("Apps") },
                        colors = railItemColors
                    )
                    NavigationRailItem(
                        selected = currentRoute == "activity",
                        onClick = { navController.navigate("activity") { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.NetworkCheck, contentDescription = "Activity") },
                        label = { Text("Activity") },
                        colors = railItemColors
                    )
                    NavigationRailItem(
                        selected = currentRoute == "rules",
                        onClick = { navController.navigate("rules") { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.Shield, contentDescription = "Rules") },
                        label = { Text("Rules") },
                        colors = railItemColors
                    )
                    NavigationRailItem(
                        selected = currentRoute == "settings",
                        onClick = { navController.navigate("settings") { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.Settings, contentDescription = "Settings") },
                        label = { Text("Settings") },
                        colors = railItemColors
                    )
                }
            }

            Scaffold(
                modifier = Modifier.weight(1f),
                containerColor = surfaceColor,
                snackbarHost = { SnackbarHost(snackbarHostState) },
                bottomBar = {
                    if (!isExpanded && showPrimaryNav) {
                        val navItems = listOf(
                            Triple("apps", "Apps", Icons.Default.Apps),
                            Triple("activity", "Activity", Icons.Default.NetworkCheck),
                            Triple("rules", "Rules", Icons.Default.Shield),
                            Triple("settings", "Settings", Icons.Default.Settings)
                        )
                        Surface(
                            color = surfaceColor,
                            tonalElevation = 0.dp
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .navigationBarsPadding()
                                    .height(54.dp),
                                horizontalArrangement = Arrangement.SpaceEvenly,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                navItems.forEach { (route, label, icon) ->
                                    val selected = currentRoute == route
                                    val tint = if (selected) {
                                        MaterialTheme.colorScheme.primary
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                    Column(
                                        modifier = Modifier
                                            .weight(1f)
                                            .fillMaxHeight()
                                            .clickable(
                                                interactionSource = remember { MutableInteractionSource() },
                                                indication = null,
                                                role = Role.Tab,
                                                onClick = { navController.navigate(route) { launchSingleTop = true } }
                                            ),
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                        verticalArrangement = Arrangement.Center
                                    ) {
                                        Icon(
                                            imageVector = icon,
                                            contentDescription = label,
                                            tint = tint,
                                            modifier = Modifier.size(22.dp)
                                        )
                                        Text(
                                            text = label,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = tint
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            ) { innerPadding ->
        val navSpring = spring<IntOffset>(dampingRatio = 0.90f, stiffness = 750f)
        val primaryRoutes = setOf("apps", "activity", "rules", "settings")
        NavHost(
            navController = navController,
            startDestination = "apps",
            modifier = Modifier.padding(innerPadding),
            enterTransition = {
                if (motionSpecs.reduced) {
                    EnterTransition.None
                } else if (targetState.destination.route in primaryRoutes && initialState.destination.route in primaryRoutes) {
                    fadeIn(animationSpec = tween(80))
                } else {
                    slideInHorizontally(animationSpec = navSpring) { it / 3 } + fadeIn(animationSpec = tween(80))
                }
            },
            exitTransition = {
                if (motionSpecs.reduced) {
                    ExitTransition.None
                } else if (targetState.destination.route in primaryRoutes && initialState.destination.route in primaryRoutes) {
                    fadeOut(animationSpec = tween(60))
                } else {
                    slideOutHorizontally(animationSpec = navSpring) { -it / 6 } + fadeOut(animationSpec = tween(60))
                }
            },
            popEnterTransition = {
                if (motionSpecs.reduced) {
                    EnterTransition.None
                } else {
                    slideInHorizontally(animationSpec = navSpring) { -it / 4 } + fadeIn(animationSpec = tween(80))
                }
            },
            popExitTransition = {
                if (motionSpecs.reduced) {
                    ExitTransition.None
                } else {
                    slideOutHorizontally(animationSpec = navSpring) { it / 3 } + fadeOut(animationSpec = tween(70))
                }
            }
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
                    listState = appsListState,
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
                    onToggleInternalsRefresh = viewModel::setOptInInternalsRefresh,
                    motionMode = motionMode,
                    onSetMotionMode = onSetMotionMode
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
    }
}
