package com.privacychecker.app

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Process
import android.os.SystemClock
import android.os.UserManager
import android.provider.OpenableColumns
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.privacychecker.core.database.PrivacyAuditorDatabase
import com.privacychecker.core.database.PrivacyAuditorRepository
import com.privacychecker.core.database.RedactedReportExporter
import com.privacychecker.core.inspector.AppInternalsScanner
import com.privacychecker.core.inspector.LocalThreatRulePackStore
import com.privacychecker.core.inspector.NamedApkFile
import com.privacychecker.core.inspector.PackageInventoryScanner
import com.privacychecker.core.inspector.PackageVisibilityDiagnostics
import com.privacychecker.core.inspector.PreInstallAuditEngine
import com.privacychecker.core.inspector.SafeApkInspector
import com.privacychecker.core.inspector.SplitApkValidationException
import android.os.Handler
import android.os.Looper
import android.os.ResultReceiver
import kotlinx.serialization.json.Json
import com.privacychecker.core.model.*
import com.privacychecker.core.tunnel.FirestackEngineSpec
import com.privacychecker.core.tunnel.PrivacyVpnService
import com.privacychecker.core.tunnel.VpnStatusBus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID

data class GuidedComparisonState(
    val selectedPackage: String? = null,
    val actionLabel: String = "Open app & trigger test action",
    val baselineFlowsCount: Int? = null,
    val appliedRuleId: String? = null,
    val appliedRuleLabel: String? = null
)

data class PrivacyAuditorUiState(
    val apps: List<AppInventoryRecord> = emptyList(),
    val showSystemApps: Boolean = false,
    val searchQuery: String = "",
    val isScanningApps: Boolean = false,
    val signerWarningPackages: List<String> = emptyList(),
    val recentFlows: List<FlowObservation> = emptyList(),
    val rules: List<FirewallRule> = emptyList(),
    val testOutcomes: List<UserTestOutcome> = emptyList(),
    val guidedSessions: List<GuidedSession> = emptyList(),
    val activeGuidedSession: GuidedSession? = null,
    val healthTransitions: List<HealthTransitionEvent> = emptyList(),
    val diagnosticOptions: DiagnosticExportOptions = DiagnosticExportOptions(),
    val protectionHealth: ProtectionHealthSummary = ProtectionHealthSummary(
        headline = "Firewall stopped. Enforcement inactive.",
        vpnState = VpnEnforcementState.STOPPED,
        engineName = "Not started",
        engineAvailable = false,
        configuredRuleRevision = 0L,
        acknowledgedRuleRevision = 0L,
        ruleApplyStatus = RuleApplyStatus.ENFORCEMENT_INTERRUPTED,
        activeRuleCount = 0,
        lockdownStatus = SystemVpnLockdownStatus.UNKNOWN,
        profileScope = "Current user profile",
        trafficFamiliesScope = "Routed IPv4/IPv6 TCP & UDP",
        lanScope = "LAN routed through local TUN",
        attributionGapCount = 0L,
        unresolvedHostCount = 0L,
        droppedDiagnosticsCount = 0L,
        recentFlowCount = 0
    ),
    val vpnState: VpnEnforcementState = VpnEnforcementState.STOPPED,
    val vpnDetail: String = "",
    val networkTransport: String = "Unknown",
    val configuredRuleRevision: Long = 0L,
    val acknowledgedRuleRevision: Long = 0L,
    val ruleApplyStatus: RuleApplyStatus = RuleApplyStatus.ENFORCEMENT_INTERRUPTED,
    val activeConnectionScopeNote: String = "VPN stopped.",
    val lastEngineError: String? = null,
    val lockdownStatus: SystemVpnLockdownStatus = SystemVpnLockdownStatus.UNKNOWN,
    val retentionHours: Int = 24,
    val loggingPaused: Boolean = false,
    val bypassLan: Boolean = false,
    val redactionOptions: ExportRedactionOptions = ExportRedactionOptions(),
    val guidedComparison: GuidedComparisonState = GuidedComparisonState(),
    val statusMessage: String? = null,
    val visibilityDiagnostics: PackageVisibilityDiagnostics? = null,
    val variantLabel: String = BuildConfig.VARIANT_LABEL,
    val broadVisibility: Boolean = BuildConfig.BROAD_PACKAGE_VISIBILITY,
    val firestackBundled: Boolean = FirestackEngineSpec.isFirestackBundledInBuild
)

class PrivacyAuditorViewModel(application: Application) : AndroidViewModel(application) {

    private val db = PrivacyAuditorDatabase.getInstance(application)
    private val repository = PrivacyAuditorRepository(db)
    private val scanner = PackageInventoryScanner(application, BuildConfig.VARIANT_LABEL)
    private val apkInspector = SafeApkInspector(emptyList())

    private val localPrefs = MutableStateFlow(LocalConfig())
    private val diagnosticOptsFlow = MutableStateFlow(DiagnosticExportOptions())
    private val selectedAppDetailFlow = MutableStateFlow<AppInventoryRecord?>(null)
    val selectedAppDetail: StateFlow<AppInventoryRecord?> = selectedAppDetailFlow.asStateFlow()
    private val selectedInternalsPkg = MutableStateFlow<String?>(null)
    private val scanningInternalsFlag = MutableStateFlow(false)
    val isScanningInternals: StateFlow<Boolean> = scanningInternalsFlag.asStateFlow()
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    val selectedAppInternalsReports: StateFlow<List<AppInternalsReport>> = selectedInternalsPkg
        .flatMapLatest { pkg ->
            if (pkg.isNullOrBlank()) flowOf(emptyList())
            else combine(
                repository.observeAppInternalsReports(pkg),
                repository.observeRuntimeObservations(pkg),
                repository.observeExternalEvidenceClaims(pkg)
            ) { reports, runtimeObs, externalClaims ->
                reports.mapIndexed { idx, r ->
                    if (idx == 0) {
                        r.copy(
                            runtimeObservations = runtimeObs,
                            externalClaims = externalClaims,
                            counts = r.counts.copy(
                                observedRuntimeSessions = runtimeObs.size,
                                observedCooperativeInvocations = runtimeObs.sumOf { it.traceEvents.size },
                                externalClaims = externalClaims.size
                            )
                        )
                    } else r
                }
            }
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
    private val scanningFlag = MutableStateFlow(false)
    private val signerWarnings = MutableStateFlow<List<String>>(emptyList())
    private val guidedState = MutableStateFlow(GuidedComparisonState())
    private val activeSessionFlow = MutableStateFlow<GuidedSession?>(null)
    private val statusMsg = MutableStateFlow<String?>(null)
    private val visibilityDiag = MutableStateFlow<PackageVisibilityDiagnostics?>(null)
    @Volatile
    private var pendingRefreshRequested = false
    @Volatile
    private var pendingRefreshIncludeDex = false
    @Volatile
    private var pendingSettingsReturnSessionId: String? = null

    private data class LocalConfig(
        val showSystemApps: Boolean = false,
        val searchQuery: String = "",
        val retentionHours: Int = 24,
        val loggingPaused: Boolean = false,
        val bypassLan: Boolean = false,
        val redactionOptions: ExportRedactionOptions = ExportRedactionOptions()
    )

    private data class VpnSlice(
        val state: VpnEnforcementState,
        val detail: String,
        val netTransport: String,
        val configuredRev: Long,
        val ackRev: Long,
        val applyStatus: RuleApplyStatus,
        val scopeNote: String,
        val engineError: String?,
        val lockdown: SystemVpnLockdownStatus,
        val engineName: String,
        val engineAvailable: Boolean,
        val droppedDiagnostics: Long,
        val lastDegradation: String?
    )

    private val vpnCombined = combine(
        combine(VpnStatusBus.state, VpnStatusBus.detail, VpnStatusBus.networkTransport) { s, d, n -> Triple(s, d, n) },
        combine(
            VpnStatusBus.configuredRevision,
            VpnStatusBus.acknowledgedRevision,
            VpnStatusBus.ruleApplyStatus
        ) { c, a, st -> Triple(c, a, st) },
        combine(
            VpnStatusBus.activeConnectionScopeNote,
            VpnStatusBus.lastEngineError,
            VpnStatusBus.lockdownStatus
        ) { note, err, lock -> Triple(note, err, lock) },
        combine(
            VpnStatusBus.engineName,
            VpnStatusBus.engineAvailable,
            VpnStatusBus.droppedDiagnosticsCount,
            VpnStatusBus.lastDegradationReason
        ) { eng, avail, dropped, deg -> listOf(eng, avail, dropped, deg) }
    ) { base, rev, extra, eng ->
        VpnSlice(
            state = base.first,
            detail = base.second,
            netTransport = base.third,
            configuredRev = rev.first,
            ackRev = rev.second,
            applyStatus = rev.third,
            scopeNote = extra.first,
            engineError = extra.second,
            lockdown = extra.third,
            engineName = eng[0] as String,
            engineAvailable = eng[1] as Boolean,
            droppedDiagnostics = eng[2] as Long,
            lastDegradation = eng[3] as String?
        )
    }

    private val repoCombined = combine(
        repository.observeApps(),
        repository.observeRecentFlows(),
        repository.observeRules(),
        repository.observeTestOutcomes(),
        repository.observeGuidedSessions(),
        repository.observeHealthTransitions()
    ) { arr ->
        @Suppress("UNCHECKED_CAST")
        RepoSlice(
            apps = arr[0] as List<AppInventoryRecord>,
            flows = arr[1] as List<FlowObservation>,
            rules = arr[2] as List<FirewallRule>,
            outcomes = arr[3] as List<UserTestOutcome>,
            sessions = arr[4] as List<GuidedSession>,
            transitions = arr[5] as List<HealthTransitionEvent>
        )
    }

    private data class RepoSlice(
        val apps: List<AppInventoryRecord>,
        val flows: List<FlowObservation>,
        val rules: List<FirewallRule>,
        val outcomes: List<UserTestOutcome>,
        val sessions: List<GuidedSession>,
        val transitions: List<HealthTransitionEvent>
    )

    private val metaCombined = combine(
        localPrefs,
        scanningFlag,
        signerWarnings,
        combine(guidedState, activeSessionFlow) { g, active -> g to active },
        combine(statusMsg, visibilityDiag) { msg, diag -> msg to diag }
    ) { cfg, isScanning, sigWarn, guidedPair, msgDiag ->
        MetaSlice(cfg, isScanning, sigWarn, guidedPair.first, guidedPair.second, msgDiag.first, msgDiag.second)
    }

    private data class MetaSlice(
        val cfg: LocalConfig,
        val isScanning: Boolean,
        val sigWarn: List<String>,
        val guided: GuidedComparisonState,
        val activeSession: GuidedSession?,
        val msg: String?,
        val diag: PackageVisibilityDiagnostics?
    )

    val uiState: StateFlow<PrivacyAuditorUiState> = combine(
        repoCombined,
        vpnCombined,
        metaCombined,
        diagnosticOptsFlow
    ) { repo, vpn, meta, diagOpts ->
        val health = buildProtectionHealthSummary(
            vpn = vpn,
            rules = repo.rules,
            flows = repo.flows,
            bypassLan = meta.cfg.bypassLan
        )
        PrivacyAuditorUiState(
            apps = repo.apps,
            showSystemApps = meta.cfg.showSystemApps,
            searchQuery = meta.cfg.searchQuery,
            isScanningApps = meta.isScanning,
            signerWarningPackages = meta.sigWarn,
            recentFlows = repo.flows,
            rules = repo.rules,
            testOutcomes = repo.outcomes,
            guidedSessions = repo.sessions,
            activeGuidedSession = meta.activeSession,
            healthTransitions = repo.transitions,
            diagnosticOptions = diagOpts,
            protectionHealth = health,
            vpnState = vpn.state,
            vpnDetail = vpn.detail,
            networkTransport = vpn.netTransport,
            configuredRuleRevision = vpn.configuredRev,
            acknowledgedRuleRevision = vpn.ackRev,
            ruleApplyStatus = vpn.applyStatus,
            activeConnectionScopeNote = vpn.scopeNote,
            lastEngineError = vpn.engineError,
            lockdownStatus = vpn.lockdown,
            retentionHours = meta.cfg.retentionHours,
            loggingPaused = meta.cfg.loggingPaused,
            bypassLan = meta.cfg.bypassLan,
            redactionOptions = meta.cfg.redactionOptions,
            guidedComparison = meta.guided,
            statusMessage = meta.msg,
            visibilityDiagnostics = meta.diag,
            variantLabel = BuildConfig.VARIANT_LABEL,
            broadVisibility = BuildConfig.BROAD_PACKAGE_VISIBILITY,
            firestackBundled = FirestackEngineSpec.isFirestackBundledInBuild
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = PrivacyAuditorUiState()
    )

    private val packageChangeReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            refreshInstalledApps(includeStaticDexScan = true)
        }
    }

    init {
        val pkgFilter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        ContextCompat.registerReceiver(
            application,
            packageChangeReceiver,
            pkgFilter,
            ContextCompat.RECEIVER_EXPORTED
        )
        viewModelScope.launch {
            repository.expireRulesIfNeeded(System.currentTimeMillis(), SystemClock.elapsedRealtime())
            if (VpnStatusBus.state.value == VpnEnforcementState.STOPPED) {
                repository.markInProgressSessionsInterrupted("App or VPN session restarted before completion.")
            }
            // Fast metadata scan first, then background static DEX scan for non-system apps.
            refreshInstalledAppsSuspend(includeStaticDexScan = false)
            refreshInstalledAppsSuspend(includeStaticDexScan = true)
        }
    }

    override fun onCleared() {
        runCatching { getApplication<Application>().unregisterReceiver(packageChangeReceiver) }
        super.onCleared()
    }

    fun onGetInstalledAppsPermissionResult(granted: Boolean) {
        statusMsg.value = if (granted) {
            "GET_INSTALLED_APPS granted; refreshing app inventory."
        } else {
            "GET_INSTALLED_APPS denied; enable 'Get installed apps' in App Info -> Other permissions or use Import APK."
        }
        refreshInstalledApps(includeStaticDexScan = true)
    }

    fun refreshInstalledApps(includeStaticDexScan: Boolean = true) {
        if (scanningFlag.value) {
            pendingRefreshRequested = true
            if (includeStaticDexScan) pendingRefreshIncludeDex = true
            return
        }
        viewModelScope.launch {
            refreshInstalledAppsSuspend(includeStaticDexScan)
        }
    }

    private suspend fun refreshInstalledAppsSuspend(includeStaticDexScan: Boolean) {
        if (scanningFlag.value) {
            pendingRefreshRequested = true
            if (includeStaticDexScan) pendingRefreshIncludeDex = true
            return
        }
        var nextIncludeDex = includeStaticDexScan
        do {
            pendingRefreshRequested = false
            pendingRefreshIncludeDex = false
            scanningFlag.value = true
            runCatching {
                val scanned = scanner.scanInstalledApps(
                    includeStaticDexScan = nextIncludeDex,
                    skipSystemDexScan = true
                )
                visibilityDiag.value = scanner.inspectVisibilityDiagnostics(
                    scannedRecords = scanned,
                    broadVisibilityDeclared = BuildConfig.BROAD_PACKAGE_VISIBILITY
                )
                val changedSigners = repository.saveAppSnapshots(scanned, pruneMissingInstalled = true)
                if (changedSigners.isNotEmpty()) {
                    signerWarnings.value = changedSigners
                    statusMsg.value = "Signer changed for: ${changedSigners.joinToString()}. Rules paused pending reconfirmation."
                }
            }.onFailure { err ->
                statusMsg.value = "Inventory scan error: ${err.message}"
            }
            scanningFlag.value = false
            nextIncludeDex = pendingRefreshIncludeDex
        } while (pendingRefreshRequested)
    }

    fun inspectPackageDeep(packageName: String) {
        viewModelScope.launch {
            runCatching {
                selectedAppDetailFlow.value = repository.getApp(packageName)
                val record = scanner.inspectSinglePackage(packageName, includeStaticDexScan = true)
                if (record != null) {
                    val changed = repository.saveAppSnapshots(listOf(record), pruneMissingInstalled = false)
                    selectedAppDetailFlow.value = repository.getApp(packageName) ?: record
                    if (changed.isNotEmpty()) {
                        signerWarnings.value = (signerWarnings.value + changed).distinct()
                    }
                }
            }
        }
    }

    private var preInstallJob: kotlinx.coroutines.Job? = null
    private val _preInstallStage = MutableStateFlow<String?>(null)
    val preInstallStage: StateFlow<String?> = _preInstallStage.asStateFlow()

    private val _activePreInstallAudit = MutableStateFlow<PreInstallAuditReport?>(null)
    val activePreInstallAudit: StateFlow<PreInstallAuditReport?> = _activePreInstallAudit.asStateFlow()

    @Volatile
    private var lastCheckedScan: com.privacychecker.core.inspector.ApkStaticScanResult? = null
    @Volatile
    private var lastCheckedInternals: AppInternalsReport? = null
    @Volatile
    private var lastCheckedDigests: Map<String, String> = emptyMap()

    fun checkApkBeforeInstall(uri: Uri) {
        preInstallJob?.cancel()
        preInstallJob = viewModelScope.launch {
            val ctx = getApplication<Application>()
            val tempFile = File(ctx.cacheDir, "precheck_${System.currentTimeMillis()}.apk")
            try {
                _activePreInstallAudit.value = null
                _preInstallStage.value = "Verifying file"
                val displayName = resolveDisplayName(uri) ?: "candidate.apk"
                val copied = withContext(Dispatchers.IO) {
                    ctx.contentResolver.openInputStream(uri)?.use { stream ->
                        apkInspector.copyBoundedStreamToTempFile(stream, tempFile)
                    } ?: false
                }
                if (!copied) {
                    statusMsg.value = "Check APK aborted: unreadable or exceeds 256 MB safety limit."
                    _preInstallStage.value = null
                    return@launch
                }

                _preInstallStage.value = "Inspecting capabilities"
                val scanResult = withContext(Dispatchers.IO) {
                    apkInspector.validateAndInspectSplitApks(listOf(NamedApkFile(tempFile, displayName)))
                }

                _preInstallStage.value = "Reviewing code evidence"
                val pkg = scanResult.parsedManifest?.packageName ?: "unknown.package"
                val verName = scanResult.parsedManifest?.versionName ?: "unknown"
                val verCode = scanResult.parsedManifest?.versionCode ?: 0L
                val internalsReport = withContext(Dispatchers.IO) {
                    runCatching {
                        AppInternalsScanner.inspectInstalledOrImportedApks(
                            apkEntries = listOf(NamedApkFile(tempFile, displayName)),
                            packageNameHint = pkg,
                            appLabelHint = displayName,
                            versionNameHint = verName,
                            versionCodeHint = verCode,
                            profileScope = "Pre-install (not installed)"
                        )
                    }.getOrNull()
                }
                val sha256 = withContext(Dispatchers.IO) {
                    val md = java.security.MessageDigest.getInstance("SHA-256")
                    tempFile.inputStream().use { s ->
                        val buf = ByteArray(8192)
                        while (true) {
                            val r = s.read(buf)
                            if (r <= 0) break
                            md.update(buf, 0, r)
                        }
                    }
                    md.digest().joinToString("") { "%02x".format(it) }
                }
                val digests = mapOf("base.apk" to sha256)
                lastCheckedScan = scanResult
                lastCheckedInternals = internalsReport
                lastCheckedDigests = digests

                _activePreInstallAudit.value = PreInstallAuditEngine.audit(
                    scanResult = scanResult,
                    internalsReport = internalsReport,
                    artifactDigests = digests
                )
            } catch (_: kotlinx.coroutines.CancellationException) {
                statusMsg.value = "Pre-install APK check cancelled."
            } catch (t: Throwable) {
                statusMsg.value = "Pre-install APK check failed safely: ${t.message}"
            } finally {
                tempFile.delete()
                _preInstallStage.value = null
            }
        }
    }

    fun cancelPreInstallAudit() {
        preInstallJob?.cancel()
        _preInstallStage.value = null
    }

    fun dismissPreInstallAudit() {
        preInstallJob?.cancel()
        _preInstallStage.value = null
        _activePreInstallAudit.value = null
    }

    fun importBehaviorLabReport(uri: Uri) {
        val scan = lastCheckedScan ?: return
        viewModelScope.launch {
            val ctx = getApplication<Application>()
            try {
                val jsonText = withContext(Dispatchers.IO) {
                    ctx.contentResolver.openInputStream(uri)?.use { stream ->
                        val out = java.io.ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        var remaining = 1024 * 1024
                        while (remaining > 0) {
                            val n = stream.read(buf, 0, minOf(buf.size, remaining))
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            remaining -= n
                        }
                        String(out.toByteArray(), Charsets.UTF_8)
                    }
                } ?: run {
                    statusMsg.value = "Lab report import failed: unreadable file."
                    return@launch
                }
                val lab = Json { ignoreUnknownKeys = true }.decodeFromString(BehaviorLabReport.serializer(), jsonText)
                val updated = PreInstallAuditEngine.audit(
                    scanResult = scan,
                    internalsReport = lastCheckedInternals,
                    artifactDigests = lastCheckedDigests,
                    labReport = lab
                )
                _activePreInstallAudit.value = updated
                statusMsg.value = if (updated.importedLabReport != null) {
                    "Attached verified behavior lab report for ${updated.packageName}."
                } else {
                    "Rejected behavior lab report: SHA-256 or schema mismatch."
                }
            } catch (t: Throwable) {
                statusMsg.value = "Rejected invalid lab report: ${t.message}"
            }
        }
    }

    fun importApkUri(uri: Uri) {
        viewModelScope.launch {
            scanningFlag.value = true
            val ctx = getApplication<Application>()
            val tempFile = File(ctx.cacheDir, "import_${System.currentTimeMillis()}.apk")
            try {
                val displayName = resolveDisplayName(uri) ?: "imported.apk"
                val copied = withContext(Dispatchers.IO) {
                    ctx.contentResolver.openInputStream(uri)?.use { stream ->
                        apkInspector.copyBoundedStreamToTempFile(stream, tempFile)
                    } ?: false
                }
                if (!copied) {
                    statusMsg.value = "APK import aborted: unreadable or exceeds 256 MB safety limit."
                } else {
                    val record = scanner.inspectImportedApk(tempFile, displayName)
                    repository.saveAppSnapshots(listOf(record))
                    statusMsg.value = "Imported & inspected $displayName (${record.trackerMatches.size} code match(es))."
                }
            } catch (t: Throwable) {
                statusMsg.value = "APK import failed safely: ${t.message}"
            } finally {
                tempFile.delete()
                scanningFlag.value = false
            }
        }
    }

    fun importSplitApkUris(uris: List<Uri>) {
        if (uris.isEmpty()) return
        if (uris.size == 1) {
            importApkUri(uris.first())
            return
        }
        viewModelScope.launch {
            scanningFlag.value = true
            val ctx = getApplication<Application>()
            val tempEntries = mutableListOf<NamedApkFile>()
            try {
                if (uris.size > SafeApkInspector.MAX_SPLIT_APKS) {
                    statusMsg.value = "Split APK import aborted: max ${SafeApkInspector.MAX_SPLIT_APKS} APKs allowed."
                    return@launch
                }
                val batchTs = System.currentTimeMillis()
                for ((idx, uri) in uris.withIndex()) {
                    val displayName = resolveDisplayName(uri) ?: "split_$idx.apk"
                    val tempFile = File(ctx.cacheDir, "import_split_${batchTs}_$idx.apk")
                    tempEntries += NamedApkFile(tempFile, displayName)
                    val copied = withContext(Dispatchers.IO) {
                        ctx.contentResolver.openInputStream(uri)?.use { stream ->
                            apkInspector.copyBoundedStreamToTempFile(stream, tempFile)
                        } ?: false
                    }
                    if (!copied) {
                        statusMsg.value = "Split APK import aborted: '$displayName' unreadable or exceeds 256 MB safety limit."
                        return@launch
                    }
                }
                val record = scanner.inspectImportedSplitApks(tempEntries)
                repository.saveAppSnapshots(listOf(record))
                statusMsg.value = "Validated & imported ${record.packageName} (${record.artifactCoverage.scannedSplits.size} split(s), ${record.trackerMatches.size} code match(es))."
            } catch (e: SplitApkValidationException) {
                statusMsg.value = "Split APK validation rejected: ${e.message}"
            } catch (t: Throwable) {
                statusMsg.value = "Split APK import failed safely: ${t.message}"
            } finally {
                tempEntries.forEach { it.file.delete() }
                scanningFlag.value = false
            }
        }
    }

    private fun resolveDisplayName(uri: Uri): String? {
        val ctx = getApplication<Application>()
        return runCatching {
            ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            }
        }.getOrNull()
    }

    fun setSearchQuery(query: String) {
        localPrefs.update { it.copy(searchQuery = query) }
    }

    fun setShowSystemApps(show: Boolean) {
        localPrefs.update { it.copy(showSystemApps = show) }
    }

    fun setRetentionHours(hours: Int) {
        localPrefs.update { it.copy(retentionHours = hours) }
    }

    fun setBypassLan(bypass: Boolean) {
        localPrefs.update { it.copy(bypassLan = bypass) }
        if (VpnStatusBus.state.value != VpnEnforcementState.STOPPED) {
            statusMsg.value = "Restart local VPN (Stop -> Monitor/Enforce) to apply LAN route change."
        }
    }

    fun setRedactionOptions(options: ExportRedactionOptions) {
        localPrefs.update { it.copy(redactionOptions = options) }
    }

    fun toggleLoggingPaused() {
        if (VpnStatusBus.state.value == VpnEnforcementState.STOPPED) {
            statusMsg.value = "Local VPN is stopped. Start Monitor or Enforce Rules first."
            return
        }
        val next = !localPrefs.value.loggingPaused
        localPrefs.update { it.copy(loggingPaused = next) }
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, PrivacyVpnService::class.java).apply {
            action = if (next) PrivacyVpnService.ACTION_PAUSE else PrivacyVpnService.ACTION_RESUME
        }
        ctx.startService(intent)
    }

    fun startVpn(monitorOnly: Boolean) {
        localPrefs.update { it.copy(loggingPaused = false) }
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, PrivacyVpnService::class.java).apply {
            action = PrivacyVpnService.ACTION_START
            putExtra(PrivacyVpnService.EXTRA_MONITOR_ONLY, monitorOnly)
            putExtra(PrivacyVpnService.EXTRA_RETENTION_HOURS, localPrefs.value.retentionHours)
            putExtra(PrivacyVpnService.EXTRA_BYPASS_LAN, localPrefs.value.bypassLan)
        }
        ctx.startForegroundService(intent)
    }

    fun stopVpn() {
        if (VpnStatusBus.state.value == VpnEnforcementState.STOPPED) {
            return
        }
        localPrefs.update { it.copy(loggingPaused = false) }
        val ctx = getApplication<Application>()
        val intent = Intent(ctx, PrivacyVpnService::class.java).apply {
            action = PrivacyVpnService.ACTION_STOP
        }
        ctx.startService(intent)
    }

    fun hasCompetingActiveVpn(): Boolean {
        if (VpnStatusBus.state.value != VpnEnforcementState.STOPPED) return false
        val cm = getApplication<Application>().getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return false
        val active = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(active) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    fun createRule(
        scope: RuleScope,
        targetType: RuleTargetType,
        packageName: String?,
        targetValue: String,
        reason: String,
        durationMinutes: Int? = null,
        compatibilityWarning: String? = null
    ) {
        viewModelScope.launch {
            val nowWall = System.currentTimeMillis()
            val nowElapsed = SystemClock.elapsedRealtime()
            val expiresAt = durationMinutes?.let { nowWall + it * 60_000L }
            val monoExpires = durationMinutes?.let { nowElapsed + it * 60_000L }
            val appRecord = if (packageName != null) repository.getApp(packageName) else null
            val pinnedSigner = appRecord?.signingIdentity?.sha256Digests?.firstOrNull()
            val profileScope = appRecord?.profileScope

            val created = repository.addRule(
                scope = scope,
                targetType = targetType,
                packageName = packageName,
                targetValue = targetValue,
                reason = reason,
                expiresAtEpochMs = expiresAt,
                pinnedSignerSha256 = pinnedSigner,
                profileScope = profileScope,
                compatibilityWarning = compatibilityWarning,
                monotonicCreatedElapsedMs = if (durationMinutes != null) nowElapsed else null,
                monotonicExpiresElapsedMs = monoExpires
            )
            if (guidedState.value.selectedPackage == packageName) {
                guidedState.update {
                    it.copy(
                        appliedRuleId = created.id,
                        appliedRuleLabel = "${created.targetType.name}: ${created.targetValue}"
                    )
                }
            }
            statusMsg.value = "Rule applied (${created.targetType.name} -> ${created.targetValue})."
        }
    }

    fun toggleOrReconfirmRule(ruleId: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.toggleOrReconfirmRule(ruleId, enabled)
        }
    }

    fun deleteRule(ruleId: String) {
        viewModelScope.launch {
            repository.deleteRule(ruleId)
            statusMsg.value = "Rule removed (use Undo to restore)."
        }
    }

    fun undoLastRuleChange() {
        viewModelScope.launch {
            val undone = repository.undoLastRuleChange()
            statusMsg.value = if (undone) "Reverted last firewall rule change." else "Nothing to undo."
        }
    }

    fun clearFlowHistory() {
        viewModelScope.launch {
            repository.clearAllOwnedHistory()
            statusMsg.value = "Cleared flow history, diagnostics, and session receipts (firewall rules preserved)."
        }
    }

    fun resetCorruptedRulesOnly() {
        viewModelScope.launch {
            repository.resetCorruptedRulesOnly()
            statusMsg.value = "Reset firewall rules only (flow history and inventory preserved)."
        }
    }

    fun updateDiagnosticOptions(options: DiagnosticExportOptions) {
        diagnosticOptsFlow.value = options
    }

    fun buildDiagnosticPreviewJson(): String {
        val st = uiState.value
        return RedactedReportExporter.buildDiagnosticReportJson(
            appVersionName = BuildConfig.VERSION_NAME,
            appVersionCode = BuildConfig.VERSION_CODE.toLong(),
            osMajorVersion = Build.VERSION.RELEASE.substringBefore('.').toIntOrNull() ?: Build.VERSION.SDK_INT,
            sdkInt = Build.VERSION.SDK_INT,
            buildVariant = BuildConfig.VARIANT_LABEL,
            health = st.protectionHealth,
            flows = st.recentFlows,
            transitions = st.healthTransitions,
            options = st.diagnosticOptions
        )
    }

    fun exportDiagnosticToUri(uri: Uri) {
        viewModelScope.launch {
            val payload = buildDiagnosticPreviewJson()
            withContext(Dispatchers.IO) {
                getApplication<Application>().contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(payload.toByteArray(Charsets.UTF_8))
                }
            }
            statusMsg.value = "Exported privacy-safe diagnostic JSON."
        }
    }

    private fun buildProtectionHealthSummary(
        vpn: VpnSlice,
        rules: List<FirewallRule>,
        flows: List<FlowObservation>,
        bypassLan: Boolean
    ): ProtectionHealthSummary {
        val activeRules = rules.count { it.enabled && !it.requiresSignerReconfirmation }
        val attributionGaps = flows.count { it.decision == FlowDecision.ALLOWED_UNKNOWN_OWNER_GAP }.toLong()
        val unresolvedHosts = flows.count { it.decision == FlowDecision.ALLOWED_UNRESOLVED_HOST }.toLong()
        val replaced = vpn.lastDegradation?.contains("replaced", ignoreCase = true) == true ||
            vpn.lastDegradation?.contains("revoked", ignoreCase = true) == true

        val headline = when {
            vpn.state == VpnEnforcementState.STOPPED && replaced ->
                "VPN replaced. Rules paused."
            vpn.state == VpnEnforcementState.STOPPED ->
                "Firewall stopped. Enforcement inactive."
            vpn.state == VpnEnforcementState.PAUSED ->
                "Firewall paused. Enforcement suspended."
            !vpn.engineAvailable ->
                "Engine unavailable. Local forwarding is not running."
            vpn.state == VpnEnforcementState.MONITORING ->
                "Monitoring only (default allow). ${flows.size} recent flow(s)."
            attributionGaps > 0 ->
                "Firewall running. $activeRules rule(s) active. Some connections could not be attributed."
            flows.isEmpty() ->
                "Firewall running. $activeRules rule(s) active. No recent flows observed."
            else ->
                "Firewall running. $activeRules rule(s) active."
        }

        val recommendedAction = when {
            vpn.state == VpnEnforcementState.PAUSED -> RecoveryActionType.START_OR_RESUME_VPN
            vpn.state == VpnEnforcementState.STOPPED && replaced -> RecoveryActionType.OPEN_ANDROID_VPN_SETTINGS
            vpn.applyStatus == RuleApplyStatus.FAILED -> RecoveryActionType.RESTORE_LAST_WORKING_RULES
            !vpn.engineAvailable && vpn.state != VpnEnforcementState.STOPPED -> RecoveryActionType.OPEN_ANDROID_VPN_SETTINGS
            else -> RecoveryActionType.NONE
        }

        val guidance = when (recommendedAction) {
            RecoveryActionType.START_OR_RESUME_VPN -> "Tap Resume to re-enable local enforcement."
            RecoveryActionType.OPEN_ANDROID_VPN_SETTINGS -> "Inspect Android VPN settings to review competing VPNs or Always-on Lockdown."
            RecoveryActionType.RESTORE_LAST_WORKING_RULES -> "Engine rejected latest rule update; previous acknowledged snapshot kept."
            RecoveryActionType.RESET_CORRUPTED_CONFIG -> "Reset affected rules if configuration cannot be parsed."
            RecoveryActionType.NONE -> if (vpn.state.isEnforcing) "Local forwarding and deterministic rule evaluation are healthy." else "Start Monitor or Enforce Rules from Activity."
        }

        val userManager = getApplication<Application>().getSystemService(Context.USER_SERVICE) as? UserManager
        val profileCount = runCatching { userManager?.userProfiles?.size ?: 1 }.getOrDefault(1)
        val currentUserId = Process.myUserHandle().hashCode()
        val workProfileStatus = if (profileCount > 1) {
            "Multiple user/work profiles detected ($profileCount). Each profile runs an independent VPN scope; pause Work Profile in Android Settings to suspend work apps."
        } else {
            "No secondary/work profile active on this user. Work Profile isolation is unavailable unless provisioned."
        }
        val privateSpaceStatus = if (Build.VERSION.SDK_INT >= 35) {
            "Android 15+ Private Space supported by OS; when locked/hidden it uses a separate profile scope outside this profile's VPN."
        } else {
            "Unavailable on Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}); Private Space requires Android 15+ (API 35+)."
        }

        val attributedCount = flows.count { it.attributionStatus == UidAttributionStatus.UNIQUE_OWNER }
        val coverageBreakdown = DeviceCoverageBreakdown(
            routedTrafficScope = "Routed IPv4 & IPv6 TCP/UDP entering local TUN (${vpn.engineName})",
            observedAttributionSummary = "$attributedCount unique-owner flow(s), $attributionGaps unknown-owner flow(s), $unresolvedHosts unresolved-host flow(s)",
            excludedRoutesSummary = if (bypassLan) {
                "RFC1918/link-local/ULA LAN subnets bypassed (API 33+ route exclusion active)"
            } else {
                "No LAN exclusion (LAN routed through local TUN)"
            },
            currentProfileSummary = "User $currentUserId (single-profile VPN scope)",
            workProfileStatus = workProfileStatus,
            privateSpaceStatus = privateSpaceStatus,
            unavailablePathsSummary = "Loopback (127.0.0.1 / ::1), Binder IPC, other profiles, and privileged system daemons bypass VpnService. Encrypted payloads (TLS/QUIC/ECH) remain opaque."
        )

        val vpnConsentGranted = runCatching { VpnService.prepare(getApplication()) == null }.getOrDefault(false)
        val capabilityStatuses = listOf(
            DeviceCapabilityStatus(
                feature = "Local VPN Firewall",
                status = when {
                    !vpnConsentGranted -> CapabilityStatus.NEEDS_ANDROID_CONSENT
                    !vpn.engineAvailable && vpn.state != VpnEnforcementState.STOPPED -> CapabilityStatus.LIMITED_COVERAGE
                    else -> CapabilityStatus.AVAILABLE
                },
                detail = if (vpnConsentGranted) "Android VPN consent granted (${vpn.engineName})." else "Tap Monitor or Enforce Rules to grant Android VPN consent."
            ),
            DeviceCapabilityStatus(
                feature = "TLS / QUIC / ECH Payload Inspection",
                status = CapabilityStatus.LIMITED_COVERAGE,
                detail = "Encrypted payloads remain opaque; ECH outer SNI does not verify inner hostnames and QUIC SNI is unavailable on gVisor socket path."
            ),
            DeviceCapabilityStatus(
                feature = "Loopback & Binder IPC Interception",
                status = CapabilityStatus.UNAVAILABLE_ON_DEVICE,
                detail = "Stock VpnService cannot intercept 127.0.0.1 loopback, Binder IPC, or privileged system daemons without root."
            ),
            DeviceCapabilityStatus(
                feature = "Android Private Space",
                status = if (Build.VERSION.SDK_INT >= 35) CapabilityStatus.AVAILABLE else CapabilityStatus.UNAVAILABLE_ON_DEVICE,
                detail = privateSpaceStatus
            )
        )

        return ProtectionHealthSummary(
            headline = headline,
            vpnState = vpn.state,
            engineName = vpn.engineName,
            engineAvailable = vpn.engineAvailable,
            configuredRuleRevision = vpn.configuredRev,
            acknowledgedRuleRevision = vpn.ackRev,
            ruleApplyStatus = vpn.applyStatus,
            activeRuleCount = activeRules,
            lockdownStatus = vpn.lockdown,
            profileScope = "User $currentUserId (current profile only)",
            trafficFamiliesScope = "Routed IPv4 & IPv6 TCP/UDP (excludes loopback & privileged daemons)",
            lanScope = if (bypassLan) "LAN subnets bypassed (API 33+)" else "LAN routed through local TUN",
            attributionGapCount = attributionGaps,
            unresolvedHostCount = unresolvedHosts,
            droppedDiagnosticsCount = vpn.droppedDiagnostics,
            recentFlowCount = flows.size,
            lastDegradationReason = vpn.lastDegradation,
            recommendedAction = recommendedAction,
            actionGuidance = guidance,
            coverageBreakdown = coverageBreakdown,
            capabilityStatuses = capabilityStatuses
        )
    }

    // Guided comparison workflow
    fun selectAppForComparison(packageName: String) {
        val currentFlows = uiState.value.recentFlows.count { it.packageName == packageName }
        guidedState.value = GuidedComparisonState(
            selectedPackage = packageName,
            baselineFlowsCount = currentFlows
        )
    }

    fun updateComparisonActionLabel(label: String) {
        guidedState.update { it.copy(actionLabel = label) }
    }

    fun recordComparisonOutcome(outcome: FeatureOutcomeStatus, notes: String) {
        val g = guidedState.value
        val pkg = g.selectedPackage ?: return
        val matchingFlows = uiState.value.recentFlows.filter { it.packageName == pkg }
        val blockedCount = matchingFlows.count { it.decision.name.startsWith("BLOCKED") }
        viewModelScope.launch {
            repository.recordTestOutcome(
                UserTestOutcome(
                    packageName = pkg,
                    ruleId = g.appliedRuleId,
                    actionLabel = g.actionLabel,
                    baselineFlowsCount = g.baselineFlowsCount ?: 0,
                    postRuleFlowsCount = matchingFlows.size,
                    blockedFlowsCount = blockedCount,
                    featureOutcome = outcome,
                    notes = notes,
                    recordedAtEpochMs = System.currentTimeMillis()
                )
            )
            statusMsg.value = "Recorded test outcome: ${outcome.displayLabel} for $pkg."
        }
    }

    fun exportRedactedReportToUri(uri: Uri) {
        viewModelScope.launch {
            val flows = repository.getRecentFlowsSnapshot()
            val reportJson = RedactedReportExporter.buildReportJson(
                flows = flows,
                options = localPrefs.value.redactionOptions
            )
            withContext(Dispatchers.IO) {
                getApplication<Application>().contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(reportJson.toByteArray(Charsets.UTF_8))
                }
            }
            statusMsg.value = "Exported redacted JSON report (${flows.size} flow groups)."
        }
    }

    fun clearStatusMessage() {
        statusMsg.value = null
    }

    // --- Guided Before-and-After Session ("Check a change") ---

    fun startGuidedSession(packageName: String, actionLabel: String = "Open app & test feature") {
        val app = uiState.value.apps.firstOrNull { it.packageName == packageName }
        val pkgFlows = uiState.value.recentFlows.filter { it.packageName == packageName }
        val permMap = app?.capabilities
            ?.filter { it.category == PermissionCategory.RUNTIME || it.category == PermissionCategory.SPECIAL_ACCESS_AND_ROLES }
            ?.associate { it.name to it.grantState }
            .orEmpty()
        val now = System.currentTimeMillis()
        val session = GuidedSession(
            sessionId = UUID.randomUUID().toString(),
            packageName = packageName,
            appLabel = app?.appLabel ?: packageName,
            actionLabel = actionLabel.ifBlank { "Test app action" },
            phase = GuidedSessionPhase.BASELINE,
            baselineWindowStartMs = now,
            baselineAppVersion = app?.let { "${it.versionName} (${it.versionCode})" } ?: "Unknown",
            baselineNetworkTransport = uiState.value.networkTransport,
            baselineCoverageLabel = "${uiState.value.vpnState.displayLabel} | ${uiState.value.ruleApplyStatus.displayLabel}",
            baselinePermissionStates = permMap,
            baselineFlowCount = pkgFlows.size,
            baselineBytesOut = pkgFlows.sumOf { it.bytesOut },
            createdAtEpochMs = now,
            updatedAtEpochMs = now
        )
        activeSessionFlow.value = session
        guidedState.value = GuidedComparisonState(
            selectedPackage = packageName,
            actionLabel = session.actionLabel,
            baselineFlowsCount = pkgFlows.size
        )
        viewModelScope.launch { repository.saveGuidedSession(session) }
    }

    fun updateActiveGuidedActionLabel(label: String) {
        guidedState.update { it.copy(actionLabel = label) }
        val cur = activeSessionFlow.value ?: return
        val updated = cur.copy(actionLabel = label, updatedAtEpochMs = System.currentTimeMillis())
        activeSessionFlow.value = updated
        viewModelScope.launch { repository.saveGuidedSession(updated) }
    }

    fun completeBaselineStep() {
        val cur = activeSessionFlow.value ?: return
        val now = System.currentTimeMillis()
        val pkgFlows = uiState.value.recentFlows.filter { it.packageName == cur.packageName }
        val updated = cur.copy(
            phase = GuidedSessionPhase.CHANGE_APPLIED,
            baselineWindowEndMs = now,
            baselineFlowCount = pkgFlows.size,
            baselineBytesOut = pkgFlows.sumOf { it.bytesOut },
            updatedAtEpochMs = now
        )
        activeSessionFlow.value = updated
        viewModelScope.launch { repository.saveGuidedSession(updated) }
    }

    fun applyGuidedFirewallChange(
        targetType: RuleTargetType,
        targetValue: String,
        durationMinutes: Int = 10
    ) {
        val cur = activeSessionFlow.value ?: return
        viewModelScope.launch {
            val nowWall = System.currentTimeMillis()
            val nowElapsed = SystemClock.elapsedRealtime()
            val expiresWall = nowWall + durationMinutes * 60_000L
            val expiresElapsed = nowElapsed + durationMinutes * 60_000L
            val appRecord = repository.getApp(cur.packageName)
            val created = repository.addRule(
                scope = RuleScope.APP_SPECIFIC,
                targetType = targetType,
                packageName = cur.packageName,
                targetValue = targetValue,
                reason = "Guided check trial (${durationMinutes}m): ${cur.actionLabel}",
                expiresAtEpochMs = expiresWall,
                pinnedSignerSha256 = appRecord?.signingIdentity?.sha256Digests?.firstOrNull(),
                profileScope = appRecord?.profileScope,
                compatibilityWarning = if (targetType == RuleTargetType.APP_OFFLINE) {
                    "App-wide offline rule blocks all attributed TCP/UDP traffic for ${cur.appLabel}."
                } else {
                    "First-party features and telemetry may share $targetValue; undo if a feature breaks."
                },
                trialId = cur.sessionId,
                monotonicCreatedElapsedMs = nowElapsed,
                monotonicExpiresElapsedMs = expiresElapsed
            )
            val updated = cur.copy(
                phase = GuidedSessionPhase.REPEAT_ACTION,
                changeKind = GuidedChangeKind.FIREWALL_RULE,
                intendedChangeDescription = "Temporary ${durationMinutes}m ${targetType.name} rule (target=$targetValue, rev=${created.revision})",
                actualChangeResult = "Rule rev ${created.revision} saved; engine status: ${uiState.value.ruleApplyStatus.displayLabel}",
                trialRuleId = created.id,
                trialRuleRevision = created.revision,
                trialDurationMinutes = durationMinutes,
                repeatWindowStartMs = nowWall,
                updatedAtEpochMs = nowWall
            )
            activeSessionFlow.value = updated
            repository.saveGuidedSession(updated)
            statusMsg.value = "Applied ${durationMinutes}m trial rule (rev ${created.revision}). Repeat '${cur.actionLabel}' now."
        }
    }

    fun beginGuidedSettingsChange(settingsActionType: SettingsActionType, label: String) {
        val cur = activeSessionFlow.value ?: return
        pendingSettingsReturnSessionId = cur.sessionId
        val now = System.currentTimeMillis()
        val updated = cur.copy(
            phase = GuidedSessionPhase.CHANGE_APPLIED,
            changeKind = GuidedChangeKind.ANDROID_SETTINGS,
            settingsActionType = settingsActionType,
            intendedChangeDescription = "Opened Android settings ($label)",
            actualChangeResult = "Waiting for user return from Android settings...",
            updatedAtEpochMs = now
        )
        activeSessionFlow.value = updated
        viewModelScope.launch { repository.saveGuidedSession(updated) }
    }

    fun onReturnedFromSettings() {
        val pendingId = pendingSettingsReturnSessionId ?: return
        pendingSettingsReturnSessionId = null
        val cur = activeSessionFlow.value ?: return
        if (cur.sessionId != pendingId) return
        viewModelScope.launch {
            val fresh = scanner.inspectSinglePackage(cur.packageName, includeStaticDexScan = false)
            val afterPerms = fresh?.capabilities
                ?.filter { it.category == PermissionCategory.RUNTIME || it.category == PermissionCategory.SPECIAL_ACCESS_AND_ROLES }
                ?.associate { it.name to it.grantState }
                .orEmpty()
            val changes = cur.baselinePermissionStates.entries.mapNotNull { (perm, before) ->
                val after = afterPerms[perm] ?: return@mapNotNull null
                if (before != after) "${perm.substringAfterLast('.')}: ${before.displayLabel} -> ${after.displayLabel}" else null
            }
            val resultText = when {
                fresh == null -> "Permission state after return could not be read (Unknown)."
                changes.isNotEmpty() -> changes.joinToString("; ")
                else -> "No verified permission change detected (cancelled or special-access state unavailable via SDK)."
            }
            val now = System.currentTimeMillis()
            val updated = cur.copy(
                phase = GuidedSessionPhase.REPEAT_ACTION,
                repeatPermissionStates = afterPerms,
                actualChangeResult = resultText,
                repeatWindowStartMs = now,
                updatedAtEpochMs = now
            )
            activeSessionFlow.value = updated
            repository.saveGuidedSession(updated)
        }
    }

    fun recordGuidedRepeatOutcome(
        outcome: FeatureOutcomeStatus,
        notes: String,
        keepInRepeatPhaseForRetry: Boolean = false
    ) {
        val cur = activeSessionFlow.value ?: return
        val now = System.currentTimeMillis()
        val app = uiState.value.apps.firstOrNull { it.packageName == cur.packageName }
        val repeatVersion = app?.let { "${it.versionName} (${it.versionCode})" } ?: cur.baselineAppVersion
        val repeatNet = uiState.value.networkTransport
        val repeatCov = "${uiState.value.vpnState.displayLabel} | ${uiState.value.ruleApplyStatus.displayLabel}"

        val windowStart = cur.repeatWindowStartMs ?: cur.createdAtEpochMs
        val pkgFlows = uiState.value.recentFlows.filter { it.packageName == cur.packageName && it.windowEndEpochMs >= windowStart }
        val matchedBlocked = pkgFlows.count { it.ruleId != null && it.ruleId == cur.trialRuleId && it.decision.name.startsWith("BLOCKED") }
        val unresolvedCount = pkgFlows.count { it.decision == FlowDecision.ALLOWED_UNRESOLVED_HOST }
        val unknownOwnerCount = uiState.value.recentFlows.count {
            it.windowEndEpochMs >= windowStart && it.decision == FlowDecision.ALLOWED_UNKNOWN_OWNER_GAP
        }

        val warnings = mutableListOf<String>()
        if (repeatVersion != cur.baselineAppVersion) {
            warnings += "App version changed (${cur.baselineAppVersion} -> $repeatVersion); windows are hard to compare."
        }
        if (repeatNet != cur.baselineNetworkTransport) {
            warnings += "Network type changed (${cur.baselineNetworkTransport} -> $repeatNet); windows are hard to compare."
        }
        if (repeatCov != cur.baselineCoverageLabel) {
            warnings += "VPN coverage changed (${cur.baselineCoverageLabel} -> $repeatCov); windows are hard to compare."
        }

        val updated = cur.copy(
            phase = if (keepInRepeatPhaseForRetry) GuidedSessionPhase.REPEAT_ACTION else GuidedSessionPhase.REVIEW,
            repeatWindowEndMs = now,
            repeatAppVersion = repeatVersion,
            repeatNetworkTransport = repeatNet,
            repeatCoverageLabel = repeatCov,
            repeatFlowCount = pkgFlows.size,
            repeatBytesOut = pkgFlows.sumOf { it.bytesOut },
            repeatMatchedBlockedCount = matchedBlocked,
            repeatUnresolvedCount = unresolvedCount,
            repeatUnknownOwnerCount = unknownOwnerCount,
            compatibilityWarnings = warnings,
            userFeatureOutcome = outcome,
            userNotes = notes,
            updatedAtEpochMs = now
        )
        activeSessionFlow.value = updated
        viewModelScope.launch {
            repository.saveGuidedSession(updated)
            repository.recordTestOutcome(
                UserTestOutcome(
                    packageName = cur.packageName,
                    ruleId = cur.trialRuleId,
                    actionLabel = cur.actionLabel,
                    baselineFlowsCount = cur.baselineFlowCount,
                    postRuleFlowsCount = pkgFlows.size,
                    blockedFlowsCount = matchedBlocked,
                    featureOutcome = outcome,
                    notes = notes,
                    recordedAtEpochMs = now
                )
            )
        }
    }

    fun undoGuidedTrialRule() {
        val cur = activeSessionFlow.value ?: return
        val now = System.currentTimeMillis()
        viewModelScope.launch {
            cur.trialRuleId?.let { repository.deleteRule(it) }
            val updated = cur.copy(
                phase = GuidedSessionPhase.CONFIRM_RECOVERY,
                recoveryWindowStartMs = now,
                ruleKeptByUser = false,
                updatedAtEpochMs = now
            )
            activeSessionFlow.value = updated
            repository.saveGuidedSession(updated)
            statusMsg.value = "Trial rule undone. Repeat '${cur.actionLabel}' briefly to confirm recovery."
        }
    }

    fun keepGuidedTrialRule() {
        val cur = activeSessionFlow.value ?: return
        val now = System.currentTimeMillis()
        viewModelScope.launch {
            cur.trialRuleId?.let { repository.keepTrialRule(it) }
            val updated = cur.copy(
                phase = GuidedSessionPhase.COMPLETED,
                ruleKeptByUser = true,
                updatedAtEpochMs = now
            )
            repository.saveGuidedSession(updated)
            activeSessionFlow.value = null
            statusMsg.value = "Rule kept and session receipt saved."
        }
    }

    fun completeGuidedRecoveryCheck(recoveryOutcome: FeatureOutcomeStatus) {
        val cur = activeSessionFlow.value ?: return
        val now = System.currentTimeMillis()
        val start = cur.recoveryWindowStartMs ?: now
        val recFlows = uiState.value.recentFlows.count { it.packageName == cur.packageName && it.windowEndEpochMs >= start }
        val completed = cur.copy(
            phase = GuidedSessionPhase.COMPLETED,
            recoveryWindowEndMs = now,
            recoveryFlowCount = recFlows,
            recoveryFeatureOutcome = recoveryOutcome,
            updatedAtEpochMs = now
        )
        viewModelScope.launch {
            repository.saveGuidedSession(completed)
            activeSessionFlow.value = null
            statusMsg.value = "Guided check completed and receipt saved."
        }
    }

    fun cancelGuidedSession(reason: String = "Stopped by user") {
        val cur = activeSessionFlow.value ?: return
        val now = System.currentTimeMillis()
        val interrupted = cur.copy(
            phase = GuidedSessionPhase.INTERRUPTED,
            interruptionReason = reason,
            updatedAtEpochMs = now
        )
        viewModelScope.launch {
            repository.saveGuidedSession(interrupted)
            activeSessionFlow.value = null
        }
    }

    fun exportGuidedSessionToUri(session: GuidedSession, uri: Uri) {
        viewModelScope.launch {
            val reportJson = RedactedReportExporter.buildGuidedSessionReportJson(
                session = session,
                options = localPrefs.value.redactionOptions
            )
            withContext(Dispatchers.IO) {
                getApplication<Application>().contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(reportJson.toByteArray(Charsets.UTF_8))
                }
            }
            statusMsg.value = "Exported redacted session receipt for ${session.appLabel}."
        }
    }

    fun selectPackageForInternals(packageName: String) {
        selectedInternalsPkg.value = packageName
    }

    fun scanAppInternals(packageName: String) {
        if (scanningInternalsFlag.value) return
        selectedInternalsPkg.value = packageName
        scanningInternalsFlag.value = true
        val app = getApplication<Application>()
        val outFile = File(app.cacheDir, "internals_scan_results/${packageName.replace('.', '_')}.json")
        val receiver = object : ResultReceiver(Handler(Looper.getMainLooper())) {
            override fun onReceiveResult(resultCode: Int, resultData: android.os.Bundle?) {
                viewModelScope.launch {
                    try {
                        if (resultCode == InternalsScanService.RESULT_OK) {
                            val path = resultData?.getString(InternalsScanService.EXTRA_OUTPUT_PATH)
                            val raw = withContext(Dispatchers.IO) { path?.let { File(it).readText() } }
                            if (!raw.isNullOrBlank()) {
                                val report = Json { ignoreUnknownKeys = true }
                                    .decodeFromString(AppInternalsReport.serializer(), raw)
                                repository.saveAppInternalsReport(report)
                                statusMsg.value = "App Internals scan complete for $packageName (${report.coverage.displayLabel})."
                            }
                        } else {
                            val err = resultData?.getString(InternalsScanService.EXTRA_ERROR) ?: "Internals scan failed."
                            statusMsg.value = err
                        }
                    } catch (t: Throwable) {
                        statusMsg.value = "Failed to load internals scan output: ${t.message}"
                    } finally {
                        scanningInternalsFlag.value = false
                    }
                }
            }
        }
        InternalsScanService.startInstalledScan(app, packageName, outFile.absolutePath, receiver)
    }

    fun recordRuntimeObservationWindow(packageName: String, condition: RuntimeConditionWindow) {
        val now = System.currentTimeMillis()
        val state = uiState.value
        val matchingFlows = state.recentFlows.filter { it.packageName == packageName }
        val bytesOut = matchingFlows.sumOf { it.bytesOut }
        val gaps = matchingFlows.count { it.attributionStatus != UidAttributionStatus.UNIQUE_OWNER }
        val latestDigest = selectedAppInternalsReports.value.firstOrNull()?.parts?.firstOrNull { it.scanned }?.sha256Digest ?: "unscanned"
        val record = RuntimeObservationRecord(
            sessionId = UUID.randomUUID().toString(),
            packageName = packageName,
            conditionWindow = condition,
            startedAtEpochMs = now - 60_000L,
            endedAtEpochMs = now,
            scanDigestSha256 = latestDigest,
            networkState = "${state.vpnState.displayLabel} | ${state.networkTransport}",
            isCooperativeFixture = false,
            observedConnectionsCount = matchingFlows.size,
            observedBytesOut = bytesOut,
            attributionGapCount = gaps,
            status = InternalsEvidenceStatus.CONNECTION_OBSERVED,
            note = "User-initiated ${condition.displayLabel} window. Connection metadata reflects routed traffic only; payload fields and in-process ML execution remain unverified."
        )
        viewModelScope.launch {
            repository.saveRuntimeObservation(record)
            statusMsg.value = "Recorded ${condition.displayLabel} runtime observation for $packageName."
        }
    }

    fun importExternalEvidenceJson(packageName: String, uri: Uri) {
        viewModelScope.launch {
            try {
                val raw = withContext(Dispatchers.IO) {
                    getApplication<Application>().contentResolver.openInputStream(uri)?.use { stream ->
                        val bytes = stream.readBytes()
                        if (bytes.size > AppInternalsScanner.MAX_IMPORT_BYTES) {
                            throw IllegalArgumentException("Imported file exceeds 512 KB limit.")
                        }
                        bytes.toString(Charsets.UTF_8)
                    } ?: throw IllegalArgumentException("Unable to read selected file.")
                }
                val parsed = AppInternalsScanner.parseExternalEvidenceImport(raw, packageName)
                repository.saveExternalEvidenceClaims(packageName, parsed.claims)
                statusMsg.value = "Imported ${parsed.claims.size} external claim(s) for $packageName."
            } catch (t: Throwable) {
                statusMsg.value = "External evidence import failed: ${t.message}"
            }
        }
    }

    fun setOptInInternalsRefresh(enabled: Boolean) {
        InternalsRefreshScheduler.setOptInRefreshEnabled(getApplication(), enabled)
        statusMsg.value = if (enabled) {
            "Enabled opt-in charging/idle App Internals refresh for newly updated apps."
        } else {
            "Disabled scheduled App Internals refresh."
        }
    }
}
