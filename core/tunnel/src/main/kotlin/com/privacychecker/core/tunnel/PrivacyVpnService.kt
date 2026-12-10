package com.privacychecker.core.tunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import com.privacychecker.core.database.PrivacyAuditorRepository
import com.privacychecker.core.model.FlowObservation
import com.privacychecker.core.model.FirewallRule
import com.privacychecker.core.model.HealthReasonCode
import com.privacychecker.core.model.RuleApplyStatus
import com.privacychecker.core.model.SystemVpnLockdownStatus
import com.privacychecker.core.model.VpnEnforcementState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicLong

object VpnStatusBus {
    private val _state = MutableStateFlow(VpnEnforcementState.STOPPED)
    val state: StateFlow<VpnEnforcementState> = _state.asStateFlow()

    private val _detail = MutableStateFlow("Local VPN stopped; no local firewall enforcement active.")
    val detail: StateFlow<String> = _detail.asStateFlow()

    private val _networkTransport = MutableStateFlow("Unknown")
    val networkTransport: StateFlow<String> = _networkTransport.asStateFlow()

    private val _configuredRevision = MutableStateFlow(0L)
    val configuredRevision: StateFlow<Long> = _configuredRevision.asStateFlow()

    private val _acknowledgedRevision = MutableStateFlow(0L)
    val acknowledgedRevision: StateFlow<Long> = _acknowledgedRevision.asStateFlow()

    private val _ruleApplyStatus = MutableStateFlow(RuleApplyStatus.ENFORCEMENT_INTERRUPTED)
    val ruleApplyStatus: StateFlow<RuleApplyStatus> = _ruleApplyStatus.asStateFlow()

    private val _activeConnectionScopeNote = MutableStateFlow("VPN stopped.")
    val activeConnectionScopeNote: StateFlow<String> = _activeConnectionScopeNote.asStateFlow()

    private val _lastEngineError = MutableStateFlow<String?>(null)
    val lastEngineError: StateFlow<String?> = _lastEngineError.asStateFlow()

    private val _lockdownStatus = MutableStateFlow(SystemVpnLockdownStatus.UNKNOWN)
    val lockdownStatus: StateFlow<SystemVpnLockdownStatus> = _lockdownStatus.asStateFlow()

    private val _engineName = MutableStateFlow("Not started")
    val engineName: StateFlow<String> = _engineName.asStateFlow()

    private val _engineAvailable = MutableStateFlow(false)
    val engineAvailable: StateFlow<Boolean> = _engineAvailable.asStateFlow()

    private val _droppedDiagnosticsCount = MutableStateFlow(0L)
    val droppedDiagnosticsCount: StateFlow<Long> = _droppedDiagnosticsCount.asStateFlow()

    private val _lastDegradationReason = MutableStateFlow<String?>(null)
    val lastDegradationReason: StateFlow<String?> = _lastDegradationReason.asStateFlow()

    fun update(state: VpnEnforcementState, detail: String) {
        _state.value = state
        _detail.value = detail
    }

    fun updateNetworkTransport(label: String) {
        _networkTransport.value = label
    }

    fun updateEngineStatus(name: String, available: Boolean, degradationReason: String? = null) {
        _engineName.value = name
        _engineAvailable.value = available
        if (degradationReason != null) {
            _lastDegradationReason.value = degradationReason
        }
    }

    fun updateDroppedDiagnostics(count: Long) {
        _droppedDiagnosticsCount.value = count
    }

    fun updateRuleSync(
        configuredRevision: Long,
        acknowledgedRevision: Long,
        status: RuleApplyStatus,
        scopeNote: String,
        error: String? = null
    ) {
        _configuredRevision.value = configuredRevision
        _acknowledgedRevision.value = acknowledgedRevision
        _ruleApplyStatus.value = status
        _activeConnectionScopeNote.value = scopeNote
        _lastEngineError.value = error
        if (!error.isNullOrBlank()) {
            _lastDegradationReason.value = error
        }
    }

    fun updateLockdownStatus(status: SystemVpnLockdownStatus) {
        _lockdownStatus.value = status
    }
}

class PrivacyVpnService : VpnService(), SocketProtector, TunnelCallbacks {

    companion object {
        const val ACTION_START = "com.privacychecker.action.START_VPN"
        const val ACTION_STOP = "com.privacychecker.action.STOP_VPN"
        const val ACTION_PAUSE = "com.privacychecker.action.PAUSE_VPN"
        const val ACTION_RESUME = "com.privacychecker.action.RESUME_VPN"
        const val EXTRA_MONITOR_ONLY = "extra_monitor_only"
        const val EXTRA_RETENTION_HOURS = "extra_retention_hours"
        const val EXTRA_BYPASS_LAN = "extra_bypass_lan"
        const val EXTRA_OPEN_HEALTH = "extra_open_health"

        private const val CHANNEL_ID = "privacy_checker_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val FLOW_QUEUE_CAPACITY = 512
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var repository: PrivacyAuditorRepository
    private lateinit var attributionResolver: AndroidUidAttributionResolver

    private var tunInterface: ParcelFileDescriptor? = null
    private var engine: TunnelEngine? = null
    private val sessionGeneration = AtomicLong(0L)
    private val droppedDiagnostics = AtomicLong(0L)
    private val flowQueue = Channel<FlowObservation>(
        capacity = FLOW_QUEUE_CAPACITY,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
        onUndeliveredElement = {
            val count = droppedDiagnostics.incrementAndGet()
            VpnStatusBus.updateDroppedDiagnostics(count)
        }
    )
    @Volatile
    private var cachedRules: List<FirewallRule> = emptyList()
    @Volatile
    private var monitorOnly: Boolean = false
    @Volatile
    private var paused: Boolean = false
    @Volatile
    private var retentionHours: Int = 24
    @Volatile
    private var bypassLan: Boolean = false
    @Volatile
    private var lastUnderlyingNetwork: Network? = null
    @Volatile
    private var lastSystemDnsIps: List<String> = emptyList()

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val uid = intent?.getIntExtra(Intent.EXTRA_UID, -1) ?: -1
            if (uid >= 0) {
                attributionResolver.cache.invalidateUid(uid)
            } else {
                attributionResolver.cache.invalidateAll()
            }
        }
    }

    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        val db = com.privacychecker.core.database.PrivacyAuditorDatabase.getInstance(this)
        repository = PrivacyAuditorRepository(db)
        attributionResolver = AndroidUidAttributionResolver(this)

        serviceScope.launch {
            for (obs in flowQueue) {
                runCatching {
                    repository.recordAggregatedFlow(obs, retentionHours)
                }
            }
        }
        serviceScope.launch {
            repository.expireRulesIfNeeded(System.currentTimeMillis(), SystemClock.elapsedRealtime())
            repository.observeRules().collect { rules ->
                cachedRules = rules
                val configuredRev = rules.maxOfOrNull { it.revision } ?: 0L
                val activeEngine = engine
                if (activeEngine != null && tunInterface != null) {
                    VpnStatusBus.updateRuleSync(
                        configuredRevision = configuredRev,
                        acknowledgedRevision = VpnStatusBus.acknowledgedRevision.value,
                        status = RuleApplyStatus.APPLYING,
                        scopeNote = "Applying revision $configuredRev..."
                    )
                    val res = activeEngine.applyRules(configuredRev, rules)
                    VpnStatusBus.updateRuleSync(
                        configuredRevision = configuredRev,
                        acknowledgedRevision = res.acknowledgedRevision,
                        status = res.status,
                        scopeNote = res.activeConnectionScopeNote,
                        error = res.errorMessage
                    )
                } else {
                    VpnStatusBus.updateRuleSync(
                        configuredRevision = configuredRev,
                        acknowledgedRevision = 0L,
                        status = RuleApplyStatus.ENFORCEMENT_INTERRUPTED,
                        scopeNote = "Local VPN is not running; rules saved at rev $configuredRev."
                    )
                }
            }
        }
        serviceScope.launch {
            while (isActive) {
                delay(15_000L)
                val expired = repository.expireRulesIfNeeded(
                    nowWallMs = System.currentTimeMillis(),
                    nowElapsedMs = SystemClock.elapsedRealtime()
                )
                if (expired.isNotEmpty()) {
                    VpnStatusBus.updateRuleSync(
                        configuredRevision = cachedRules.maxOfOrNull { it.revision } ?: 0L,
                        acknowledgedRevision = VpnStatusBus.acknowledgedRevision.value,
                        status = RuleApplyStatus.EXPIRED,
                        scopeNote = "Trial rule(s) expired; prior configuration restored."
                    )
                }
            }
        }

        val pkgFilter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        val uidFilter = IntentFilter(Intent.ACTION_UID_REMOVED)
        // Package and UID broadcasts originate from system_server outside this app, so RECEIVER_EXPORTED is required on API 33+.
        androidx.core.content.ContextCompat.registerReceiver(
            this,
            packageReceiver,
            pkgFilter,
            androidx.core.content.ContextCompat.RECEIVER_EXPORTED
        )
        androidx.core.content.ContextCompat.registerReceiver(
            this,
            packageReceiver,
            uidFilter,
            androidx.core.content.ContextCompat.RECEIVER_EXPORTED
        )
        registerNetworkObserver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnSession("Stopped by user.")
                return START_NOT_STICKY
            }
            ACTION_PAUSE -> {
                if (tunInterface == null) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                paused = true
                VpnStatusBus.update(
                    VpnEnforcementState.PAUSED,
                    "Paused: flow logging and enforcement suspended until resumed."
                )
                serviceScope.launch {
                    repository.recordHealthTransition(
                        HealthReasonCode.VPN_PAUSED,
                        VpnEnforcementState.PAUSED,
                        "Paused by user."
                    )
                }
                updateForegroundNotification()
                return START_STICKY
            }
            ACTION_RESUME -> {
                if (tunInterface == null) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                paused = false
                val state = if (monitorOnly) {
                    VpnEnforcementState.MONITORING
                } else if (engine?.supportsFullTcpForwarding == true) {
                    VpnEnforcementState.ACTIVE_ENFORCEMENT
                } else {
                    VpnEnforcementState.DEGRADED_COVERAGE
                }
                val rev = cachedRules.maxOfOrNull { it.revision } ?: 0L
                val applyRes = engine?.applyRules(rev, cachedRules)
                if (applyRes != null) {
                    VpnStatusBus.updateRuleSync(rev, applyRes.acknowledgedRevision, applyRes.status, applyRes.activeConnectionScopeNote, applyRes.errorMessage)
                }
                updateLockdownBus()
                VpnStatusBus.update(state, "Resumed local VPN session.")
                serviceScope.launch {
                    repository.recordHealthTransition(
                        HealthReasonCode.VPN_RESUMED,
                        state,
                        "Resumed local VPN session."
                    )
                }
                updateForegroundNotification()
                return START_STICKY
            }
            else -> {
                monitorOnly = intent?.getBooleanExtra(EXTRA_MONITOR_ONLY, false) ?: false
                retentionHours = intent?.getIntExtra(EXTRA_RETENTION_HOURS, 24) ?: 24
                bypassLan = intent?.getBooleanExtra(EXTRA_BYPASS_LAN, false) ?: false
                startVpnSession()
                return START_STICKY
            }
        }
    }

    private fun cleanupSessionResources() {
        sessionGeneration.incrementAndGet()
        engine?.stop()
        engine = null
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    private fun sessionScopedCallbacks(gen: Long): TunnelCallbacks = object : TunnelCallbacks {
        override fun onFlowObserved(observation: FlowObservation) {
            if (gen != sessionGeneration.get() || paused) return
            val res = flowQueue.trySend(observation)
            if (res.isFailure) {
                val count = droppedDiagnostics.incrementAndGet()
                VpnStatusBus.updateDroppedDiagnostics(count)
            }
        }

        override fun onStateChanged(state: VpnEnforcementState, detail: String) {
            if (gen != sessionGeneration.get()) return
            VpnStatusBus.update(state, detail)
            updateForegroundNotification()
        }
    }

    private fun startVpnSession() {
        cleanupSessionResources()
        val myGen = sessionGeneration.incrementAndGet()

        createNotificationChannel()
        val notification = buildNotification("Starting local privacy firewall...")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        val builder = Builder()
            .setSession("PrivacyChecker Local Firewall")
            .setMtu(1500)
            .addAddress("10.215.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addAddress("fd00:215::1", 126)
            .addRoute("::", 0)

        if (bypassLan && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            listOf(
                "10.0.0.0" to 8,
                "172.16.0.0" to 12,
                "192.168.0.0" to 16,
                "169.254.0.0" to 16,
                "fc00::" to 7,
                "fe80::" to 10
            ).forEach { (addr, prefixLen) ->
                runCatching { builder.excludeRoute(IpPrefix(InetAddress.getByName(addr), prefixLen)) }
            }
        }

        // Preserve system/underlying network DNS servers rather than forcing a third-party cloud resolver.
        // When LAN bypass is enabled with Firestack, advertise the TUN fake DNS address so queries
        // to LAN router DNS IPs still traverse the TUN and get forwarded to system DNS via Intra.setSystemDNS.
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val underlying = lastUnderlyingNetwork ?: cm.activeNetwork
        val systemDns = underlying?.let { cm.getLinkProperties(it)?.dnsServers }.orEmpty()
        val nonLoopbackDns = systemDns.filter { !it.isLoopbackAddress }
        lastSystemDnsIps = nonLoopbackDns.mapNotNull { it.hostAddress }
        if (bypassLan && FirestackEngineSpec.isFirestackBundledInBuild) {
            runCatching { builder.addDnsServer("10.215.0.2") }
            runCatching { builder.addDnsServer("fd00:215::2") }
        } else if (nonLoopbackDns.isNotEmpty()) {
            nonLoopbackDns.forEach { dns ->
                runCatching { builder.addDnsServer(dns) }
            }
        } else {
            runCatching { builder.addDnsServer("10.215.0.2") }
        }

        // Never route PrivacyChecker's own protected outbound sockets back into the TUN.
        runCatching { builder.addDisallowedApplication(packageName) }

        val pfd = builder.establish()
        if (pfd == null) {
            stopVpnSession("VPN permission revoked or competing VPN active.")
            return
        }
        tunInterface = pfd
        paused = false

        val primaryEngine = TunnelEngineFactory.create(
            appContext = applicationContext,
            attributionResolver = attributionResolver,
            rulesProvider = { cachedRules },
            monitorOnlyProvider = { monitorOnly || paused },
            networkTransportProvider = { VpnStatusBus.networkTransport.value },
            systemDnsProvider = { lastSystemDnsIps }
        )
        val callbacks = sessionScopedCallbacks(myGen)
        var activeEngine = primaryEngine
        var fallbackUsed = false
        val state = try {
            primaryEngine.start(pfd, this, callbacks)
        } catch (t: Throwable) {
            fallbackUsed = true
            runCatching { primaryEngine.stop() }
            val fallback = TunnelEngineFactory.createFallback(
                attributionResolver = attributionResolver,
                rulesProvider = { cachedRules },
                monitorOnlyProvider = { monitorOnly || paused },
                networkTransportProvider = { VpnStatusBus.networkTransport.value }
            )
            activeEngine = fallback
            fallback.start(pfd, this, callbacks)
        }
        engine = activeEngine
        val rev = cachedRules.maxOfOrNull { it.revision } ?: 0L
        val applyRes = activeEngine.applyRules(rev, cachedRules)
        VpnStatusBus.updateRuleSync(rev, applyRes.acknowledgedRevision, applyRes.status, applyRes.activeConnectionScopeNote, applyRes.errorMessage)
        VpnStatusBus.updateEngineStatus(
            name = activeEngine.engineName,
            available = true,
            degradationReason = if (fallbackUsed) "Primary engine init failed; running fallback." else null
        )
        updateLockdownBus()
        val lanScopeNote = if (bypassLan) "LAN bypass enabled (API 33+)" else "LAN routed through local TUN"
        VpnStatusBus.update(state, "${activeEngine.engineName} • $lanScopeNote")
        serviceScope.launch {
            if (fallbackUsed) {
                repository.recordHealthTransition(
                    HealthReasonCode.ENGINE_FALLBACK_ACTIVE,
                    state,
                    "Primary engine failed; fallback engine active."
                )
            } else {
                repository.recordHealthTransition(
                    HealthReasonCode.VPN_STARTED,
                    state,
                    "Local VPN started (${activeEngine.engineName})."
                )
            }
        }
        updateForegroundNotification()
    }

    private fun updateLockdownBus() {
        val status = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching {
                if (isLockdownEnabled) SystemVpnLockdownStatus.ENABLED else SystemVpnLockdownStatus.DISABLED
            }.getOrDefault(SystemVpnLockdownStatus.UNKNOWN)
        } else {
            SystemVpnLockdownStatus.UNKNOWN
        }
        VpnStatusBus.updateLockdownStatus(status)
    }

    private fun stopVpnSession(reason: String, reasonCode: HealthReasonCode = HealthReasonCode.VPN_STOPPED_BY_USER) {
        cleanupSessionResources()
        VpnStatusBus.update(VpnEnforcementState.STOPPED, reason)
        VpnStatusBus.updateEngineStatus("Stopped", available = false, degradationReason = reason)
        VpnStatusBus.updateLockdownStatus(SystemVpnLockdownStatus.UNKNOWN)
        VpnStatusBus.updateRuleSync(
            configuredRevision = cachedRules.maxOfOrNull { it.revision } ?: 0L,
            acknowledgedRevision = 0L,
            status = RuleApplyStatus.ENFORCEMENT_INTERRUPTED,
            scopeNote = reason
        )
        serviceScope.launch {
            repository.recordHealthTransition(reasonCode, VpnEnforcementState.STOPPED, reason)
            repository.markInProgressSessionsInterrupted(reason)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopVpnSession(
            reason = "VPN revoked by Android or replaced by another VPN app.",
            reasonCode = HealthReasonCode.VPN_REVOKED_OR_REPLACED
        )
        super.onRevoke()
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(packageReceiver) }
        unregisterNetworkObserver()
        cleanupSessionResources()
        flowQueue.close()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun protectSocket(socket: Socket): Boolean = protect(socket)

    override fun protectDatagram(socket: DatagramSocket): Boolean = protect(socket)

    override fun protectFd(fd: Int): Boolean = protect(fd)

    override fun onFlowObserved(observation: FlowObservation) {
        if (paused) return
        val res = flowQueue.trySend(observation)
        if (res.isFailure) {
            val count = droppedDiagnostics.incrementAndGet()
            VpnStatusBus.updateDroppedDiagnostics(count)
        }
    }

    override fun onStateChanged(state: VpnEnforcementState, detail: String) {
        VpnStatusBus.update(state, detail)
        updateForegroundNotification()
    }

    private fun registerNetworkObserver() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                lastUnderlyingNetwork = network
                refreshSystemDnsForNetwork(cm, network)
                if (tunInterface != null) {
                    runCatching { setUnderlyingNetworks(arrayOf(network)) }
                }
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) {
                if (lastUnderlyingNetwork == null || lastUnderlyingNetwork == network) {
                    lastUnderlyingNetwork = network
                    val dnsIps = linkProperties.dnsServers
                        .filter { !it.isLoopbackAddress }
                        .mapNotNull { it.hostAddress }
                    lastSystemDnsIps = dnsIps
                    engine?.onSystemDnsUpdated(dnsIps)
                }
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                lastUnderlyingNetwork = network
                val label = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                    else -> "Other"
                }
                VpnStatusBus.updateNetworkTransport(label)
            }

            override fun onLost(network: Network) {
                if (lastUnderlyingNetwork == network) {
                    lastUnderlyingNetwork = null
                }
                VpnStatusBus.updateNetworkTransport("Transitioning / Offline")
            }
        }
        networkCallback = cb
        runCatching { cm.registerNetworkCallback(request, cb) }
    }

    private fun refreshSystemDnsForNetwork(cm: ConnectivityManager, network: Network) {
        val dnsIps = runCatching {
            cm.getLinkProperties(network)?.dnsServers
                ?.filter { !it.isLoopbackAddress }
                ?.mapNotNull { it.hostAddress }
        }.getOrNull().orEmpty()
        lastSystemDnsIps = dnsIps
        engine?.onSystemDnsUpdated(dnsIps)
    }

    private fun unregisterNetworkObserver() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        networkCallback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        networkCallback = null
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            "PrivacyChecker Local VPN",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Shows when PrivacyChecker local VPN firewall is active or paused."
        }
        nm.createNotificationChannel(channel)
    }

    private fun updateForegroundNotification() {
        runCatching {
            val nm = getSystemService(NotificationManager::class.java)
            nm.notify(NOTIFICATION_ID, buildNotification(VpnStatusBus.state.value.displayLabel))
        }
    }

    private fun buildNotification(statusText: String): Notification {
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, PrivacyVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val pauseOrResumeIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, PrivacyVpnService::class.java).apply {
                action = if (paused) ACTION_RESUME else ACTION_PAUSE
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val launchHealthIntent = packageManager.getLaunchIntentForPackage(packageName)?.apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(EXTRA_OPEN_HEALTH, true)
        }
        val contentPendingIntent = launchHealthIntent?.let {
            PendingIntent.getActivity(
                this,
                3,
                it,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("PrivacyChecker Local Firewall")
            .setContentText(statusText)
            .setOngoing(true)
            .apply {
                if (contentPendingIntent != null) setContentIntent(contentPendingIntent)
            }
            .addAction(0, "Stop", stopIntent)
            .addAction(0, if (paused) "Resume" else "Pause", pauseOrResumeIntent)
            .build()
    }
}
