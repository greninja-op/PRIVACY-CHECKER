package com.privacychecker.core.database

import com.privacychecker.core.model.*
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong

class PrivacyAuditorRepository(
    private val db: PrivacyAuditorDatabase
) {
    private val json = Json { ignoreUnknownKeys = true }
    private val flowMutex = Mutex()
    private val healthMutex = Mutex()
    private var flowWriteCounter = 0L
    private var lastPruneEpochMs = 0L
    private val historyClearEpochMs = AtomicLong(0L)

    companion object {
        const val DEFAULT_BUCKET_MS = 60_000L
        const val MAX_FLOW_ROWS = 5_000
        private const val PRUNE_EVERY_WRITES = 50L
        private const val PRUNE_INTERVAL_MS = 60_000L

        fun evaluateSignerChange(
            prevDigests: List<String>,
            currDigests: List<String>,
            hasSigningLineageHistory: Boolean,
            prevIsImportedOnly: Boolean,
            currIsImportedOnly: Boolean
        ): Boolean {
            if (prevIsImportedOnly || currIsImportedOnly) return false
            if (prevDigests.isEmpty() || currDigests.isEmpty()) return false
            return if (hasSigningLineageHistory) {
                // Legitimate key rotation preserves at least one prior cert in signingCertificateHistory.
                prevDigests.none { it in currDigests }
            } else {
                prevDigests.toSet() != currDigests.toSet()
            }
        }
    }

    fun observeApps(): Flow<List<AppInventoryRecord>> =
        db.appSnapshotDao().observeSummaries().map { summaries ->
            summaries.map { s ->
                AppInventoryRecord(
                    packageName = s.packageName,
                    appLabel = s.appLabel,
                    uid = s.uid,
                    isSystemApp = s.isSystemApp,
                    versionName = s.versionName,
                    versionCode = s.versionCode,
                    profileScope = s.profileScope,
                    installerPackageName = s.installerPackageName,
                    scannedAtEpochMs = s.scannedAtEpochMs,
                    signingIdentity = SigningIdentity(
                        sha256Digests = emptyList(),
                        hasSigningLineageHistory = s.hasSigningLineageHistory,
                        verificationStatus = runCatching {
                            SignatureVerificationStatus.valueOf(s.verificationStatus)
                        }.getOrDefault(SignatureVerificationStatus.VERIFICATION_UNAVAILABLE)
                    ),
                    artifactCoverage = ArtifactCoverage(
                        baseApkScanned = false,
                        scannedSplits = emptyList(),
                        missingOrInaccessibleSplits = emptyList(),
                        nativeLibrariesDetected = false,
                        nativeAbis = emptyList(),
                        obfuscationOrDynamicCodeCaveat = true,
                        manifestParsed = false,
                        dexStringsScanned = false,
                        isImportedArchive = s.isImportedOnly,
                        coverageSummary = "Summary loaded; open App Report to inspect full capabilities and DEX matches."
                    ),
                    capabilities = emptyList(),
                    trackerMatches = emptyList(),
                    disagreements = emptyList(),
                    isImportedOnly = s.isImportedOnly,
                    visibilityScopeLabel = ""
                )
            }
        }

    suspend fun getApp(packageName: String): AppInventoryRecord? {
        val entity = db.appSnapshotDao().getByPackage(packageName) ?: return null
        return runCatching { json.decodeFromString<AppInventoryRecord>(entity.serializedRecordJson) }.getOrNull()
    }

    suspend fun saveAppSnapshots(
        records: List<AppInventoryRecord>,
        pruneMissingInstalled: Boolean = false
    ): List<String> {
        val signerChangedPackages = mutableListOf<String>()
        val entities = records.map { rawRecord ->
            val existingByPkg = db.appSnapshotDao().getByPackage(rawRecord.packageName)
            val storagePackageName = if (rawRecord.isImportedOnly && existingByPkg != null && !existingByPkg.isImportedOnly) {
                "${rawRecord.packageName}::imported"
            } else {
                rawRecord.packageName
            }
            val record = if (storagePackageName != rawRecord.packageName) {
                rawRecord.copy(packageName = storagePackageName)
            } else {
                rawRecord
            }
            val previous = if (storagePackageName == rawRecord.packageName) {
                existingByPkg
            } else {
                db.appSnapshotDao().getByPackage(storagePackageName)
            }
            val prevDigests = previous?.let {
                runCatching { json.decodeFromString<List<String>>(it.signerSha256Json) }.getOrDefault(emptyList())
            }.orEmpty()
            val currDigests = record.signingIdentity.sha256Digests
            val signerChanged = evaluateSignerChange(
                prevDigests = prevDigests,
                currDigests = currDigests,
                hasSigningLineageHistory = record.signingIdentity.hasSigningLineageHistory,
                prevIsImportedOnly = previous?.isImportedOnly ?: false,
                currIsImportedOnly = record.isImportedOnly
            )

            val updatedRecord = if (signerChanged) {
                signerChangedPackages += record.packageName
                db.firewallRuleDao().flagSignerReconfirmation(record.packageName)
                record.copy(
                    signingIdentity = record.signingIdentity.copy(
                        signerChangedSinceLastScan = true,
                        previousSha256Digests = prevDigests
                    )
                )
            } else {
                record
            }

            AppSnapshotEntity(
                packageName = updatedRecord.packageName,
                appLabel = updatedRecord.appLabel,
                uid = updatedRecord.uid,
                isSystemApp = updatedRecord.isSystemApp,
                versionName = updatedRecord.versionName,
                versionCode = updatedRecord.versionCode,
                profileScope = updatedRecord.profileScope,
                installerPackageName = updatedRecord.installerPackageName,
                signerSha256Json = json.encodeToString(updatedRecord.signingIdentity.sha256Digests),
                hasSigningLineageHistory = updatedRecord.signingIdentity.hasSigningLineageHistory,
                verificationStatus = updatedRecord.signingIdentity.verificationStatus.name,
                scannedAtEpochMs = updatedRecord.scannedAtEpochMs,
                isImportedOnly = updatedRecord.isImportedOnly,
                serializedRecordJson = json.encodeToString(updatedRecord)
            )
        }
        db.appSnapshotDao().upsertAll(entities)
        if (pruneMissingInstalled) {
            val activeInstalled = records.filter { !it.isImportedOnly }.map { it.packageName }.toSet()
            val existingInstalled = db.appSnapshotDao().getAllInstalledPackageNames()
            existingInstalled.filter { it !in activeInstalled }.forEach { removedPkg ->
                db.appSnapshotDao().deleteByPackage(removedPkg)
            }
        }
        return signerChangedPackages
    }

    suspend fun recordAggregatedFlow(observation: FlowObservation, retentionHours: Int) = flowMutex.withLock {
        val clearedAt = historyClearEpochMs.get()
        if (observation.windowEndEpochMs <= clearedAt) {
            // Discard buffered flow events observed before the user cleared history.
            return@withLock
        }
        val bucket = (observation.windowEndEpochMs / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS
        val existing = db.aggregatedFlowDao().findBucket(
            uid = observation.uid,
            packageName = observation.packageName,
            protocol = observation.protocol.name,
            destinationIp = observation.destinationIp,
            destinationPort = observation.destinationPort,
            hostname = observation.hostname,
            decision = observation.decision.name,
            bucket = bucket
        )
        if (existing != null) {
            db.aggregatedFlowDao().upsert(
                existing.copy(
                    bytesOut = existing.bytesOut + observation.bytesOut,
                    bytesIn = existing.bytesIn + observation.bytesIn,
                    hitCount = existing.hitCount + observation.hitCount,
                    windowEndEpochMs = maxOf(existing.windowEndEpochMs, observation.windowEndEpochMs),
                    decisionReason = observation.decisionReason,
                    echObserved = existing.echObserved || observation.echObserved
                )
            )
        } else {
            db.aggregatedFlowDao().upsert(
                AggregatedFlowEntity(
                    uid = observation.uid,
                    packageName = observation.packageName,
                    sharedPackagesJson = json.encodeToString(observation.sharedPackages),
                    attributionStatus = observation.attributionStatus.name,
                    protocol = observation.protocol.name,
                    ipFamily = observation.ipFamily.name,
                    sourceIp = observation.sourceIp,
                    sourcePort = observation.sourcePort,
                    destinationIp = observation.destinationIp,
                    destinationPort = observation.destinationPort,
                    hostname = observation.hostname,
                    hostnameEvidence = observation.hostnameEvidence.name,
                    decision = observation.decision.name,
                    decisionReason = observation.decisionReason,
                    ruleId = observation.ruleId,
                    bytesOut = observation.bytesOut,
                    bytesIn = observation.bytesIn,
                    hitCount = observation.hitCount,
                    windowBucketEpochMs = bucket,
                    windowStartEpochMs = observation.windowStartEpochMs,
                    windowEndEpochMs = observation.windowEndEpochMs,
                    appVersionName = observation.appVersionName,
                    networkTransport = observation.networkTransport,
                    echObserved = observation.echObserved
                )
            )
        }
        flowWriteCounter++
        val now = System.currentTimeMillis()
        if (flowWriteCounter % PRUNE_EVERY_WRITES == 0L || (now - lastPruneEpochMs) >= PRUNE_INTERVAL_MS) {
            lastPruneEpochMs = now
            val cutoff = now - (retentionHours.coerceAtLeast(1) * 3_600_000L)
            db.aggregatedFlowDao().deleteOlderThan(cutoff)
            db.aggregatedFlowDao().trimToMaxRows(MAX_FLOW_ROWS)
        }
    }

    fun observeRecentFlows(limit: Int = 400): Flow<List<FlowObservation>> =
        db.aggregatedFlowDao().observeRecent(limit).map { list -> list.map { it.toModel() } }

    fun observePackageFlows(packageName: String, limit: Int = 200): Flow<List<FlowObservation>> =
        db.aggregatedFlowDao().observeForPackage(packageName, limit).map { list -> list.map { it.toModel() } }

    suspend fun getRecentFlowsSnapshot(limit: Int = 400): List<FlowObservation> =
        db.aggregatedFlowDao().getRecentSnapshot(limit).map { it.toModel() }

    suspend fun clearFlowHistory() = flowMutex.withLock {
        historyClearEpochMs.set(System.currentTimeMillis())
        db.aggregatedFlowDao().clearAll()
    }

    /**
     * Erases all owned packet metadata, diagnostics, test outcomes, and session receipts
     * while preserving firewall rules and previously exported external files.
     */
    suspend fun clearAllOwnedHistory() = flowMutex.withLock {
        historyClearEpochMs.set(System.currentTimeMillis())
        db.aggregatedFlowDao().clearAll()
        db.guidedSessionDao().clearAll()
        db.userTestOutcomeDao().clearAll()
        db.appInternalsDao().clearSnapshots()
        db.appInternalsDao().clearRuntimeObservations()
        db.appInternalsDao().clearExternalEvidence()
        healthMutex.withLock {
            db.healthTransitionDao().clearAll()
        }
    }

    suspend fun resetCorruptedRulesOnly() {
        db.firewallRuleDao().clearAll()
    }

    fun observeHealthTransitions(): Flow<List<HealthTransitionEvent>> =
        db.healthTransitionDao().observeAll().map { list ->
            list.mapNotNull { entity ->
                runCatching {
                    HealthTransitionEvent(
                        id = entity.id,
                        reasonCode = HealthReasonCode.valueOf(entity.reasonCode),
                        vpnState = VpnEnforcementState.valueOf(entity.vpnState),
                        detail = entity.detail,
                        occurrenceCount = entity.occurrenceCount,
                        firstObservedEpochMs = entity.firstObservedEpochMs,
                        lastObservedEpochMs = entity.lastObservedEpochMs
                    )
                }.getOrNull()
            }
        }

    suspend fun getHealthTransitionsSnapshot(): List<HealthTransitionEvent> =
        db.healthTransitionDao().getSnapshot().mapNotNull { entity ->
            runCatching {
                HealthTransitionEvent(
                    id = entity.id,
                    reasonCode = HealthReasonCode.valueOf(entity.reasonCode),
                    vpnState = VpnEnforcementState.valueOf(entity.vpnState),
                    detail = entity.detail,
                    occurrenceCount = entity.occurrenceCount,
                    firstObservedEpochMs = entity.firstObservedEpochMs,
                    lastObservedEpochMs = entity.lastObservedEpochMs
                )
            }.getOrNull()
        }

    suspend fun recordHealthTransition(
        reasonCode: HealthReasonCode,
        vpnState: VpnEnforcementState,
        detail: String
    ) = healthMutex.withLock {
        val now = System.currentTimeMillis()
        val existing = db.healthTransitionDao().findByKey(reasonCode.name, vpnState.name)
        if (existing != null) {
            db.healthTransitionDao().upsert(
                existing.copy(
                    detail = detail,
                    occurrenceCount = existing.occurrenceCount + 1L,
                    lastObservedEpochMs = now
                )
            )
        } else {
            db.healthTransitionDao().upsert(
                HealthTransitionEntity(
                    reasonCode = reasonCode.name,
                    vpnState = vpnState.name,
                    detail = detail,
                    occurrenceCount = 1L,
                    firstObservedEpochMs = now,
                    lastObservedEpochMs = now
                )
            )
            db.healthTransitionDao().trimToMaxRows()
        }
    }

    fun observeRules(): Flow<List<FirewallRule>> =
        db.firewallRuleDao().observeAll().map { list -> list.map { it.toModel() } }

    suspend fun getRules(): List<FirewallRule> =
        db.firewallRuleDao().getAll().map { it.toModel() }

    suspend fun addRule(
        scope: RuleScope,
        targetType: RuleTargetType,
        packageName: String?,
        targetValue: String,
        reason: String,
        expiresAtEpochMs: Long? = null,
        pinnedSignerSha256: String? = null,
        profileScope: String? = null,
        compatibilityWarning: String? = null,
        trialId: String? = null,
        monotonicCreatedElapsedMs: Long? = null,
        monotonicExpiresElapsedMs: Long? = null
    ): FirewallRule {
        val nextRev = (db.firewallRuleDao().getAll().maxOfOrNull { it.revision } ?: 0L) + 1L
        val rule = FirewallRule(
            id = UUID.randomUUID().toString(),
            scope = scope,
            targetType = targetType,
            packageName = packageName,
            targetValue = targetValue.trim().lowercase(),
            enabled = true,
            createdAtEpochMs = System.currentTimeMillis(),
            expiresAtEpochMs = expiresAtEpochMs,
            reason = reason,
            requiresSignerReconfirmation = false,
            pinnedSignerSha256 = pinnedSignerSha256,
            profileScope = profileScope,
            compatibilityWarning = compatibilityWarning,
            revision = nextRev,
            trialId = trialId,
            monotonicCreatedElapsedMs = monotonicCreatedElapsedMs,
            monotonicExpiresElapsedMs = monotonicExpiresElapsedMs
        )
        db.firewallRuleDao().upsert(rule.toEntity())
        db.ruleUndoDao().insert(
            RuleUndoEntryEntity(
                actionType = "CREATED",
                previousRuleJson = null,
                newRuleJson = json.encodeToString(rule),
                recordedAtEpochMs = System.currentTimeMillis()
            )
        )
        db.ruleUndoDao().trimHistory()
        return rule
    }

    suspend fun keepTrialRule(ruleId: String): FirewallRule? {
        val existing = db.firewallRuleDao().getAll().firstOrNull { it.id == ruleId } ?: return null
        val prevModel = existing.toModel()
        val nextRev = (db.firewallRuleDao().getAll().maxOfOrNull { it.revision } ?: existing.revision) + 1L
        val updated = existing.copy(
            enabled = true,
            expiresAtEpochMs = null,
            trialId = null,
            monotonicCreatedElapsedMs = null,
            monotonicExpiresElapsedMs = null,
            revision = nextRev
        )
        db.firewallRuleDao().upsert(updated)
        db.ruleUndoDao().insert(
            RuleUndoEntryEntity(
                actionType = "TOGGLED",
                previousRuleJson = json.encodeToString(prevModel),
                newRuleJson = json.encodeToString(updated.toModel()),
                recordedAtEpochMs = System.currentTimeMillis()
            )
        )
        db.ruleUndoDao().trimHistory()
        return updated.toModel()
    }

    /**
     * Expires any elapsed or uncertain trial rules (monotonic expiry, wall-clock expiry,
     * backward clock jump, or monotonic-clock reset across device reboot) without touching
     * unrelated rules created or edited by the user.
     */
    suspend fun expireRulesIfNeeded(
        nowWallMs: Long = System.currentTimeMillis(),
        nowElapsedMs: Long? = null
    ): List<FirewallRule> {
        val all = db.firewallRuleDao().getAll()
        val expired = mutableListOf<FirewallRule>()
        for (entity in all) {
            if (!entity.enabled) continue
            val expWall = entity.expiresAtEpochMs
            val monoCreated = entity.monotonicCreatedElapsedMs
            val monoExp = entity.monotonicExpiresElapsedMs
            val isTrial = expWall != null || monoExp != null || entity.trialId != null
            if (!isTrial) continue

            val wallExpired = expWall != null && nowWallMs >= expWall
            val wallClockSkewedBackwards = nowWallMs + 5_000L < entity.createdAtEpochMs
            val monoExpired = nowElapsedMs != null && monoExp != null && nowElapsedMs >= monoExp
            val rebootedUncertain = nowElapsedMs != null && monoCreated != null && nowElapsedMs < monoCreated

            if (wallExpired || wallClockSkewedBackwards || monoExpired || rebootedUncertain) {
                val updated = entity.copy(
                    enabled = false,
                    revision = entity.revision + 1L
                )
                db.firewallRuleDao().upsert(updated)
                expired += updated.toModel()
            }
        }
        return expired
    }

    suspend fun toggleOrReconfirmRule(ruleId: String, enabled: Boolean) {
        val all = db.firewallRuleDao().getAll()
        val existing = all.firstOrNull { it.id == ruleId } ?: return
        val prevModel = existing.toModel()
        val nextRev = (all.maxOfOrNull { it.revision } ?: existing.revision) + 1L
        val refreshedSigner = if (enabled && existing.requiresSignerReconfirmation && existing.packageName != null) {
            getApp(existing.packageName)?.signingIdentity?.sha256Digests?.firstOrNull() ?: existing.pinnedSignerSha256
        } else {
            existing.pinnedSignerSha256
        }
        val updated = existing.copy(
            enabled = enabled,
            requiresSignerReconfirmation = if (enabled) false else existing.requiresSignerReconfirmation,
            pinnedSignerSha256 = refreshedSigner,
            revision = nextRev
        )
        db.firewallRuleDao().upsert(updated)
        db.ruleUndoDao().insert(
            RuleUndoEntryEntity(
                actionType = "TOGGLED",
                previousRuleJson = json.encodeToString(prevModel),
                newRuleJson = json.encodeToString(updated.toModel()),
                recordedAtEpochMs = System.currentTimeMillis()
            )
        )
        db.ruleUndoDao().trimHistory()
    }

    suspend fun deleteRule(ruleId: String) {
        val all = db.firewallRuleDao().getAll()
        val existing = all.firstOrNull { it.id == ruleId } ?: return
        db.firewallRuleDao().deleteById(ruleId)
        db.ruleUndoDao().insert(
            RuleUndoEntryEntity(
                actionType = "DELETED",
                previousRuleJson = json.encodeToString(existing.toModel()),
                newRuleJson = null,
                recordedAtEpochMs = System.currentTimeMillis()
            )
        )
        db.ruleUndoDao().trimHistory()
    }

    suspend fun undoLastRuleChange(): Boolean {
        val latest = db.ruleUndoDao().getLatest() ?: return false
        when (latest.actionType) {
            "CREATED" -> {
                val created = latest.newRuleJson?.let { json.decodeFromString<FirewallRule>(it) }
                if (created != null) db.firewallRuleDao().deleteById(created.id)
            }
            "DELETED", "TOGGLED" -> {
                val prev = latest.previousRuleJson?.let { json.decodeFromString<FirewallRule>(it) }
                if (prev != null) db.firewallRuleDao().upsert(prev.toEntity())
            }
        }
        db.ruleUndoDao().deleteById(latest.id)
        return true
    }

    fun observeTestOutcomes(): Flow<List<UserTestOutcome>> =
        db.userTestOutcomeDao().observeAll().map { list ->
            list.map {
                UserTestOutcome(
                    id = it.id,
                    packageName = it.packageName,
                    ruleId = it.ruleId,
                    actionLabel = it.actionLabel,
                    baselineFlowsCount = it.baselineFlowsCount,
                    postRuleFlowsCount = it.postRuleFlowsCount,
                    blockedFlowsCount = it.blockedFlowsCount,
                    featureOutcome = FeatureOutcomeStatus.valueOf(it.featureOutcome),
                    notes = it.notes,
                    recordedAtEpochMs = it.recordedAtEpochMs
                )
            }
        }

    suspend fun recordTestOutcome(outcome: UserTestOutcome) {
        db.userTestOutcomeDao().insert(
            UserTestOutcomeEntity(
                packageName = outcome.packageName,
                ruleId = outcome.ruleId,
                actionLabel = outcome.actionLabel,
                baselineFlowsCount = outcome.baselineFlowsCount,
                postRuleFlowsCount = outcome.postRuleFlowsCount,
                blockedFlowsCount = outcome.blockedFlowsCount,
                featureOutcome = outcome.featureOutcome.name,
                notes = outcome.notes,
                recordedAtEpochMs = outcome.recordedAtEpochMs
            )
        )
    }

    fun observeGuidedSessions(): Flow<List<GuidedSession>> =
        db.guidedSessionDao().observeAll().map { list ->
            list.mapNotNull { entity ->
                runCatching { json.decodeFromString<GuidedSession>(entity.serializedSessionJson) }.getOrNull()
            }
        }

    suspend fun saveGuidedSession(session: GuidedSession) {
        db.guidedSessionDao().upsert(
            GuidedSessionEntity(
                sessionId = session.sessionId,
                packageName = session.packageName,
                phase = session.phase.name,
                serializedSessionJson = json.encodeToString(session),
                createdAtEpochMs = session.createdAtEpochMs,
                updatedAtEpochMs = session.updatedAtEpochMs
            )
        )
    }

    suspend fun markInProgressSessionsInterrupted(reason: String) {
        val now = System.currentTimeMillis()
        val active = db.guidedSessionDao().getInProgress()
        for (entity in active) {
            val decoded = runCatching { json.decodeFromString<GuidedSession>(entity.serializedSessionJson) }.getOrNull()
                ?: continue
            val interrupted = decoded.copy(
                phase = GuidedSessionPhase.INTERRUPTED,
                interruptionReason = reason,
                updatedAtEpochMs = now
            )
            saveGuidedSession(interrupted)
        }
    }

    suspend fun clearGuidedSessions() = db.guidedSessionDao().clearAll()

    private fun AggregatedFlowEntity.toModel(): FlowObservation = FlowObservation(
        id = id,
        uid = uid,
        packageName = packageName,
        sharedPackages = runCatching { json.decodeFromString<List<String>>(sharedPackagesJson) }.getOrDefault(emptyList()),
        attributionStatus = UidAttributionStatus.valueOf(attributionStatus),
        protocol = TransportProtocol.valueOf(protocol),
        ipFamily = IpFamily.valueOf(ipFamily),
        sourceIp = sourceIp,
        sourcePort = sourcePort,
        destinationIp = destinationIp,
        destinationPort = destinationPort,
        hostname = hostname,
        hostnameEvidence = HostnameEvidenceType.valueOf(hostnameEvidence),
        decision = FlowDecision.valueOf(decision),
        decisionReason = decisionReason,
        ruleId = ruleId,
        bytesOut = bytesOut,
        bytesIn = bytesIn,
        hitCount = hitCount,
        windowStartEpochMs = windowStartEpochMs,
        windowEndEpochMs = windowEndEpochMs,
        appVersionName = appVersionName,
        networkTransport = networkTransport,
        echObserved = echObserved
    )

    private fun FirewallRuleEntity.toModel(): FirewallRule = FirewallRule(
        id = id,
        scope = RuleScope.valueOf(scope),
        targetType = RuleTargetType.valueOf(targetType),
        packageName = packageName,
        targetValue = targetValue,
        enabled = enabled,
        createdAtEpochMs = createdAtEpochMs,
        expiresAtEpochMs = expiresAtEpochMs,
        reason = reason,
        requiresSignerReconfirmation = requiresSignerReconfirmation,
        pinnedSignerSha256 = pinnedSignerSha256,
        profileScope = profileScope,
        compatibilityWarning = compatibilityWarning,
        revision = revision,
        trialId = trialId,
        monotonicCreatedElapsedMs = monotonicCreatedElapsedMs,
        monotonicExpiresElapsedMs = monotonicExpiresElapsedMs
    )

    private fun FirewallRule.toEntity(): FirewallRuleEntity = FirewallRuleEntity(
        id = id,
        scope = scope.name,
        targetType = targetType.name,
        packageName = packageName,
        targetValue = targetValue,
        enabled = enabled,
        createdAtEpochMs = createdAtEpochMs,
        expiresAtEpochMs = expiresAtEpochMs,
        reason = reason,
        requiresSignerReconfirmation = requiresSignerReconfirmation,
        pinnedSignerSha256 = pinnedSignerSha256,
        profileScope = profileScope,
        compatibilityWarning = compatibilityWarning,
        revision = revision,
        trialId = trialId,
        monotonicCreatedElapsedMs = monotonicCreatedElapsedMs,
        monotonicExpiresElapsedMs = monotonicExpiresElapsedMs
    )

    suspend fun saveAppInternalsReport(report: AppInternalsReport) {
        val digest = report.parts.firstOrNull { it.scanned }?.sha256Digest ?: "none"
        db.appInternalsDao().upsertSnapshot(
            AppInternalsSnapshotEntity(
                packageName = report.packageName,
                versionCode = report.versionCode,
                versionName = report.versionName,
                profileScope = report.profileScope,
                coverage = report.coverage.name,
                scannedAtEpochMs = report.scannedAtEpochMs,
                scanDigestSha256 = digest,
                serializedReportJson = json.encodeToString(AppInternalsReport.serializer(), report)
            )
        )
    }

    fun observeAppInternalsReports(packageName: String): Flow<List<AppInternalsReport>> =
        db.appInternalsDao().observeForPackage(packageName).map { list ->
            list.mapNotNull { entity ->
                runCatching { json.decodeFromString(AppInternalsReport.serializer(), entity.serializedReportJson) }.getOrNull()
            }
        }

    suspend fun getAppInternalsReports(packageName: String): List<AppInternalsReport> =
        db.appInternalsDao().getForPackage(packageName).mapNotNull { entity ->
            runCatching { json.decodeFromString(AppInternalsReport.serializer(), entity.serializedReportJson) }.getOrNull()
        }

    suspend fun saveRuntimeObservation(record: RuntimeObservationRecord) {
        db.appInternalsDao().upsertRuntimeObservation(
            RuntimeObservationEntity(
                sessionId = record.sessionId,
                packageName = record.packageName,
                conditionWindow = record.conditionWindow.name,
                startedAtEpochMs = record.startedAtEpochMs,
                serializedRecordJson = json.encodeToString(RuntimeObservationRecord.serializer(), record)
            )
        )
    }

    fun observeRuntimeObservations(packageName: String): Flow<List<RuntimeObservationRecord>> =
        db.appInternalsDao().observeRuntimeObservations(packageName).map { list ->
            list.mapNotNull { entity ->
                runCatching { json.decodeFromString(RuntimeObservationRecord.serializer(), entity.serializedRecordJson) }.getOrNull()
            }
        }

    suspend fun saveExternalEvidenceClaims(packageName: String, claims: List<ExternalEvidenceClaim>) {
        val entities = claims.map { claim ->
            ExternalEvidenceEntity(
                id = "${packageName}:${claim.id}",
                packageName = packageName,
                importedAtEpochMs = claim.importedAtEpochMs,
                serializedClaimJson = json.encodeToString(ExternalEvidenceClaim.serializer(), claim)
            )
        }
        db.appInternalsDao().upsertExternalEvidence(entities)
    }

    fun observeExternalEvidenceClaims(packageName: String): Flow<List<ExternalEvidenceClaim>> =
        db.appInternalsDao().observeExternalEvidence(packageName).map { list ->
            list.mapNotNull { entity ->
                runCatching { json.decodeFromString(ExternalEvidenceClaim.serializer(), entity.serializedClaimJson) }.getOrNull()
            }
        }
}
