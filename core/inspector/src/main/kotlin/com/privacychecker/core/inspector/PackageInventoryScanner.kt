package com.privacychecker.core.inspector

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.annotation.SuppressLint
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.net.Uri
import android.os.Build
import android.os.Process
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import androidx.core.content.ContextCompat
import androidx.core.content.pm.PackageInfoCompat
import com.privacychecker.core.model.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

data class PackageVisibilityDiagnostics(
    val totalVisiblePackages: Int,
    val nonSystemVisiblePackages: Int,
    val miuiSecurityPresent: Boolean,
    val getInstalledAppsPermDeclared: Boolean,
    val getInstalledAppsPermDefinedByOs: Boolean,
    val getInstalledAppsPermGranted: Boolean,
    val likelyRestrictedByMiui: Boolean,
    val guidanceMessage: String?
)

class PackageInventoryScanner(
    private val context: Context,
    private val visibilityScopeLabel: String
) {
    private val json = Json { ignoreUnknownKeys = true }
    private val staticScanCache = ConcurrentHashMap<String, ApkStaticScanResult>()

    private val trackerBundle: TrackerRulesBundle by lazy {
        val raw = context.assets.open("tracker_rules.json").bufferedReader().use { it.readText() }
        json.decodeFromString(raw)
    }

    private val safeApkInspector: SafeApkInspector by lazy {
        SafeApkInspector(trackerBundle.rules)
    }

    @SuppressLint("QueryPermissionsNeeded")
    suspend fun scanInstalledApps(
        includeStaticDexScan: Boolean = true,
        skipSystemDexScan: Boolean = true
    ): List<AppInventoryRecord> =
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val detailFlags = PackageManager.GET_PERMISSIONS or
                PackageManager.GET_SIGNING_CERTIFICATES or
                PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS

            // Fetch package names with minimal flags first to avoid Binder TransactionTooLargeException.
            val basePackages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(0)
            }

            val enabledAccessibilityPackages = readEnabledAccessibilityPackages()
            val activeDeviceAdminPackages = readActiveDeviceAdmins()
            val defaultRoleHolders = resolveDefaultRoleHolders(pm)
            val now = System.currentTimeMillis()
            val profileScope = "User ${Process.myUserHandle().hashCode()} (current profile)"

            basePackages.mapNotNull { stub ->
                val detailedPkg = runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getPackageInfo(stub.packageName, PackageManager.PackageInfoFlags.of(detailFlags.toLong()))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getPackageInfo(stub.packageName, detailFlags)
                    }
                }.getOrDefault(stub)

                val isSystem = detailedPkg.applicationInfo?.let {
                    (it.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                } ?: false
                val scanDexForPkg = includeStaticDexScan && (!skipSystemDexScan || !isSystem)

                runCatching {
                    buildRecordForPackage(
                        pm = pm,
                        pkg = detailedPkg,
                        now = now,
                        profileScope = profileScope,
                        enabledAccessibilityPackages = enabledAccessibilityPackages,
                        activeDeviceAdminPackages = activeDeviceAdminPackages,
                        defaultRoleHolders = defaultRoleHolders,
                        includeStaticDexScan = scanDexForPkg
                    )
                }.getOrNull()
            }.sortedBy { it.appLabel.lowercase() }
        }

    suspend fun inspectSinglePackage(packageName: String, includeStaticDexScan: Boolean = true): AppInventoryRecord? =
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val detailFlags = PackageManager.GET_PERMISSIONS or
                PackageManager.GET_SIGNING_CERTIFICATES or
                PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS
            val pkg = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(detailFlags.toLong()))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(packageName, detailFlags)
                }
            }.getOrNull() ?: return@withContext null

            buildRecordForPackage(
                pm = pm,
                pkg = pkg,
                now = System.currentTimeMillis(),
                profileScope = "User ${Process.myUserHandle().hashCode()} (current profile)",
                enabledAccessibilityPackages = readEnabledAccessibilityPackages(),
                activeDeviceAdminPackages = readActiveDeviceAdmins(),
                defaultRoleHolders = resolveDefaultRoleHolders(pm),
                includeStaticDexScan = includeStaticDexScan
            )
        }

    suspend fun inspectImportedApk(tempApkFile: File, displayName: String): AppInventoryRecord =
        withContext(Dispatchers.IO) {
            val scan = safeApkInspector.inspectApkFiles(
                apkFiles = listOf(tempApkFile),
                isImportedArchive = true
            )
            buildImportedRecordFromScan(scan, displayName, splitCount = 0)
        }

    suspend fun inspectImportedSplitApks(entries: List<NamedApkFile>): AppInventoryRecord =
        withContext(Dispatchers.IO) {
            val scan = safeApkInspector.validateAndInspectSplitApks(entries)
            val baseName = entries.firstOrNull()?.displayName ?: "base.apk"
            val splitCount = (entries.size - 1).coerceAtLeast(0)
            buildImportedRecordFromScan(scan, baseName, splitCount = splitCount)
        }

    fun inspectVisibilityDiagnostics(
        scannedRecords: List<AppInventoryRecord>,
        broadVisibilityDeclared: Boolean
    ): PackageVisibilityDiagnostics {
        val pm = context.packageManager
        val miuiSecurityPresent = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(MIUI_SECURITY_PACKAGE, PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(MIUI_SECURITY_PACKAGE, 0)
            }
            true
        }.getOrDefault(false)

        val selfPkgInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(context.packageName, PackageManager.GET_PERMISSIONS)
            }
        }.getOrNull()

        val getInstalledAppsPermDeclared = selfPkgInfo?.requestedPermissions
            ?.any { it == PERM_GET_INSTALLED_APPS } == true
        val getInstalledAppsPermDefinedByOs = runCatching {
            pm.getPermissionInfo(PERM_GET_INSTALLED_APPS, 0)
            true
        }.getOrDefault(false)
        val getInstalledAppsPermGranted = ContextCompat.checkSelfPermission(
            context,
            PERM_GET_INSTALLED_APPS
        ) == PackageManager.PERMISSION_GRANTED

        val installedRecords = scannedRecords.filter { !it.isImportedOnly }
        val nonSystemVisible = installedRecords.count { !it.isSystemApp }

        return evaluateVisibilityDiagnostics(
            totalVisiblePackages = installedRecords.size,
            nonSystemVisiblePackages = nonSystemVisible,
            broadVisibilityDeclared = broadVisibilityDeclared,
            miuiSecurityPresent = miuiSecurityPresent,
            getInstalledAppsPermDeclared = getInstalledAppsPermDeclared,
            getInstalledAppsPermDefinedByOs = getInstalledAppsPermDefinedByOs,
            getInstalledAppsPermGranted = getInstalledAppsPermGranted
        )
    }

    private fun buildImportedRecordFromScan(
        scan: ApkStaticScanResult,
        displayName: String,
        splitCount: Int
    ): AppInventoryRecord {
            val now = System.currentTimeMillis()
            val manifest = scan.parsedManifest
            val unsignedHash = (displayName.hashCode().toLong() and 0xFFFFFFFFL).toString(16)
            val pkgName = manifest?.packageName ?: "imported.unknown.$unsignedHash"
            val vName = manifest?.versionName ?: "Unknown"
            val vCode = manifest?.versionCode ?: 0L
            val splitSuffix = if (splitCount > 0) " + $splitCount split(s)" else ""

            val capabilities = mutableListOf<CapabilityFinding>()
            manifest?.requestedPermissions.orEmpty().forEachIndexed { idx, perm ->
                val category = when {
                    perm in SPECIAL_ACCESS_PERMS -> PermissionCategory.SPECIAL_ACCESS_AND_ROLES
                    perm == Manifest.permission.INTERNET ||
                        perm == Manifest.permission.ACCESS_NETWORK_STATE ||
                        perm == Manifest.permission.ACCESS_WIFI_STATE -> PermissionCategory.NORMAL_INSTALL_TIME
                    else -> PermissionCategory.RUNTIME
                }
                capabilities += CapabilityFinding(
                    id = "imported-$idx-$perm",
                    category = category,
                    name = perm,
                    grantState = GrantState.DECLARED_NOT_GRANTED,
                    evidenceSource = EvidenceSource.CODE_MATCH,
                    observedAtEpochMs = now,
                    appVersionName = vName,
                    appVersionCode = vCode,
                    plainLanguageExplanation = "Declared in imported APK AndroidManifest.xml ($displayName$splitSuffix). Runtime grant state is unknown until installed on-device.",
                    settingsActionType = SettingsActionType.NONE
                )
            }

            manifest?.declaredServices.orEmpty().forEach { svc ->
                val label = when (svc.permission) {
                    Manifest.permission.BIND_ACCESSIBILITY_SERVICE -> "Accessibility Service (${svc.name.substringAfterLast('.')})"
                    Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE -> "Notification Listener (${svc.name.substringAfterLast('.')})"
                    Manifest.permission.BIND_VPN_SERVICE -> "VPN Service (${svc.name.substringAfterLast('.')})"
                    else -> null
                }
                if (label != null) {
                    capabilities += CapabilityFinding(
                        id = "imported-svc-${svc.name}",
                        category = PermissionCategory.SPECIAL_ACCESS_AND_ROLES,
                        name = label,
                        grantState = GrantState.ELIGIBLE_NOT_ACTIVE,
                        evidenceSource = EvidenceSource.CODE_MATCH,
                        observedAtEpochMs = now,
                        appVersionName = vName,
                        appVersionCode = vCode,
                        plainLanguageExplanation = "Eligible special-access service declared in imported APK manifest (not installed).",
                        settingsActionType = SettingsActionType.NONE
                    )
                }
            }

            manifest?.declaredReceivers.orEmpty().forEach { rcv ->
                if (rcv.permission == Manifest.permission.BIND_DEVICE_ADMIN) {
                    capabilities += CapabilityFinding(
                        id = "imported-rcv-${rcv.name}",
                        category = PermissionCategory.SPECIAL_ACCESS_AND_ROLES,
                        name = "Device Admin (${rcv.name.substringAfterLast('.')})",
                        grantState = GrantState.ELIGIBLE_NOT_ACTIVE,
                        evidenceSource = EvidenceSource.CODE_MATCH,
                        observedAtEpochMs = now,
                        appVersionName = vName,
                        appVersionCode = vCode,
                        plainLanguageExplanation = "Eligible Device Admin receiver declared in imported APK manifest (not installed).",
                        settingsActionType = SettingsActionType.NONE
                    )
                }
            }

            val disagreements = buildDisagreements(capabilities, scan.trackerMatches, imported = true)

            return AppInventoryRecord(
                packageName = pkgName,
                appLabel = if (splitCount > 0) "$displayName (+$splitCount splits, Imported)" else "$displayName (Imported APK)",
                uid = -1,
                isSystemApp = false,
                versionName = vName,
                versionCode = vCode,
                profileScope = if (splitCount > 0) "Imported split APK set (not installed)" else "Imported archive (not installed)",
                installerPackageName = null,
                scannedAtEpochMs = now,
                signingIdentity = scan.signingIdentity,
                artifactCoverage = scan.artifactCoverage,
                capabilities = capabilities,
                trackerMatches = scan.trackerMatches,
                disagreements = disagreements,
                isImportedOnly = true,
                visibilityScopeLabel = visibilityScopeLabel
            )
        }

    private suspend fun buildRecordForPackage(
        pm: PackageManager,
        pkg: PackageInfo,
        now: Long,
        profileScope: String,
        enabledAccessibilityPackages: Set<String>,
        activeDeviceAdminPackages: Set<String>,
        defaultRoleHolders: Map<String, List<String>>,
        includeStaticDexScan: Boolean
    ): AppInventoryRecord {
        val appInfo = pkg.applicationInfo
        val label = appInfo?.loadLabel(pm)?.toString() ?: pkg.packageName
        val isSystem = appInfo != null && ((appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0)
        val uid = appInfo?.uid ?: -1
        val versionName = pkg.versionName ?: "Unknown"
        val versionCode = PackageInfoCompat.getLongVersionCode(pkg)
        val installer = readInstallerPackage(pm, pkg.packageName)
        val signingIdentity = extractSigningIdentity(pkg)

        val readableFiles = mutableListOf<File>()
        val missingSplits = mutableListOf<String>()
        appInfo?.sourceDir?.let { base ->
            val f = File(base)
            if (f.canRead()) readableFiles += f else missingSplits += "base.apk (unreadable)"
        }
        appInfo?.splitSourceDirs?.forEach { splitPath ->
            val f = File(splitPath)
            if (f.canRead()) readableFiles += f else missingSplits += "${f.name} (unreadable)"
        }

        val cacheKey = "${pkg.packageName}:$versionCode:${pkg.lastUpdateTime}:${readableFiles.size}"
        val staticScan = if (includeStaticDexScan && readableFiles.isNotEmpty()) {
            staticScanCache[cacheKey] ?: safeApkInspector.inspectApkFiles(
                apkFiles = readableFiles,
                missingOrInaccessibleSplits = missingSplits,
                isImportedArchive = false
            ).also { staticScanCache[cacheKey] = it }
        } else {
            staticScanCache[cacheKey]
        }

        val coverage = staticScan?.artifactCoverage ?: ArtifactCoverage(
            baseApkScanned = false,
            scannedSplits = emptyList(),
            missingOrInaccessibleSplits = missingSplits,
            nativeLibrariesDetected = false,
            nativeAbis = emptyList(),
            obfuscationOrDynamicCodeCaveat = true,
            manifestParsed = false,
            dexStringsScanned = false,
            isImportedArchive = false,
            coverageSummary = "PackageManager metadata only; APK binary scan deferred or files unreadable (open App Report or tap Refresh to scan)."
        )

        val capabilities = evaluateCapabilities(
            pm = pm,
            pkg = pkg,
            now = now,
            versionName = versionName,
            versionCode = versionCode,
            enabledAccessibilityPackages = enabledAccessibilityPackages,
            activeDeviceAdminPackages = activeDeviceAdminPackages,
            heldDefaultRoles = defaultRoleHolders[pkg.packageName].orEmpty()
        )

        val trackerMatches = staticScan?.trackerMatches.orEmpty()
        val disagreements = buildDisagreements(capabilities, trackerMatches, imported = false)

        return AppInventoryRecord(
            packageName = pkg.packageName,
            appLabel = label,
            uid = uid,
            isSystemApp = isSystem,
            versionName = versionName,
            versionCode = versionCode,
            profileScope = profileScope,
            installerPackageName = installer,
            scannedAtEpochMs = now,
            signingIdentity = signingIdentity,
            artifactCoverage = coverage,
            capabilities = capabilities,
            trackerMatches = trackerMatches,
            disagreements = disagreements,
            isImportedOnly = false,
            visibilityScopeLabel = visibilityScopeLabel
        )
    }

    private fun evaluateCapabilities(
        pm: PackageManager,
        pkg: PackageInfo,
        now: Long,
        versionName: String,
        versionCode: Long,
        enabledAccessibilityPackages: Set<String>,
        activeDeviceAdminPackages: Set<String>,
        heldDefaultRoles: List<String>
    ): List<CapabilityFinding> {
        val findings = mutableListOf<CapabilityFinding>()
        val requested = pkg.requestedPermissions.orEmpty()
        val flags = pkg.requestedPermissionsFlags ?: IntArray(0)
        val grantedSet = mutableSetOf<String>()

        requested.forEachIndexed { idx, perm ->
            val granted = idx < flags.size && (flags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            if (granted) grantedSet += perm
        }

        val hasFineLoc = Manifest.permission.ACCESS_FINE_LOCATION in grantedSet
        val hasCoarseLoc = Manifest.permission.ACCESS_COARSE_LOCATION in grantedSet
        val hasBgLoc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            Manifest.permission.ACCESS_BACKGROUND_LOCATION in grantedSet
        } else true
        val hasSelectedMedia = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            "android.permission.READ_MEDIA_VISUAL_USER_SELECTED" in grantedSet
        } else false

        requested.forEachIndexed { idx, perm ->
            val granted = perm in grantedSet
            val permInfo = runCatching { pm.getPermissionInfo(perm, 0) }.getOrNull()
            val protection = permInfo?.let {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) it.protection else {
                    @Suppress("DEPRECATION")
                    it.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE
                }
            }

            when {
                perm in SPECIAL_ACCESS_PERMS -> {
                    findings += buildSpecialAccessFinding(
                        idx = idx,
                        pkg = pkg,
                        perm = perm,
                        granted = granted,
                        now = now,
                        versionName = versionName,
                        versionCode = versionCode
                    )
                }
                protection == PermissionInfo.PROTECTION_DANGEROUS -> {
                    val refinedState = when {
                        !granted -> GrantState.DENIED
                        (perm == Manifest.permission.ACCESS_FINE_LOCATION || perm == Manifest.permission.ACCESS_COARSE_LOCATION) && !hasBgLoc -> {
                            if (perm == Manifest.permission.ACCESS_COARSE_LOCATION && !hasFineLoc) {
                                GrantState.GRANTED_APPROXIMATE
                            } else {
                                GrantState.GRANTED_FOREGROUND_ONLY
                            }
                        }
                        (perm == "android.permission.READ_MEDIA_IMAGES" || perm == "android.permission.READ_MEDIA_VIDEO") && hasSelectedMedia -> {
                            GrantState.GRANTED_SELECTED_MEDIA
                        }
                        else -> GrantState.GRANTED
                    }
                    findings += CapabilityFinding(
                        id = "rt-$idx-$perm",
                        category = PermissionCategory.RUNTIME,
                        name = perm,
                        grantState = refinedState,
                        evidenceSource = EvidenceSource.OS_REPORTED,
                        observedAtEpochMs = now,
                        appVersionName = versionName,
                        appVersionCode = versionCode,
                        plainLanguageExplanation = when (refinedState) {
                            GrantState.GRANTED_FOREGROUND_ONLY -> "Granted while app is in foreground only (background location is not granted)."
                            GrantState.GRANTED_APPROXIMATE -> "Granted approximate location only; precise location is denied."
                            GrantState.GRANTED_SELECTED_MEDIA -> "User granted access only to selected photos/videos, not full library."
                            GrantState.GRANTED -> "Runtime permission is granted by Android. Grant state does not prove recent use; check Android Privacy Dashboard."
                            else -> "Declared in manifest, currently denied at runtime."
                        },
                        actionHint = "Open App Details or Privacy Dashboard to review or revoke.",
                        settingsActionType = SettingsActionType.APP_DETAILS
                    )
                }
                protection == PermissionInfo.PROTECTION_SIGNATURE ||
                    (permInfo != null && (permInfo.protectionLevel and PermissionInfo.PROTECTION_FLAG_PRIVILEGED) != 0) -> {
                    findings += CapabilityFinding(
                        id = "sig-$idx-$perm",
                        category = PermissionCategory.SIGNATURE_AND_PRIVILEGED,
                        name = perm,
                        grantState = if (granted) GrantState.GRANTED else GrantState.DECLARED_NOT_GRANTED,
                        evidenceSource = EvidenceSource.OS_REPORTED,
                        observedAtEpochMs = now,
                        appVersionName = versionName,
                        appVersionCode = versionCode,
                        protectionLevel = "Signature / Privileged",
                        plainLanguageExplanation = if (granted) {
                            "Signature or privileged permission granted (platform/OEM-signed or privileged app)."
                        } else {
                            "Declared signature/privileged permission, not granted. Ordinary third-party apps cannot use this permission without matching platform/OEM signing."
                        },
                        settingsActionType = SettingsActionType.APP_DETAILS
                    )
                }
                else -> {
                    val isNetwork = perm == Manifest.permission.INTERNET ||
                        perm == Manifest.permission.ACCESS_NETWORK_STATE ||
                        perm == Manifest.permission.ACCESS_WIFI_STATE
                    findings += CapabilityFinding(
                        id = "norm-$idx-$perm",
                        category = PermissionCategory.NORMAL_INSTALL_TIME,
                        name = perm,
                        grantState = if (granted) GrantState.GRANTED else GrantState.DECLARED_NOT_GRANTED,
                        evidenceSource = EvidenceSource.OS_REPORTED,
                        observedAtEpochMs = now,
                        appVersionName = versionName,
                        appVersionCode = versionCode,
                        plainLanguageExplanation = if (isNetwork) {
                            "Install-time network capability. Android does not show a runtime toggle for INTERNET. A manifest declaration and grant do not prove network transmission; use the local VPN firewall to block routed IPv4/IPv6 traffic (excludes loopback and privileged system daemons)."
                        } else {
                            "Normal install-time permission granted automatically upon install; declaration does not prove active use."
                        },
                        actionHint = if (isNetwork) "Block routed internet traffic via PrivacyChecker local VPN rule." else null,
                        settingsActionType = if (isNetwork) SettingsActionType.VPN_SETTINGS else SettingsActionType.APP_DETAILS
                    )
                }
            }
        }

        // Eligible special-access components declared in manifest (Accessibility, Notification Listener, Device Admin)
        pkg.services.orEmpty().forEach { svc ->
            when (svc.permission) {
                Manifest.permission.BIND_ACCESSIBILITY_SERVICE -> {
                    val active = pkg.packageName in enabledAccessibilityPackages
                    findings += CapabilityFinding(
                        id = "acc-${svc.name}",
                        category = PermissionCategory.SPECIAL_ACCESS_AND_ROLES,
                        name = "Accessibility Service (${svc.name.substringAfterLast('.')})",
                        grantState = if (active) GrantState.ACTIVE_PRIVILEGE else GrantState.ELIGIBLE_NOT_ACTIVE,
                        evidenceSource = EvidenceSource.OS_REPORTED,
                        observedAtEpochMs = now,
                        appVersionName = versionName,
                        appVersionCode = versionCode,
                        plainLanguageExplanation = if (active) {
                            "Active Accessibility privilege enabled by user."
                        } else {
                            "App declares an eligible AccessibilityService component, currently NOT active."
                        },
                        actionHint = "Review in Android Accessibility Settings.",
                        settingsActionType = SettingsActionType.ACCESSIBILITY_SETTINGS
                    )
                }
                Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE -> {
                    findings += CapabilityFinding(
                        id = "nls-${svc.name}",
                        category = PermissionCategory.SPECIAL_ACCESS_AND_ROLES,
                        name = "Notification Listener (${svc.name.substringAfterLast('.')})",
                        grantState = if (pkg.packageName == context.packageName) GrantState.ELIGIBLE_NOT_ACTIVE else GrantState.STATUS_UNAVAILABLE,
                        evidenceSource = EvidenceSource.OS_REPORTED,
                        observedAtEpochMs = now,
                        appVersionName = versionName,
                        appVersionCode = versionCode,
                        plainLanguageExplanation = "Eligible NotificationListenerService declared. Active status for other apps is unavailable via public SDK; verify in Notification Access settings.",
                        settingsActionType = SettingsActionType.NOTIFICATION_LISTENER_SETTINGS
                    )
                }
                Manifest.permission.BIND_VPN_SERVICE -> {
                    findings += CapabilityFinding(
                        id = "vpn-${svc.name}",
                        category = PermissionCategory.SPECIAL_ACCESS_AND_ROLES,
                        name = "VPN Service (${svc.name.substringAfterLast('.')})",
                        grantState = GrantState.ELIGIBLE_NOT_ACTIVE,
                        evidenceSource = EvidenceSource.OS_REPORTED,
                        observedAtEpochMs = now,
                        appVersionName = versionName,
                        appVersionCode = versionCode,
                        plainLanguageExplanation = "App declares a VpnService component. Only one active VPN can run per user profile; verify in Android VPN settings.",
                        settingsActionType = SettingsActionType.VPN_SETTINGS
                    )
                }
            }
        }

        pkg.receivers.orEmpty().forEach { rcv ->
            if (rcv.permission == Manifest.permission.BIND_DEVICE_ADMIN) {
                val active = pkg.packageName in activeDeviceAdminPackages
                findings += CapabilityFinding(
                    id = "admin-${rcv.name}",
                    category = PermissionCategory.SPECIAL_ACCESS_AND_ROLES,
                    name = "Device Admin (${rcv.name.substringAfterLast('.')})",
                    grantState = if (active) GrantState.ACTIVE_PRIVILEGE else GrantState.ELIGIBLE_NOT_ACTIVE,
                    evidenceSource = EvidenceSource.OS_REPORTED,
                    observedAtEpochMs = now,
                    appVersionName = versionName,
                    appVersionCode = versionCode,
                    plainLanguageExplanation = if (active) "Active Device Administrator." else "Eligible Device Admin receiver declared, currently inactive.",
                    settingsActionType = SettingsActionType.DEVICE_ADMIN_SETTINGS
                )
            }
        }

        heldDefaultRoles.forEach { roleName ->
            findings += CapabilityFinding(
                id = "role-$roleName",
                category = PermissionCategory.SPECIAL_ACCESS_AND_ROLES,
                name = "Default Role: $roleName",
                grantState = GrantState.ACTIVE_PRIVILEGE,
                evidenceSource = EvidenceSource.OS_REPORTED,
                observedAtEpochMs = now,
                appVersionName = versionName,
                appVersionCode = versionCode,
                plainLanguageExplanation = "Resolved via Android Intent default handler as the active $roleName.",
                actionHint = "Review or change in Android Default Apps settings.",
                settingsActionType = SettingsActionType.DEFAULT_APPS_SETTINGS
            )
        }

        // Delegated access, identifiers, cross-app boundaries, server-side disclosures (always surfaced transparently)
        findings += CapabilityFinding(
            id = "delegated-uri-${pkg.packageName}",
            category = PermissionCategory.USER_SELECTED_OR_DELEGATED,
            name = "Photo Picker / Shared Files / URI Grants",
            grantState = GrantState.UNKNOWN,
            evidenceSource = EvidenceSource.UNKNOWN,
            observedAtEpochMs = now,
            appVersionName = versionName,
            appVersionCode = versionCode,
            plainLanguageExplanation = "An app with storage permissions denied can still read individual files chosen via Android's Photo Picker or SAF. Other apps' individual URI grants cannot be inspected via public SDK.",
            settingsActionType = SettingsActionType.APP_DETAILS
        )

        findings += CapabilityFinding(
            id = "identifiers-${pkg.packageName}",
            category = PermissionCategory.IDENTIFIERS_AND_SIGNALS,
            name = "App-scoped ANDROID_ID, Device Characteristics & In-App Events",
            grantState = GrantState.UNKNOWN,
            evidenceSource = EvidenceSource.INFERRED,
            observedAtEpochMs = now,
            appVersionName = versionName,
            appVersionCode = versionCode,
            plainLanguageExplanation = "Since Android 8, Settings.Secure.ANDROID_ID is scoped per app signing key and user profile. In-app behavior, account data, and device signals are collected inside the app sandbox; only routed network destinations can be observed by a local VPN.",
            settingsActionType = SettingsActionType.PRIVACY_DASHBOARD
        )

        findings += CapabilityFinding(
            id = "boundaries-${pkg.packageName}",
            category = PermissionCategory.CROSS_APP_AND_OS_BOUNDARIES,
            name = "Loopback (127.0.0.1), IPC, Delegated Traffic & Other Profiles",
            grantState = GrantState.STATUS_UNAVAILABLE,
            evidenceSource = EvidenceSource.INFERRED,
            observedAtEpochMs = now,
            appVersionName = versionName,
            appVersionCode = versionCode,
            plainLanguageExplanation = "A local VpnService does NOT inspect loopback/localhost sockets (e.g., web-to-app localhost bridges), Binder IPC, traffic delegated to browsers/system services, other user profiles, or privileged system daemons.",
            settingsActionType = SettingsActionType.NONE
        )

        findings += CapabilityFinding(
            id = "server-side-${pkg.packageName}",
            category = PermissionCategory.SERVER_SIDE_USE,
            name = "Server-side Processing & Account Disclosures",
            grantState = GrantState.UNKNOWN,
            evidenceSource = EvidenceSource.DEVELOPER_DISCLOSURE,
            observedAtEpochMs = now,
            appVersionName = versionName,
            appVersionCode = versionCode,
            plainLanguageExplanation = "Server-side retention, ranking, and cross-service linking cannot be verified from on-device traffic metadata. Consult the developer's Play Data Safety / privacy policy or official account export controls.",
            settingsActionType = SettingsActionType.ACCOUNT_PRIVACY_DISCLOSURE
        )

        return findings.distinctBy { it.id }
    }

    private fun buildSpecialAccessFinding(
        idx: Int,
        pkg: PackageInfo,
        perm: String,
        granted: Boolean,
        now: Long,
        versionName: String,
        versionCode: Long
    ): CapabilityFinding {
        val (action, label) = when (perm) {
            Manifest.permission.SYSTEM_ALERT_WINDOW -> SettingsActionType.OVERLAY_SETTINGS to "Display over other apps (Overlay)"
            Manifest.permission.PACKAGE_USAGE_STATS -> SettingsActionType.USAGE_ACCESS_SETTINGS to "Usage Access (PACKAGE_USAGE_STATS)"
            "android.permission.MANAGE_EXTERNAL_STORAGE" -> SettingsActionType.ALL_FILES_SETTINGS to "All Files Access (MANAGE_EXTERNAL_STORAGE)"
            Manifest.permission.REQUEST_INSTALL_PACKAGES -> SettingsActionType.APP_DETAILS to "Install unknown apps (REQUEST_INSTALL_PACKAGES)"
            Manifest.permission.WRITE_SETTINGS -> SettingsActionType.APP_DETAILS to "Modify system settings (WRITE_SETTINGS)"
            "android.permission.SCHEDULE_EXACT_ALARM" -> SettingsActionType.APP_DETAILS to "Alarms & reminders (SCHEDULE_EXACT_ALARM)"
            else -> SettingsActionType.APP_DETAILS to perm
        }
        val state = when {
            pkg.packageName == context.packageName && perm == Manifest.permission.SYSTEM_ALERT_WINDOW ->
                if (Settings.canDrawOverlays(context)) GrantState.ACTIVE_PRIVILEGE else GrantState.ELIGIBLE_NOT_ACTIVE
            pkg.packageName == context.packageName && perm == Manifest.permission.PACKAGE_USAGE_STATS ->
                checkSelfAppOp(AppOpsManager.OPSTR_GET_USAGE_STATS)
            pkg.packageName == context.packageName && perm == Manifest.permission.WRITE_SETTINGS ->
                if (Settings.System.canWrite(context)) GrantState.ACTIVE_PRIVILEGE else GrantState.ELIGIBLE_NOT_ACTIVE
            granted -> GrantState.GRANTED
            else -> GrantState.STATUS_UNAVAILABLE
        }
        return CapabilityFinding(
            id = "spec-$idx-$perm",
            category = PermissionCategory.SPECIAL_ACCESS_AND_ROLES,
            name = label,
            grantState = state,
            evidenceSource = if (state == GrantState.STATUS_UNAVAILABLE) EvidenceSource.UNKNOWN else EvidenceSource.OS_REPORTED,
            observedAtEpochMs = now,
            appVersionName = versionName,
            appVersionCode = versionCode,
            plainLanguageExplanation = "Special access state for other apps may be restricted by Android public APIs; open Android's special-access screen to verify.",
            settingsActionType = action
        )
    }

    private fun resolveDefaultRoleHolders(pm: PackageManager): Map<String, List<String>> {
        val roleIntents = listOf(
            "Default Browser" to Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).addCategory(Intent.CATEGORY_BROWSABLE),
            "Default Launcher (Home)" to Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME),
            "Default Dialer" to Intent(Intent.ACTION_DIAL),
            "Default SMS" to Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:")),
            "Default Assistant" to Intent(Intent.ACTION_ASSIST)
        )
        val result = mutableMapOf<String, MutableList<String>>()
        for ((roleName, intent) in roleIntents) {
            val resolved = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.resolveActivity(intent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()))
                } else {
                    @Suppress("DEPRECATION")
                    pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
                }
            }.getOrNull()
            val pkg = resolved?.activityInfo?.packageName
            if (!pkg.isNullOrBlank() && pkg != "android" && pkg != "com.android.internal.app") {
                result.getOrPut(pkg) { mutableListOf() }.add(roleName)
            }
        }
        return result
    }

    private fun checkSelfAppOp(opStr: String): GrantState {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return GrantState.STATUS_UNAVAILABLE
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(opStr, Process.myUid(), context.packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(opStr, Process.myUid(), context.packageName)
        }
        return if (mode == AppOpsManager.MODE_ALLOWED) GrantState.ACTIVE_PRIVILEGE else GrantState.ELIGIBLE_NOT_ACTIVE
    }

    private fun readEnabledAccessibilityPackages(): Set<String> {
        return runCatching {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                ?.mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
                ?.toSet()
                .orEmpty()
        }.getOrDefault(emptySet())
    }

    private fun readActiveDeviceAdmins(): Set<String> {
        return runCatching {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            dpm?.activeAdmins?.map { it.packageName }?.toSet().orEmpty()
        }.getOrDefault(emptySet())
    }

    private fun readInstallerPackage(pm: PackageManager, packageName: String): String? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        }.getOrNull()
    }

    private fun extractSigningIdentity(pkg: PackageInfo): SigningIdentity {
        val signingInfo = pkg.signingInfo ?: return SigningIdentity(
            sha256Digests = emptyList(),
            hasSigningLineageHistory = false,
            verificationStatus = SignatureVerificationStatus.VERIFICATION_UNAVAILABLE
        )
        val certs = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory
        }.orEmpty()
        val digests = certs.map { cert ->
            MessageDigest.getInstance("SHA-256").digest(cert.toByteArray()).joinToString("") { "%02x".format(it) }
        }
        return SigningIdentity(
            sha256Digests = digests,
            hasSigningLineageHistory = !signingInfo.hasMultipleSigners() && certs.size > 1,
            verificationStatus = if (digests.isNotEmpty()) {
                SignatureVerificationStatus.VERIFIED_INSTALLED_CERTS
            } else {
                SignatureVerificationStatus.VERIFICATION_UNAVAILABLE
            }
        )
    }

    private fun buildDisagreements(
        capabilities: List<CapabilityFinding>,
        trackerMatches: List<TrackerSignatureMatch>,
        imported: Boolean = false
    ): List<SourceDisagreement> {
        val disagreements = mutableListOf<SourceDisagreement>()
        val internetDeclaredOrGranted = capabilities.any {
            it.name == Manifest.permission.INTERNET &&
                (if (imported) it.grantState == GrantState.DECLARED_NOT_GRANTED else it.grantState == GrantState.GRANTED)
        }
        if (trackerMatches.isNotEmpty() && !internetDeclaredOrGranted) {
            disagreements += SourceDisagreement(
                topic = if (imported) "Tracker SDK code present without INTERNET declaration" else "Tracker SDK code present without INTERNET grant",
                sourceA = EvidenceSource.CODE_MATCH,
                claimA = "Found ${trackerMatches.size} tracker SDK signature(s) in DEX.",
                sourceB = if (imported) EvidenceSource.CODE_MATCH else EvidenceSource.OS_REPORTED,
                claimB = if (imported) "INTERNET permission is not declared in manifest." else "INTERNET permission is not granted.",
                reason = "Code presence in APK does not prove runtime execution or network transmission."
            )
        }
        return disagreements
    }

    companion object {
        const val MIUI_SECURITY_PACKAGE = "com.lbe.security.miui"
        const val PERM_GET_INSTALLED_APPS = "com.android.permission.GET_INSTALLED_APPS"

        fun evaluateVisibilityDiagnostics(
            totalVisiblePackages: Int,
            nonSystemVisiblePackages: Int,
            broadVisibilityDeclared: Boolean,
            miuiSecurityPresent: Boolean,
            getInstalledAppsPermDeclared: Boolean,
            getInstalledAppsPermDefinedByOs: Boolean,
            getInstalledAppsPermGranted: Boolean
        ): PackageVisibilityDiagnostics {
            val miuiActive = miuiSecurityPresent || getInstalledAppsPermDefinedByOs
            val restrictedByMiui = broadVisibilityDeclared && miuiActive && !getInstalledAppsPermGranted
            val suspiciouslyEmptyOnMiui = broadVisibilityDeclared && miuiSecurityPresent && nonSystemVisiblePackages <= 1
            val likelyRestricted = restrictedByMiui || suspiciouslyEmptyOnMiui

            val guidance = when {
                restrictedByMiui ->
                    "Xiaomi MIUI/HyperOS Security ($MIUI_SECURITY_PACKAGE) restricts installed app inventory unless '$PERM_GET_INSTALLED_APPS' is granted. Request the permission or enable 'Get installed apps' in App Info -> Permissions / Other permissions, or use Import APK / Split APKs."
                suspiciouslyEmptyOnMiui ->
                    "MIUI Security ($MIUI_SECURITY_PACKAGE) is active and only $nonSystemVisiblePackages non-system app(s) are visible. Verify 'Get installed apps' under App Info -> Other permissions, or use Import APK / Split APKs."
                else -> null
            }

            return PackageVisibilityDiagnostics(
                totalVisiblePackages = totalVisiblePackages,
                nonSystemVisiblePackages = nonSystemVisiblePackages,
                miuiSecurityPresent = miuiSecurityPresent,
                getInstalledAppsPermDeclared = getInstalledAppsPermDeclared,
                getInstalledAppsPermDefinedByOs = getInstalledAppsPermDefinedByOs,
                getInstalledAppsPermGranted = getInstalledAppsPermGranted,
                likelyRestrictedByMiui = likelyRestricted,
                guidanceMessage = guidance
            )
        }

        private val SPECIAL_ACCESS_PERMS = setOf(
            Manifest.permission.SYSTEM_ALERT_WINDOW,
            Manifest.permission.PACKAGE_USAGE_STATS,
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            Manifest.permission.REQUEST_INSTALL_PACKAGES,
            Manifest.permission.WRITE_SETTINGS,
            "android.permission.SCHEDULE_EXACT_ALARM"
        )
    }
}
