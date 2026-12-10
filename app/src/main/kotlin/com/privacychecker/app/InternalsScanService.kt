package com.privacychecker.app

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.Process
import android.os.ResultReceiver
import com.privacychecker.core.inspector.AppInternalsScanner
import com.privacychecker.core.inspector.NamedApkFile
import com.privacychecker.core.inspector.PackageInventoryScanner
import com.privacychecker.core.model.AppInternalsReport
import com.privacychecker.core.model.SignatureVerificationStatus
import com.privacychecker.core.model.SigningIdentity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import java.io.File
import java.security.MessageDigest

/**
 * Isolated analyzer worker running in `:analyzer` process so heavy DEX/model scans
 * cannot contend with the main UI or the `PrivacyVpnService` packet-forwarding dataplane.
 */
class InternalsScanService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val json = Json { ignoreUnknownKeys = true }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val packageName = intent?.getStringExtra(EXTRA_PACKAGE_NAME)
        val resultReceiver = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent?.getParcelableExtra(EXTRA_RESULT_RECEIVER, ResultReceiver::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(EXTRA_RESULT_RECEIVER)
        }
        val importedPaths = intent?.getStringArrayListExtra(EXTRA_IMPORTED_APK_PATHS)
        val importedNames = intent?.getStringArrayListExtra(EXTRA_IMPORTED_APK_NAMES)
        val outputPath = intent?.getStringExtra(EXTRA_OUTPUT_PATH)

        if (packageName.isNullOrBlank() || outputPath.isNullOrBlank()) {
            resultReceiver?.send(RESULT_ERROR, Bundle().apply { putString(EXTRA_ERROR, "Missing scan parameters.") })
            stopSelf(startId)
            return START_NOT_STICKY
        }

        scope.launch {
            Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND)
            try {
                val report = if (!importedPaths.isNullOrEmpty()) {
                    val entries = importedPaths.mapIndexed { idx, p ->
                        NamedApkFile(File(p), importedNames?.getOrNull(idx) ?: File(p).name)
                    }
                    AppInternalsScanner.inspectInstalledOrImportedApks(
                        apkEntries = entries,
                        packageNameHint = packageName,
                        appLabelHint = packageName,
                        versionNameHint = "imported",
                        versionCodeHint = 0L,
                        profileScope = "User ${Process.myUserHandle().hashCode()}"
                    )
                } else {
                    scanInstalledPackage(packageName)
                }
                val outFile = File(outputPath)
                outFile.parentFile?.mkdirs()
                outFile.writeText(json.encodeToString(AppInternalsReport.serializer(), report))
                resultReceiver?.send(RESULT_OK, Bundle().apply { putString(EXTRA_OUTPUT_PATH, outputPath) })
            } catch (t: Throwable) {
                resultReceiver?.send(
                    RESULT_ERROR,
                    Bundle().apply { putString(EXTRA_ERROR, t.message ?: "Analyzer worker failed.") }
                )
            } finally {
                stopSelf(startId)
            }
        }
        return START_NOT_STICKY
    }

    private suspend fun scanInstalledPackage(packageName: String): AppInternalsReport {
        val pm = applicationContext.packageManager
        val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(
                packageName,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())
            )
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        }
        val appInfo = pkgInfo.applicationInfo
            ?: throw IllegalStateException("ApplicationInfo unavailable for $packageName")
        val namedApks = InternalsRefreshJobService.collectReadablePackageApks(appInfo)
        val missingSplits = (appInfo.splitNames?.toList().orEmpty()).filter { splitName ->
            namedApks.none { it.displayName == splitName }
        }
        val digests = pkgInfo.signingInfo?.apkContentsSigners?.map { sig ->
            MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }?.distinct().orEmpty()
        return AppInternalsScanner.inspectInstalledOrImportedApks(
            apkEntries = namedApks,
            packageNameHint = packageName,
            appLabelHint = appInfo.loadLabel(pm).toString(),
            versionNameHint = pkgInfo.versionName ?: "unknown",
            versionCodeHint = pkgInfo.longVersionCode,
            profileScope = "User ${Process.myUserHandle().hashCode()}",
            installedSigningIdentity = SigningIdentity(
                sha256Digests = digests,
                hasSigningLineageHistory = pkgInfo.signingInfo?.hasPastSigningCertificates() == true,
                verificationStatus = if (digests.isNotEmpty()) {
                    SignatureVerificationStatus.VERIFIED_INSTALLED_CERTS
                } else {
                    SignatureVerificationStatus.VERIFICATION_UNAVAILABLE
                }
            ),
            missingSplitNames = missingSplits
        )
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        const val EXTRA_PACKAGE_NAME = "package_name"
        const val EXTRA_RESULT_RECEIVER = "result_receiver"
        const val EXTRA_IMPORTED_APK_PATHS = "imported_apk_paths"
        const val EXTRA_IMPORTED_APK_NAMES = "imported_apk_names"
        const val EXTRA_OUTPUT_PATH = "output_path"
        const val EXTRA_ERROR = "error"
        const val RESULT_OK = 1
        const val RESULT_ERROR = 2

        fun startInstalledScan(
            context: Context,
            packageName: String,
            outputPath: String,
            receiver: ResultReceiver
        ) {
            val intent = Intent(context, InternalsScanService::class.java).apply {
                putExtra(EXTRA_PACKAGE_NAME, packageName)
                putExtra(EXTRA_OUTPUT_PATH, outputPath)
                putExtra(EXTRA_RESULT_RECEIVER, receiver)
            }
            context.startService(intent)
        }
    }
}
