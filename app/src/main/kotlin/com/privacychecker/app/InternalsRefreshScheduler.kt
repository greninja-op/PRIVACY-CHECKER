package com.privacychecker.app

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.privacychecker.core.database.PrivacyAuditorDatabase
import com.privacychecker.core.database.PrivacyAuditorRepository
import com.privacychecker.core.inspector.AppInternalsScanner
import com.privacychecker.core.inspector.NamedApkFile
import com.privacychecker.core.inspector.PackageInventoryScanner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.File

/**
 * Opt-in charging + device-idle scheduler that refreshes App Internals reports
 * only for newly installed or updated visible packages. Never polls persistently.
 */
object InternalsRefreshScheduler {
    private const val JOB_ID = 4401

    fun setOptInRefreshEnabled(context: Context, enabled: Boolean) {
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
        if (!enabled) {
            scheduler.cancel(JOB_ID)
            return
        }
        val info = JobInfo.Builder(
            JOB_ID,
            ComponentName(context, InternalsRefreshJobService::class.java)
        )
            .setRequiresCharging(true)
            .setRequiresDeviceIdle(true)
            .setPersisted(false)
            .setPeriodic(24L * 60L * 60L * 1000L)
            .build()
        scheduler.schedule(info)
    }
}

class InternalsRefreshJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartJob(params: JobParameters?): Boolean {
        scope.launch {
            try {
                val repo = PrivacyAuditorRepository(PrivacyAuditorDatabase.getInstance(applicationContext))
                val pm = applicationContext.packageManager
                val packages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstalledPackages(0)
                }
                var scannedCount = 0
                for (pkgInfo in packages) {
                    if (scannedCount >= 5) break
                    val appInfo = pkgInfo.applicationInfo ?: continue
                    if ((appInfo.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) continue
                    val versionCode = pkgInfo.longVersionCode
                    val existing = repo.getAppInternalsReports(pkgInfo.packageName)
                    if (existing.any { it.versionCode == versionCode }) continue

                    val namedApks = collectReadablePackageApks(appInfo)
                    val report = AppInternalsScanner.inspectInstalledOrImportedApks(
                        apkEntries = namedApks,
                        packageNameHint = pkgInfo.packageName,
                        appLabelHint = appInfo.loadLabel(pm).toString(),
                        versionNameHint = pkgInfo.versionName ?: "unknown",
                        versionCodeHint = versionCode,
                        profileScope = "User ${android.os.Process.myUserHandle().hashCode()}"
                    )
                    repo.saveAppInternalsReport(report)
                    scannedCount++
                }
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        scope.cancel()
        return true
    }

    companion object {
        fun collectReadablePackageApks(appInfo: android.content.pm.ApplicationInfo): List<NamedApkFile> {
            val files = ArrayList<NamedApkFile>()
            appInfo.sourceDir?.let { path ->
                val f = File(path)
                if (f.exists() && f.canRead()) files += NamedApkFile(f, "base.apk")
            }
            appInfo.splitSourceDirs?.forEachIndexed { idx, splitPath ->
                val f = File(splitPath)
                if (f.exists() && f.canRead()) {
                    files += NamedApkFile(f, appInfo.splitNames?.getOrNull(idx) ?: f.name)
                }
            }
            return files
        }
    }
}
