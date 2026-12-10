package com.privacychecker.app

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import com.privacychecker.core.model.SettingsActionType

object SettingsNavigator {

    fun openSettings(context: Context, actionType: SettingsActionType, targetPackage: String?): Boolean {
        val candidates = buildCandidateIntents(actionType, targetPackage)
        for (intent in candidates) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val resolved = intent.resolveActivity(context.packageManager)
            if (resolved != null) {
                return runCatching {
                    context.startActivity(intent)
                    true
                }.getOrDefault(false)
            }
        }
        return false
    }

    private fun buildCandidateIntents(actionType: SettingsActionType, pkg: String?): List<Intent> {
        val appDetails = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            if (!pkg.isNullOrBlank()) {
                data = Uri.fromParts("package", pkg, null)
            }
        }
        val fallbackSettings = Intent(Settings.ACTION_SETTINGS)

        return when (actionType) {
            SettingsActionType.APP_DETAILS -> listOf(appDetails, fallbackSettings)
            SettingsActionType.PRIVACY_DASHBOARD -> listOf(
                Intent("android.settings.PRIVACY_SETTINGS"),
                Intent(Settings.ACTION_PRIVACY_SETTINGS),
                Intent(Settings.ACTION_SECURITY_SETTINGS),
                fallbackSettings
            )
            SettingsActionType.ACCESSIBILITY_SETTINGS -> listOf(
                Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS),
                appDetails,
                fallbackSettings
            )
            SettingsActionType.NOTIFICATION_LISTENER_SETTINGS -> listOf(
                Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS),
                appDetails,
                fallbackSettings
            )
            SettingsActionType.USAGE_ACCESS_SETTINGS -> listOf(
                Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS),
                appDetails,
                fallbackSettings
            )
            SettingsActionType.OVERLAY_SETTINGS -> listOf(
                Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION).apply {
                    if (!pkg.isNullOrBlank()) data = Uri.fromParts("package", pkg, null)
                },
                Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION),
                appDetails,
                fallbackSettings
            )
            SettingsActionType.ALL_FILES_SETTINGS -> buildList {
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
                    add(
                        Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION).apply {
                            if (!pkg.isNullOrBlank()) data = Uri.fromParts("package", pkg, null)
                        }
                    )
                    add(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
                }
                add(appDetails)
                add(fallbackSettings)
            }
            SettingsActionType.VPN_SETTINGS -> listOf(
                Intent(Settings.ACTION_VPN_SETTINGS),
                Intent(Settings.ACTION_WIRELESS_SETTINGS),
                fallbackSettings
            )
            SettingsActionType.DEFAULT_APPS_SETTINGS -> listOf(
                Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS),
                appDetails,
                fallbackSettings
            )
            SettingsActionType.DEVICE_ADMIN_SETTINGS -> listOf(
                Intent(Settings.ACTION_SECURITY_SETTINGS),
                appDetails,
                fallbackSettings
            )
            SettingsActionType.ACCOUNT_PRIVACY_DISCLOSURE -> listOf(
                Intent(Settings.ACTION_PRIVACY_SETTINGS),
                appDetails,
                fallbackSettings
            )
            SettingsActionType.NONE -> emptyList()
        }
    }
}
