package com.privacychecker.core.inspector

import android.Manifest
import com.privacychecker.core.model.*

/**
 * Turns app inventory capabilities, observed network destinations, and static SDK matches
 * into actionable "Reduce access" cards with explicit Why / What changes / What may break / Undo.
 */
object ReduceAccessPlanner {

    fun buildActions(
        app: AppInventoryRecord,
        observedFlows: List<FlowObservation>
    ): List<ReduceAccessAction> {
        val actions = mutableListOf<ReduceAccessAction>()

        // 1. Granted runtime permissions (Contacts, Location, Camera, Mic, Media, etc.)
        val grantedRuntime = app.capabilities.filter {
            it.category == PermissionCategory.RUNTIME &&
                (it.grantState == GrantState.GRANTED ||
                    it.grantState == GrantState.GRANTED_FOREGROUND_ONLY ||
                    it.grantState == GrantState.GRANTED_APPROXIMATE ||
                    it.grantState == GrantState.GRANTED_SELECTED_MEDIA)
        }
        grantedRuntime.take(6).forEach { cap ->
            val shortName = cap.name.substringAfterLast('.')
            actions += ReduceAccessAction(
                id = "reduce-rt-${cap.name}",
                findingType = ReduceAccessFindingType.RUNTIME_PERMISSION,
                title = "Revoke or narrow $shortName",
                whyOffered = "Android reports $shortName is currently ${cap.grantState.displayLabel} for ${app.appLabel}.",
                whatWillChange = "Opens Android App Details so you can deny $shortName or restrict it to 'While using' / 'Ask every time'.",
                whatMayAffect = "Features in ${app.appLabel} that directly depend on $shortName may prompt again or stop working.",
                howToUndo = "Re-open Android App Details -> Permissions and restore $shortName.",
                actionLabel = "Open App Settings",
                settingsActionType = SettingsActionType.APP_DETAILS,
                targetPackage = app.packageName,
                evidenceOrigin = EvidenceOrigin.SYSTEM_REPORTED
            )
        }

        // 2. Special access & roles
        val specialCaps = app.capabilities.filter {
            it.category == PermissionCategory.SPECIAL_ACCESS_AND_ROLES &&
                (it.grantState == GrantState.ACTIVE_PRIVILEGE ||
                    it.grantState == GrantState.GRANTED ||
                    it.grantState == GrantState.STATUS_UNAVAILABLE)
        }
        specialCaps.take(4).forEach { cap ->
            actions += ReduceAccessAction(
                id = "reduce-spec-${cap.id}",
                findingType = ReduceAccessFindingType.SPECIAL_ACCESS,
                title = "Review ${cap.name}",
                whyOffered = if (cap.grantState == GrantState.ACTIVE_PRIVILEGE || cap.grantState == GrantState.GRANTED) {
                    "Android reports ${cap.name} is active or granted."
                } else {
                    "${app.appLabel} declares ${cap.name}, and public SDK cannot verify its toggle state for another app."
                },
                whatWillChange = "Opens the specific Android special-access screen (with App Details fallback) to inspect or disable the privilege.",
                whatMayAffect = "Background overlays, notification listeners, or system-level integrations for ${app.appLabel} will stop if disabled.",
                howToUndo = "Return to the same Android special-access screen and re-enable ${cap.name}.",
                actionLabel = "Open System Screen",
                settingsActionType = cap.settingsActionType.takeIf { it != SettingsActionType.NONE }
                    ?: SettingsActionType.APP_DETAILS,
                targetPackage = app.packageName,
                evidenceOrigin = EvidenceOrigin.SYSTEM_REPORTED
            )
        }

        // 3. Reliably identified observed destinations
        val candidateHosts = observedFlows
            .filter { !it.hostname.isNullOrBlank() && it.hostnameEvidence != HostnameEvidenceType.NONE }
            .distinctBy { it.hostname!!.lowercase() }
        candidateHosts.take(4).forEach { flow ->
            val host = flow.hostname!!
            actions += ReduceAccessAction(
                id = "reduce-dest-$host",
                findingType = ReduceAccessFindingType.OBSERVED_DESTINATION,
                title = "Trial block $host (10m)",
                whyOffered = "Observed connection to $host (${flow.hostnameEvidence.displayLabel}) attributed to ${app.appLabel} (${flow.attributionStatus.displayLabel}).",
                whatWillChange = "Creates a temporary 10-minute app-specific host block for $host while PrivacyChecker's local VPN is active.",
                whatMayAffect = "Core features and analytics often share first-party or CDN hostnames; blocking $host may break app features.",
                howToUndo = "Tap Undo or Keep/Delete in Rules or Guided Check, or wait 10 minutes for automatic expiry.",
                actionLabel = "Start 10m Host Trial",
                targetPackage = app.packageName,
                targetValue = host,
                ruleTargetType = RuleTargetType.EXACT_HOST,
                evidenceOrigin = EvidenceOrigin.FIREWALL_OBSERVED
            )
        }

        // 4. Preventive app-wide network block (offered even if no misuse or traffic observed)
        val hasInternet = app.capabilities.any {
            it.name == Manifest.permission.INTERNET && it.grantState == GrantState.GRANTED
        }
        actions += ReduceAccessAction(
            id = "reduce-offline-${app.packageName}",
            findingType = ReduceAccessFindingType.APP_NETWORK_BLOCK,
            title = "Cut routed network access (10m trial)",
            whyOffered = if (observedFlows.isEmpty()) {
                "No misuse observed in this window; offered as a preventive reduction to cut available routed network access (${if (hasInternet) "INTERNET granted" else "check network access"})."
            } else {
                "${app.appLabel} generated ${observedFlows.size} observed routed flow(s); an app-wide rule blocks all attributed TCP/UDP traffic."
            },
            whatWillChange = "Applies a temporary 10-minute APP_OFFLINE rule blocking routed IPv4/IPv6 traffic attributed to ${app.appLabel}. Excludes loopback (127.0.0.1) and unattributed/unknown-owner sockets.",
            whatMayAffect = "All online features, logins, and media loading in ${app.appLabel} will stop until undone or expired.",
            howToUndo = "Tap Undo, disable the rule, stop the VPN, or wait 10 minutes for automatic expiry.",
            actionLabel = "Start 10m Offline Trial",
            targetPackage = app.packageName,
            targetValue = app.packageName,
            ruleTargetType = RuleTargetType.APP_OFFLINE,
            isPreventiveReduction = observedFlows.isEmpty(),
            evidenceOrigin = if (observedFlows.isEmpty()) EvidenceOrigin.INFERRED else EvidenceOrigin.FIREWALL_OBSERVED
        )

        // 5. SDK signatures / identifiers / server-side signals (no independently enforceable field control)
        if (app.trackerMatches.isNotEmpty()) {
            val names = app.trackerMatches.joinToString { it.trackerName }
            actions += ReduceAccessAction(
                id = "reduce-sdk-${app.packageName}",
                findingType = ReduceAccessFindingType.SDK_OR_DEVICE_SIGNAL,
                title = "Review SDK code & app/account controls",
                whyOffered = "Static DEX scan matched $names. Code presence does not prove runtime transmission or identify payload fields.",
                whatWillChange = "Opens Android Privacy Dashboard or App Details (no automated account changes; Android cannot strip individual SDK fields).",
                whatMayAffect = "Does not remove previously collected server-side data; pair with a broader destination or offline network rule if you want to block future routed calls.",
                howToUndo = "Re-enable any app/account setting or undo any network rule you choose to pair.",
                actionLabel = "Open Privacy Dashboard",
                settingsActionType = SettingsActionType.PRIVACY_DASHBOARD,
                targetPackage = app.packageName,
                evidenceOrigin = EvidenceOrigin.INFERRED
            )
        }

        return actions
    }
}
