package com.privacychecker.core.inspector

import org.junit.Assert.*
import org.junit.Test

class PackageVisibilityDiagnosticsTest {

    @Test
    fun `flags miui restriction when com lbe security miui present and GET_INSTALLED_APPS denied`() {
        val diag = PackageInventoryScanner.evaluateVisibilityDiagnostics(
            totalVisiblePackages = 40,
            nonSystemVisiblePackages = 1,
            broadVisibilityDeclared = true,
            miuiSecurityPresent = true,
            getInstalledAppsPermDeclared = true,
            getInstalledAppsPermDefinedByOs = true,
            getInstalledAppsPermGranted = false
        )
        assertTrue(diag.likelyRestrictedByMiui)
        assertNotNull(diag.guidanceMessage)
        assertTrue(diag.guidanceMessage!!.contains(PackageInventoryScanner.MIUI_SECURITY_PACKAGE))
        assertTrue(diag.guidanceMessage!!.contains(PackageInventoryScanner.PERM_GET_INSTALLED_APPS))
    }

    @Test
    fun `clears restriction when GET_INSTALLED_APPS is granted and user apps visible`() {
        val diag = PackageInventoryScanner.evaluateVisibilityDiagnostics(
            totalVisiblePackages = 180,
            nonSystemVisiblePackages = 32,
            broadVisibilityDeclared = true,
            miuiSecurityPresent = true,
            getInstalledAppsPermDeclared = true,
            getInstalledAppsPermDefinedByOs = true,
            getInstalledAppsPermGranted = true
        )
        assertFalse(diag.likelyRestrictedByMiui)
        assertNull(diag.guidanceMessage)
    }

    @Test
    fun `does not flag miui warning on playLimited flavor`() {
        val diag = PackageInventoryScanner.evaluateVisibilityDiagnostics(
            totalVisiblePackages = 12,
            nonSystemVisiblePackages = 3,
            broadVisibilityDeclared = false,
            miuiSecurityPresent = true,
            getInstalledAppsPermDeclared = false,
            getInstalledAppsPermDefinedByOs = true,
            getInstalledAppsPermGranted = false
        )
        assertFalse(diag.likelyRestrictedByMiui)
        assertNull(diag.guidanceMessage)
    }
}
