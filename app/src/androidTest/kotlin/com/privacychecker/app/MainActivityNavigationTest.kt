package com.privacychecker.app

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MainActivityNavigationTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun bottomNavigation_switchesAcrossAppsActivityRulesAndSettings() {
        // Initial route: Apps
        composeRule.onNodeWithText("App Privacy Inventory").assertIsDisplayed()
        composeRule.onNodeWithText("Import APK").assertIsDisplayed()

        // Navigate to Activity
        composeRule.onNodeWithText("Activity").performClick()
        composeRule.onNodeWithText("Network Activity & Guided Test").assertIsDisplayed()
        composeRule.onNodeWithText("Blind-Spot & Scope Reminders").assertIsDisplayed()

        // Navigate to Rules
        composeRule.onNodeWithText("Rules").performClick()
        composeRule.onNodeWithText("Firewall Rules").assertIsDisplayed()
        composeRule.onNodeWithText("Add Explicit Rule").assertIsDisplayed()

        // Navigate to Settings
        composeRule.onNodeWithText("Settings").performClick()
        composeRule.onNodeWithText("Settings, Retention & Safe Export").assertIsDisplayed()
        composeRule.onNodeWithText("Export Audit Report (SAF Picker)").assertIsDisplayed()

        // Navigate back to Apps
        composeRule.onNodeWithText("Apps").performClick()
        composeRule.onNodeWithText("App Privacy Inventory").assertIsDisplayed()
    }
}
