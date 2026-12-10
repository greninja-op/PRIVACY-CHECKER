package com.privacychecker.core.database

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SignerChangePolicyTest {

    @Test
    fun `detects signer change only when both snapshots are installed packages`() {
        assertTrue(
            PrivacyAuditorRepository.evaluateSignerChange(
                prevDigests = listOf("aaa"),
                currDigests = listOf("bbb"),
                hasSigningLineageHistory = false,
                prevIsImportedOnly = false,
                currIsImportedOnly = false
            )
        )
        assertFalse(
            PrivacyAuditorRepository.evaluateSignerChange(
                prevDigests = listOf("aaa"),
                currDigests = listOf("bbb"),
                hasSigningLineageHistory = false,
                prevIsImportedOnly = false,
                currIsImportedOnly = true
            )
        )
        assertFalse(
            PrivacyAuditorRepository.evaluateSignerChange(
                prevDigests = listOf("aaa"),
                currDigests = listOf("bbb"),
                hasSigningLineageHistory = false,
                prevIsImportedOnly = true,
                currIsImportedOnly = false
            )
        )
    }

    @Test
    fun `respects key rotation lineage when prior digest remains in history`() {
        assertFalse(
            PrivacyAuditorRepository.evaluateSignerChange(
                prevDigests = listOf("oldcert"),
                currDigests = listOf("oldcert", "newcert"),
                hasSigningLineageHistory = true,
                prevIsImportedOnly = false,
                currIsImportedOnly = false
            )
        )
        assertTrue(
            PrivacyAuditorRepository.evaluateSignerChange(
                prevDigests = listOf("unrelated"),
                currDigests = listOf("oldcert", "newcert"),
                hasSigningLineageHistory = true,
                prevIsImportedOnly = false,
                currIsImportedOnly = false
            )
        )
    }
}
