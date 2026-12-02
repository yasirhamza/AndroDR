package com.androdr.integrity

import com.androdr.data.model.FeedHealth
import com.androdr.ioc.FeedHealthRecorder
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IntegrityStatusTest {

    private fun row(feedId: String, error: String?, streak: Int) =
        FeedHealth(feedId, lastAttemptAt = 1, lastSuccessAt = 0, lastError = error, consecutiveFailures = streak)

    private val rules = FeedHealthRecorder.FEED_SIGMA_RULES
    private val ioc = FeedHealthRecorder.FEED_PUBLIC_REPO_IOC

    @Test
    fun `mismatch once is not a security failure`() {
        assertFalse(IntegrityStatus.isSecurityFailure(listOf(row(rules, "release_mismatch", 1))))
    }

    @Test
    fun `mismatch on two consecutive cycles is a security failure`() {
        assertTrue(IntegrityStatus.isSecurityFailure(listOf(row(ioc, "release_mismatch", 2))))
        assertTrue(IntegrityStatus.isSecurityFailure(listOf(row(rules, "release_mismatch", 3))))
    }

    @Test
    fun `rollback is a security failure on first occurrence`() {
        assertTrue(IntegrityStatus.isSecurityFailure(listOf(row(rules, "rollback_refused", 1))))
    }

    @Test
    fun `invalid signature is a security failure on first occurrence`() {
        assertTrue(IntegrityStatus.isSecurityFailure(listOf(row(ioc, "signature_invalid", 1))))
    }

    @Test
    fun `an unreachable release is an outage however long it lasts`() {
        assertFalse(IntegrityStatus.isSecurityFailure(listOf(row(rules, "release_unreachable", 10))))
    }

    @Test
    fun `healthy rows, generic failures and empty input are not security failures`() {
        assertFalse(IntegrityStatus.isSecurityFailure(emptyList()))
        assertFalse(IntegrityStatus.isSecurityFailure(listOf(row(rules, null, 0), row(ioc, "empty result", 5))))
    }

    @Test
    fun `only the critical feeds are considered`() {
        assertFalse(IntegrityStatus.isSecurityFailure(listOf(row(FeedHealthRecorder.FEED_CVE, "signature_invalid", 1))))
    }

    @Test
    fun `any one critical row is enough`() {
        assertTrue(
            IntegrityStatus.isSecurityFailure(listOf(row(rules, null, 0), row(ioc, "rollback_refused", 1))),
        )
    }
}
