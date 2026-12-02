package com.androdr.debug

import com.androdr.data.model.FeedHealth
import com.androdr.ioc.FeedHealthRecorder
import org.junit.Assert.assertEquals
import org.junit.Test

/** The status lines the adversary harness's signed-release scenarios assert on (#238). */
class AdversaryIntelTest {
    private fun row(id: String, error: String?) = FeedHealth(id, 1L, 1L, error, if (error == null) 0 else 1)

    @Test fun `one line for the remote rule count, then one per critical feed in a fixed order`() {
        val lines = AdversaryIntel.statusLines(
            0,
            listOf(
                row(FeedHealthRecorder.FEED_SIGMA_RULES, "signature_invalid"),
                row(FeedHealthRecorder.FEED_PUBLIC_REPO_IOC, null),
                row(FeedHealthRecorder.FEED_CVE, "empty result"),
            ),
        )
        assertEquals(
            listOf(
                "intel refresh: sigma_remote_rules=0",
                "feed_health public_repo_ioc: last_error=none",
                "feed_health sigma_rules: last_error=signature_invalid",
            ),
            lines,
        )
    }

    @Test fun `a critical feed with no row says so`() {
        assertEquals(
            listOf(
                "intel refresh: sigma_remote_rules=42",
                "feed_health public_repo_ioc: last_error=no_row",
                "feed_health sigma_rules: last_error=no_row",
            ),
            AdversaryIntel.statusLines(42, emptyList()),
        )
    }
}
