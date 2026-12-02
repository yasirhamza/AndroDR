package com.androdr.sigma

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.io.File

/**
 * androdr-114 must never emit a safe finding: SigmaRuleEvaluator reports the safe state whenever a
 * `report_safe_state` rule does not match, and an absent field never matches, so an old binary (or
 * any record without the intel_* fields) would otherwise claim intel was "verified and current"
 * without checking anything.
 */
class IntelIntegrityRuleTest {

    private val rule: SigmaRule = run {
        val candidates = listOf(
            File("app/src/main/res/raw/sigma_androdr_114_intel_integrity.yml"),
            File("src/main/res/raw/sigma_androdr_114_intel_integrity.yml"),
        )
        val file = candidates.firstOrNull { it.exists() } ?: error("androdr-114 rule not found: $candidates")
        SigmaRuleParser.parse(file.readText())!!
    }

    private fun evaluate(record: Map<String, Any?>) =
        SigmaRuleEvaluator.evaluate(listOf(rule), listOf(record), "device_auditor")

    @Test
    fun `rule does not opt into a safe-state finding`() {
        assertFalse(rule.reportSafeState)
    }

    @Test
    fun `record lacking all intel fields yields no finding at all`() {
        val oldBinaryRecord = mapOf<String, Any?>("check_id" to "device_posture", "is_triggered" to false)
        assertEquals(emptyList<Any>(), evaluate(oldBinaryRecord))
    }

    @Test
    fun `healthy record yields no finding`() {
        val healthy = mapOf<String, Any?>(
            "intel_stale_feed_count" to 0,
            "intel_stale_critical_count" to 0,
            "intel_integrity_failure" to false,
        )
        assertEquals(0, evaluate(healthy).size)
    }

    @Test
    fun `integrity failure yields the triggered finding`() {
        val findings = evaluate(mapOf("intel_integrity_failure" to true, "intel_stale_critical_count" to 0))
        assertEquals(1, findings.size)
        assertEquals("androdr-114", findings[0].ruleId)
    }
}
