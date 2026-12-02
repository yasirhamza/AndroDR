package com.androdr.sigma

import com.androdr.integrity.IntelRule114
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * androdr-114 holds the policy over the intel facts: 1 h of a re-observed integrity failure, or 36 h
 * of any re-observed failure. It must never emit a safe finding: SigmaRuleEvaluator reports the safe
 * state whenever a `report_safe_state` rule does not match, and an absent field never matches, so an
 * old binary (or any record without the intel_* fields) would otherwise claim intel was "verified
 * and current" without checking anything.
 */
class IntelIntegrityRuleTest {

    private val hour = 3_600_000L

    private fun fires(integrityMs: Long, criticalMs: Long) = IntelRule114.evaluate(
        mapOf("intel_integrity_failure_ms" to integrityMs, "intel_critical_failure_ms" to criticalMs),
    ).isNotEmpty()

    @Test
    fun `rule does not opt into a safe-state finding`() {
        assertFalse(IntelRule114.rule.reportSafeState)
    }

    @Test
    fun `record lacking all intel fields yields no finding at all`() {
        val oldBinaryRecord = mapOf<String, Any?>("check_id" to "device_posture", "is_triggered" to false)
        assertEquals(emptyList<Any>(), IntelRule114.evaluate(oldBinaryRecord))
    }

    @Test
    fun `thresholds are one hour of integrity failure and 36 hours of any failure`() {
        assertEquals(false, fires(0, 0))
        assertEquals(false, fires(hour - 1, 36 * hour - 1))
        assertEquals(true, fires(hour, 0))
        assertEquals(true, fires(0, 36 * hour))
        val findings = IntelRule114.evaluate(mapOf("intel_integrity_failure_ms" to hour))
        assertEquals("androdr-114", findings.single().ruleId)
    }
}
