package com.androdr.integrity

import com.androdr.sigma.SigmaRule
import com.androdr.sigma.SigmaRuleEvaluator
import com.androdr.sigma.SigmaRuleParser
import java.io.File

/** The bundled androdr-114, evaluated against the intel facts: the policy lives in the rule. */
object IntelRule114 {
    val rule: SigmaRule by lazy {
        val candidates = listOf(
            File("app/src/main/res/raw/sigma_androdr_114_intel_integrity.yml"),
            File("src/main/res/raw/sigma_androdr_114_intel_integrity.yml"),
        )
        val file = candidates.firstOrNull { it.exists() } ?: error("androdr-114 rule not found: $candidates")
        SigmaRuleParser.parse(file.readText())!!
    }

    fun evaluate(record: Map<String, Any?>) =
        SigmaRuleEvaluator.evaluate(listOf(rule), listOf(record), "device_auditor")

    fun fires(facts: IntegrityStatus.Facts): Boolean = evaluate(
        mapOf(
            "intel_integrity_failure_ms" to facts.integrityFailureMs,
            "intel_critical_failure_ms" to facts.criticalFailureMs,
        ),
    ).isNotEmpty()
}
