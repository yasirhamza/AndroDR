package com.androdr.sigma

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * A rule's description, remediation and guidance are shown to the user as they stand, so they must not
 * carry maintainer notes: issue numbers, internal names or rule IDs. androdr-066 told users about "the
 * original receiver_audit shape of this rule (#331)".
 *
 * Same check as `check_user_facing_text` in the rules repo's `validate-rule.py`, on the bundled copies.
 * Rules still waiting for a rewrite are listed in its `user-text-baseline.txt`, which can only shrink.
 */
class UserFacingRuleTextTest {

    private val maintainerText = listOf(
        Regex("""#\d+"""),
        Regex("""\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b"""),
        Regex("""\bandrodr-(?:corr-)?\d+\b"""),
    )
    private val placeholder = Regex("""\{[^}]*\}""")

    private fun find(vararg candidates: String): File = candidates.map(::File).firstOrNull { it.exists() }
        ?: error("${candidates.first()} not found from ${File(".").absolutePath}")

    private fun offends(vararg texts: String?): Boolean = texts.filterNotNull().any { text ->
        val shown = text.replace(placeholder, "")
        maintainerText.any { it.containsMatchIn(shown) }
    }

    @Test
    fun `bundled rules show users no maintainer notes`() {
        val files = find("app/src/main/res/raw", "src/main/res/raw")
            .listFiles { f: File -> f.name.startsWith("sigma_androdr_") && f.extension == "yml" }.orEmpty()
        assertTrue("Expected at least 40 bundled rules, found ${files.size}", files.size >= 40)
        val baseline = find(
            "third-party/android-sigma-rules/validation/user-text-baseline.txt",
            "../third-party/android-sigma-rules/validation/user-text-baseline.txt",
        ).readLines().map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }.toSet()

        val offending = files.mapNotNull { file ->
            val yaml = file.readText()
            if (Regex("""^correlation:""", RegexOption.MULTILINE).containsMatchIn(yaml)) {
                val rule = SigmaRuleParser.parseCorrelation(yaml)
                rule.id.takeIf { offends(rule.description) }
            } else {
                val rule = SigmaRuleParser.parse(yaml) ?: error("${file.name} failed to parse")
                val shown = rule.enabled && !rule.display.suppressFinding
                rule.id.takeIf {
                    shown && offends(rule.description, rule.display.guidance, *rule.remediation.toTypedArray())
                }
            }
        }.toSet()

        assertEquals("Move maintainer notes into a YAML comment", emptySet<String>(), offending - baseline)
    }

    @Test
    fun `the check catches the text that reached users`() {
        assertTrue(offends("the original receiver_audit shape of this rule"))
        assertTrue(offends("flagged six store-installed apps on a clean device (#331)"))
        assertTrue(offends("Companion to androdr-020"))
        assertTrue(!offends("A file was found at {file_path}."))
    }
}
