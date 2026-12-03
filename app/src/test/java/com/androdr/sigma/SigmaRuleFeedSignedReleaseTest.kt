package com.androdr.sigma

import com.androdr.data.repo.SettingsRepository
import com.androdr.integrity.FakeReleaseGate
import com.androdr.integrity.IntegrityReason
import com.androdr.integrity.ManifestVerifier
import com.androdr.integrity.ReleaseCheck
import com.androdr.integrity.ReleaseOutcome
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SigmaRuleFeedSignedReleaseTest {

    private val base = "https://raw.githubusercontent.com/android-sigma-rules/rules/main/"
    private val custom = "https://example.org/rules/"

    private fun rule(id: String) = """
        title: Probe $id
        id: $id
        status: experimental
        category: incident
        logsource:
            product: androdr
            service: app_scanner
        detection:
            selection:
                is_sideloaded: true
            condition: selection
        level: medium
        display:
            category: app_risk
            icon: warning
    """.trimIndent() + "\n"

    private val yaml = rule("androdr-901")
    private val yamlB = rule("androdr-903")
    private val rulesTxt = "a.yml\n"
    private val rulesSha = "${ManifestVerifier.sha256(yaml)}  a.yml\n"
    private val twoRulesSha = rulesSha + "${ManifestVerifier.sha256(yamlB)}  b.yml\n"

    private fun feed(
        gate: FakeReleaseGate,
        customUrls: List<String> = emptyList(),
        extra: Map<String, String?> = emptyMap(),
    ): SigmaRuleFeed {
        val settings = mockk<SettingsRepository>()
        coEvery { settings.getCustomRuleUrlsList() } returns customUrls
        val bodies: Map<String, String?> = mapOf(
            "${base}rules.txt" to rulesTxt,
            "${base}rules.sha256" to rulesSha,
            "${base}a.yml" to yaml,
            "${base}b.yml" to yamlB,
        ) + extra
        return SigmaRuleFeed(settings, gate) { url -> bodies[url] }
    }

    private fun gateFor(rulesManifest: String) =
        FakeReleaseGate(ReleaseOutcome.Verified(FakeReleaseGate.indexFor(rulesManifest, "x")), strict = true)

    private fun matchingGate() = gateFor(rulesSha)

    private fun FakeReleaseGate.index() = (outcome as ReleaseOutcome.Verified).index

    @Test
    fun `matching release loads rules as before`() = runBlocking {
        val gate = matchingGate()
        val fetched = feed(gate).fetch()
        assertEquals(listOf("androdr-901"), fetched.default?.rules?.map { it.id })
        assertEquals(ReleaseCheck(null, gate.index()), fetched.release)
    }

    @Test
    fun `refused release loads no default-repo rules`() = runBlocking {
        val fetched = feed(FakeReleaseGate.refusing(IntegrityReason.SIGNATURE_INVALID)).fetch()
        assertNull("nothing to install: keep the last good default set", fetched.default)
        assertEquals(ReleaseCheck(IntegrityReason.SIGNATURE_INVALID, null), fetched.release)
    }

    @Test
    fun `rules sha256 not matching index loads no rules and sets release_mismatch`() = runBlocking {
        val fetched = feed(gateFor("something else")).fetch()
        assertNull(fetched.default)
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), fetched.release)
    }

    @Test
    fun `custom URL rules still load when default release refused`() = runBlocking {
        val customYaml = rule("androdr-902")
        val fetched = feed(
            FakeReleaseGate.refusing(),
            customUrls = listOf("https://example.org/rules"),
            extra = mapOf("${custom}rules.txt" to "c.yml\n", "${custom}c.yml" to customYaml),
        ).fetch()
        assertNull(fetched.default)
        assertEquals(listOf("androdr-902"), fetched.custom.rules.map { it.id })
        assertEquals(IntegrityReason.RELEASE_UNREACHABLE, fetched.release.reason)
    }

    @Test
    fun `unreachable rules sha256 under a verified release is not a success`() = runBlocking {
        val fetched = feed(matchingGate(), extra = mapOf("${base}rules.sha256" to null)).fetch()
        assertNull(fetched.default)
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_UNREACHABLE, null), fetched.release)
    }

    @Test
    fun `empty rules sha256 matching the signed hash is release_mismatch`() = runBlocking {
        val fetched = feed(gateFor(""), extra = mapOf("${base}rules.sha256" to "")).fetch()
        assertNull(fetched.default)
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), fetched.release)
    }

    @Test
    fun `each fetch returns its own release check`() = runBlocking {
        val gate = matchingGate()
        val f = feed(gate)
        assertEquals(ReleaseCheck(null, gate.index()), f.fetch().release)

        gate.outcome = ReleaseOutcome.Refused(IntegrityReason.ROLLBACK_REFUSED)
        val refused = f.fetch()
        assertNull(refused.default)
        assertEquals(ReleaseCheck(IntegrityReason.ROLLBACK_REFUSED, null), refused.release)
    }

    // -- the default repo's file list is the signed rules.sha256, never the unsigned rules.txt --

    @Test
    fun `a short rules txt does not reduce the default rule set and is a success`() = runBlocking {
        val gate = gateFor(twoRulesSha)
        val fetched = feed(gate, extra = mapOf("${base}rules.sha256" to twoRulesSha)).fetch()
        assertEquals(setOf("androdr-901", "androdr-903"), fetched.default?.rules?.map { it.id }?.toSet())
        assertEquals(ReleaseCheck(null, gate.index()), fetched.release)
    }

    @Test
    fun `a missing rules txt does not matter for the default repo`() = runBlocking {
        val gate = gateFor(twoRulesSha)
        val fetched =
            feed(gate, extra = mapOf("${base}rules.sha256" to twoRulesSha, "${base}rules.txt" to null)).fetch()
        assertEquals(2, fetched.default?.rules?.size)
        assertNull(fetched.release.reason)
    }

    @Test
    fun `a signed rule file that cannot be fetched is release_unreachable, and the rest still load`() = runBlocking {
        val gate = gateFor(twoRulesSha)
        val fetched =
            feed(gate, extra = mapOf("${base}rules.sha256" to twoRulesSha, "${base}b.yml" to null)).fetch()
        assertEquals(listOf("androdr-901"), fetched.default?.rules?.map { it.id })
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_UNREACHABLE, null), fetched.release)
    }

    @Test
    fun `one unfetched and one wrong-body signed rule file is release_mismatch`() = runBlocking {
        val threeSha = twoRulesSha + "${ManifestVerifier.sha256(rule("androdr-905"))}  c.yml\n"
        val gate = gateFor(threeSha)
        val fetched = feed(
            gate,
            extra = mapOf(
                "${base}rules.sha256" to threeSha,
                "${base}b.yml" to null,
                "${base}c.yml" to rule("androdr-666"),
            ),
        ).fetch()
        assertEquals(listOf("androdr-901"), fetched.default?.rules?.map { it.id })
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), fetched.release)
    }

    @Test
    fun `a signed rule file whose hash does not match is release_mismatch`() = runBlocking {
        val gate = gateFor(twoRulesSha)
        val fetched = feed(
            gate,
            extra = mapOf("${base}rules.sha256" to twoRulesSha, "${base}b.yml" to rule("androdr-666")),
        ).fetch()
        assertEquals(listOf("androdr-901"), fetched.default?.rules?.map { it.id })
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), fetched.release)
    }

    @Test
    fun `custom URLs still use their own rules txt`() = runBlocking {
        val fetched = feed(
            matchingGate(),
            customUrls = listOf("https://example.org/rules"),
            extra = mapOf(
                "${custom}rules.txt" to "c.yml\n",
                "${custom}c.yml" to rule("custom-1"),
                "${custom}d.yml" to rule("custom-2"),
            ),
        ).fetch()
        assertEquals(listOf("custom-1"), fetched.custom.rules.map { it.id })
        assertTrue(fetched.all.map { it.id }.containsAll(listOf("androdr-901", "custom-1")))
    }

    @Test
    fun `a signed rule file that is not a rule at all is release_mismatch`() = runBlocking {
        val notARule = "just: text\n"
        val sha = rulesSha + "${ManifestVerifier.sha256(notARule)}  b.yml\n"
        val extra = mapOf("${base}rules.sha256" to sha, "${base}b.yml" to notARule)
        val fetched = feed(gateFor(sha), extra = extra).fetch()
        assertEquals(listOf("androdr-901"), fetched.default?.rules?.map { it.id })
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), fetched.release)
    }

    @Test
    fun `a signed rule this build cannot read is reported as rejected, not a release mismatch`() = runBlocking {
        // #288 forward compatibility: a rule written for a newer schema is a named gap, not tampering.
        val newer = rule("androdr-950").replace("    category: app_risk\n", "")
        val sha = rulesSha + "${ManifestVerifier.sha256(newer)}  b.yml\n"
        val gate = gateFor(sha)
        val fetched = feed(gate, extra = mapOf("${base}rules.sha256" to sha, "${base}b.yml" to newer)).fetch()
        assertEquals(listOf("androdr-950"), fetched.default?.rejected?.map { it.ruleId })
        assertNull(fetched.release.reason)
    }
}
