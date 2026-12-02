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
    private val rulesTxt = "a.yml\n"
    private val rulesSha = "${ManifestVerifier.sha256(yaml)}  a.yml\n"

    private fun feed(
        gate: FakeReleaseGate,
        customUrls: List<String> = emptyList(),
        extra: Map<String, String> = emptyMap(),
    ): SigmaRuleFeed {
        val settings = mockk<SettingsRepository>()
        coEvery { settings.getCustomRuleUrlsList() } returns customUrls
        val bodies = mapOf(
            "${base}rules.txt" to rulesTxt,
            "${base}rules.sha256" to rulesSha,
            "${base}a.yml" to yaml,
        ) + extra
        return SigmaRuleFeed(settings, gate) { url -> bodies[url] }
    }

    private fun matchingGate() = FakeReleaseGate(
        com.androdr.integrity.ReleaseOutcome.Verified(FakeReleaseGate.indexFor(rulesSha, "x")),
        strict = true,
    )

    @Test
    fun `matching release loads rules as before`() = runBlocking {
        val gate = matchingGate()
        val f = feed(gate)
        assertEquals(1, f.fetch().size)
        assertEquals(
            ReleaseCheck(null, (gate.outcome as com.androdr.integrity.ReleaseOutcome.Verified).index),
            f.lastRelease,
        )
    }

    @Test
    fun `refused release loads no default-repo rules`() = runBlocking {
        val f = feed(FakeReleaseGate.refusing(IntegrityReason.SIGNATURE_INVALID))
        assertEquals(0, f.fetch().size)
        assertEquals(ReleaseCheck(IntegrityReason.SIGNATURE_INVALID, null), f.lastRelease)
    }

    @Test
    fun `rules sha256 not matching index loads no rules and sets release_mismatch`() = runBlocking {
        val gate = FakeReleaseGate(
            com.androdr.integrity.ReleaseOutcome.Verified(FakeReleaseGate.indexFor("something else", "x")),
            strict = true,
        )
        val f = feed(gate)
        assertEquals(0, f.fetch().size)
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), f.lastRelease)
    }

    @Test
    fun `custom URL rules still load when default release refused`() = runBlocking {
        val customYaml = rule("androdr-902")
        val f = feed(
            FakeReleaseGate.refusing(),
            customUrls = listOf("https://example.org/rules"),
            extra = mapOf("${custom}rules.txt" to "c.yml\n", "${custom}c.yml" to customYaml),
        )
        val rules = f.fetch()
        assertEquals(listOf("androdr-902"), rules.map { it.id })
        assertEquals(IntegrityReason.RELEASE_UNREACHABLE, f.lastRelease?.reason)
    }

    @Test
    fun `unreachable rules sha256 under a verified release is not a success`() = runBlocking {
        val settings = mockk<SettingsRepository>()
        coEvery { settings.getCustomRuleUrlsList() } returns emptyList()
        val bodies = mapOf("${base}rules.txt" to rulesTxt, "${base}a.yml" to yaml)
        val f = SigmaRuleFeed(settings, matchingGate()) { url -> bodies[url] }
        assertEquals(0, f.fetch().size)
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_UNREACHABLE, null), f.lastRelease)
    }

    @Test
    fun `fresh instance has not evaluated yet which differs from success`() {
        assertNull(feed(matchingGate()).lastRelease)
    }

    @Test
    fun `empty rules sha256 matching the signed hash is release_mismatch`() = runBlocking {
        val gate = FakeReleaseGate(ReleaseOutcome.Verified(FakeReleaseGate.indexFor("", "x")), strict = true)
        val f = feed(gate, extra = mapOf("${base}rules.sha256" to ""))
        assertEquals(0, f.fetch().size)
        assertEquals(ReleaseCheck(IntegrityReason.RELEASE_MISMATCH, null), f.lastRelease)
    }

    @Test
    fun `fetchWithRelease returns the rules together with this fetch's own release check`() = runBlocking {
        val gate = matchingGate()
        val f = feed(gate)
        val (rules, check) = f.fetchWithRelease()
        assertEquals(1, rules.size)
        assertEquals(ReleaseCheck(null, (gate.outcome as ReleaseOutcome.Verified).index), check)

        gate.outcome = ReleaseOutcome.Refused(IntegrityReason.ROLLBACK_REFUSED)
        val (none, refused) = f.fetchWithRelease()
        assertEquals(0, none.size)
        assertEquals(ReleaseCheck(IntegrityReason.ROLLBACK_REFUSED, null), refused)
    }
}
