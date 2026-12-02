package com.androdr.sigma

import android.content.Context
import io.mockk.mockk
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class SigmaRuleEngineTest {

    private val mockContext = mockk<Context>(relaxed = true)
    private lateinit var engine: SigmaRuleEngine

    private fun rule(
        id: String,
        title: String = "Rule $id",
        category: RuleCategory = RuleCategory.INCIDENT,
    ) = SigmaRule(
        id = id, title = title, status = "production", description = "",
        product = "androdr", service = "app_scanner", level = "high",
        category = category,
        tags = emptyList(),
        detection = SigmaDetection(emptyMap(), "selection"),
        falsepositives = emptyList(), remediation = emptyList(),
        display = SigmaDisplay(category = FindingCategory.APP_RISK)
    )

    @Before
    fun setUp() {
        engine = SigmaRuleEngine(mockContext)
    }

    @Test
    fun `remote rule replaces bundled rule with same ID`() {
        val bundled = listOf(rule("androdr-011", "Bundled 011"), rule("androdr-012", "Bundled 012"))
        setBundledRulesDirectly(bundled)

        val remote = listOf(rule("androdr-011", "Updated 011"))
        engine.setRemoteRules(remote)

        val rules = engine.getRules()
        assertEquals("Updated 011", rules.first { it.id == "androdr-011" }.title)
        assertEquals("Bundled 012", rules.first { it.id == "androdr-012" }.title)
    }

    @Test
    fun `remote rule adds new rules not in bundled set`() {
        setBundledRulesDirectly(listOf(rule("androdr-011")))

        val remote = listOf(rule("androdr-070", "New remote rule"))
        engine.setRemoteRules(remote)

        val ids = engine.getRules().map { it.id }
        assertTrue("androdr-070" in ids)
        assertEquals(2, ids.size)
    }

    @Test
    fun `repeated setRemoteRules does not inflate rule list`() {
        setBundledRulesDirectly(listOf(rule("androdr-011"), rule("androdr-012")))

        val remote = listOf(rule("androdr-011", "Updated"), rule("androdr-070", "New"))
        engine.setRemoteRules(remote)
        val countAfterFirst = engine.getRules().size

        engine.setRemoteRules(remote)
        val countAfterSecond = engine.getRules().size

        assertEquals(countAfterFirst, countAfterSecond)
        assertEquals(3, countAfterSecond) // 2 bundled + 1 new remote
    }

    @Test
    fun `loadBundledRules is idempotent`() {
        val bundled = listOf(rule("androdr-011", "Bundled"))
        setBundledRulesDirectly(bundled)

        val remote = listOf(rule("androdr-011", "Updated"))
        engine.setRemoteRules(remote)
        assertEquals("Updated", engine.getRules().first { it.id == "androdr-011" }.title)

        // Second loadBundledRules should be no-op, not wipe remote rules
        engine.loadBundledRules()
        assertEquals("Updated", engine.getRules().first { it.id == "androdr-011" }.title)
    }

    private fun setBundledRulesDirectly(rules: List<SigmaRule>) {
        for (field in listOf("bundledRules", "rules")) {
            val f = SigmaRuleEngine::class.java.getDeclaredField(field)
            f.isAccessible = true
            f.set(engine, rules)
        }
    }

    // -- #288: rejections belong to the rule set they were fetched with ----------

    @Test
    fun `rejected remote rules are stored with the rules they came with`() {
        val rejected = listOf(SigmaRuleFeed.RejectedRuleFile("x.yml", "androdr-950", "unknown field"))

        engine.setRemoteRules(emptyList(), rejected)

        assertEquals(rejected, engine.rejectedRemoteRules())
    }

    @Test
    fun `a later update replaces the rejections along with the rules`() {
        engine.setRemoteRules(emptyList(), listOf(SigmaRuleFeed.RejectedRuleFile("x.yml", "androdr-950", "r")))

        engine.setRemoteRules(emptyList(), emptyList())

        assertEquals(emptyList<SigmaRuleFeed.RejectedRuleFile>(), engine.rejectedRemoteRules())
    }

    // -- #238: default-repo and custom-URL rules are kept apart ------------------

    private val verified = com.androdr.integrity.ReleaseCheck(null, null)
    private val refused =
        com.androdr.integrity.ReleaseCheck(com.androdr.integrity.IntegrityReason.SIGNATURE_INVALID, null)

    private fun fetched(
        default: List<SigmaRule>?,
        custom: List<SigmaRule> = emptyList(),
        defaultRejected: List<SigmaRuleFeed.RejectedRuleFile> = emptyList(),
        release: com.androdr.integrity.ReleaseCheck = verified,
    ) = SigmaRuleFeed.RemoteRules(
        default = default?.let { SigmaRuleFeed.RuleSet(it, defaultRejected) },
        custom = SigmaRuleFeed.RuleSet(custom, emptyList()),
        release = release,
    )

    @Test
    fun `a refused default repo keeps the last verified default rules even when custom URLs return rules`() {
        engine.setRemoteRules(fetched(default = listOf(rule("androdr-070", "Default 070"))))

        engine.setRemoteRules(fetched(default = null, custom = listOf(rule("custom-1")), release = refused))

        val ids = engine.getRules().map { it.id }
        assertEquals(listOf("androdr-070", "custom-1"), ids)
    }

    @Test
    fun `a refused default repo keeps the rejections of the last verified default set`() {
        val rejected = listOf(SigmaRuleFeed.RejectedRuleFile("x.yml", "androdr-950", "unknown field"))
        engine.setRemoteRules(fetched(default = listOf(rule("androdr-070")), defaultRejected = rejected))

        engine.setRemoteRules(fetched(default = null, custom = listOf(rule("custom-1")), release = refused))

        assertEquals(rejected, engine.rejectedRemoteRules())
    }

    @Test
    fun `custom rules cannot replace bundled or default-repo rule ids`() {
        setBundledRulesDirectly(listOf(rule("androdr-011", "Bundled 011")))

        engine.setRemoteRules(fetched(
            default = listOf(rule("androdr-070", "Default 070")),
            custom = listOf(rule("androdr-011", "Custom 011"), rule("androdr-070", "Custom 070"), rule("custom-1")),
        ))

        val rules = engine.getRules()
        assertEquals("Bundled 011", rules.single { it.id == "androdr-011" }.title)
        assertEquals("Default 070", rules.single { it.id == "androdr-070" }.title)
        assertEquals(listOf("androdr-011", "androdr-070", "custom-1"), rules.map { it.id })
    }

    @Test
    fun `a fetch with no default rules and no custom rules changes nothing`() {
        engine.setRemoteRules(fetched(default = listOf(rule("androdr-070")), custom = listOf(rule("custom-1"))))

        engine.setRemoteRules(fetched(default = null, release = refused))

        assertEquals(listOf("androdr-070", "custom-1"), engine.getRules().map { it.id })
        assertTrue(engine.hasRemoteRules())
    }
}
