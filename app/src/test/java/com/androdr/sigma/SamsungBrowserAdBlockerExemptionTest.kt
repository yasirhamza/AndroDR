package com.androdr.sigma

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/**
 * Ad blockers installed from Samsung Internet's own ad blocker menu. The browser fetches the app from
 * the Galaxy Store and installs it itself, so Android records `com.sec.android.app.sbrowser` as the
 * installer. That browser is deliberately not a trusted installer (#284): it also downloads arbitrary
 * APKs. androdr-010 and androdr-066 therefore exempt it only together with the signing certificate of
 * a known ad blocker, which a fake app cannot copy.
 *
 * Runs the bundled rule files on the record shape a real phone reported (2026-12-21).
 */
class SamsungBrowserAdBlockerExemptionTest {

    private fun bundled(name: String): SigmaRule {
        val f = listOf(File("app/src/main/res/raw/$name"), File("src/main/res/raw/$name"))
            .firstOrNull { it.isFile } ?: error("bundled $name not found from ${File(".").absolutePath}")
        return SigmaRuleParser.parse(f.readText()) ?: error("$name failed to parse")
    }

    private val rules = listOf(
        bundled("sigma_androdr_010_sideloaded_app.yml"),
        bundled("sigma_androdr_066_boot_persistence.yml"),
    )

    // Both lookups must be present: the fail-closed evaluator skips a rule whose lookup is missing.
    private val lookups = mapOf<String, (Any) -> Boolean>(
        "known_good_app_db" to { _ -> false },
        "trusted_installer_db" to { it.toString() in setOf("com.android.vending", "com.sec.android.app.samsungapps") },
    )

    private fun firedRules(pkg: String, installer: String?, certHash: String?): List<String> {
        val record = mapOf(
            "package_name" to pkg,
            "installer" to installer,
            "cert_hash" to certHash,
            "has_boot_receiver" to true,
            "is_system_app" to false,
            "is_known_oem_app" to false,
        )
        return SigmaRuleEvaluator.evaluate(rules, listOf(record), "app_scanner", lookups)
            .filter { it.triggered }.map { it.ruleId }.sorted()
    }

    @Test
    fun `AdGuard installed by Samsung Internet is not flagged`() =
        assertEquals(emptyList<String>(), firedRules(ADGUARD, SAMSUNG_INTERNET, ADGUARD_CERT))

    @Test
    fun `AdBlock installed by Samsung Internet is not flagged`() =
        assertEquals(emptyList<String>(), firedRules("com.betafish.adblocksbrowser", SAMSUNG_INTERNET, ADBLOCK_CERT))

    @Test
    fun `a fake AdGuard with another certificate is still flagged`() =
        assertEquals(BOTH, firedRules(ADGUARD, SAMSUNG_INTERNET, "00".repeat(32)))

    @Test
    fun `an unreadable certificate is still flagged`() =
        assertEquals(BOTH, firedRules(ADGUARD, SAMSUNG_INTERNET, null))

    @Test
    fun `any other app installed by Samsung Internet is still flagged`() =
        assertEquals(BOTH, firedRules("com.shady.banker", SAMSUNG_INTERNET, "ab".repeat(32)))

    @Test
    fun `AdGuard installed from an APK file is still flagged`() {
        assertEquals(BOTH, firedRules(ADGUARD, "com.google.android.packageinstaller", ADGUARD_CERT))
        assertEquals(BOTH, firedRules(ADGUARD, null, ADGUARD_CERT))
    }

    private companion object {
        const val SAMSUNG_INTERNET = "com.sec.android.app.sbrowser"
        const val ADGUARD = "com.adguard.android.contentblocker"
        const val ADGUARD_CERT = "bdcc3c69c26d4627773ae6d7e7e5b2c89e94ed8dc02261525ff80ac4c9412db7"
        const val ADBLOCK_CERT = "4ffcf0f10297100d3309c8eb09ebe7fcd64ffbc0277cc3cc554b8712e36c59a4"
        val BOTH = listOf("androdr-010", "androdr-066")
    }
}
