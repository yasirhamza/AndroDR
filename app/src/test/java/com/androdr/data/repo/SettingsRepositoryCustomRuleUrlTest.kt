package com.androdr.data.repo

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * A custom rule URL is fetched unsigned. Pointed at the default rules repo it would load that
 * repo's content past the signed-release check (#238), so it is refused.
 */
class SettingsRepositoryCustomRuleUrlTest {

    @get:Rule val tmp = TemporaryFolder()

    private val repo by lazy {
        SettingsRepository(PreferenceDataStoreFactory.create(produceFile = { File(tmp.root, "s.preferences_pb") }))
    }

    private fun accepted(vararg urls: String): List<String> = runBlocking {
        repo.setCustomRuleUrls(urls.joinToString("\n"))
        repo.getCustomRuleUrlsList()
    }

    @Test
    fun `the default rules repo is refused as a custom URL, in any spelling`() {
        assertEquals(
            emptyList<String>(),
            accepted(
                "https://raw.githubusercontent.com/android-sigma-rules/rules/main/",
                "https://raw.githubusercontent.com/android-sigma-rules/rules/main",
                "https://RAW.githubusercontent.com/Android-Sigma-Rules/Rules/main/",
                "https://raw.githubusercontent.com/android-sigma-rules/rules/refs/heads/main/",
                "https://raw.githubusercontent.com//android-sigma-rules/rules/main//",
            ),
        )
    }

    @Test
    fun `other repos and other branches stay allowed`() {
        val other = "https://raw.githubusercontent.com/someone/rules/main/"
        val branch = "https://raw.githubusercontent.com/android-sigma-rules/rules/experimental/"
        assertEquals(listOf(other, branch), accepted(other, branch))
    }
}
