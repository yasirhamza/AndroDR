package com.androdr.ui.bugreport

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.androdr.scanner.ImportPhase
import com.androdr.scanner.ImportProgress
import com.androdr.ui.registerHostActivity
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

private const val CONFIRM = "Stop this import? Nothing from it will be saved; your previous import stays."

@RunWith(RobolectricTestRunner::class)
class ImportProgressCardTest {
    private val composeRule = createComposeRule()

    @get:Rule val chain: RuleChain = RuleChain.outerRule(registerHostActivity()).around(composeRule)

    private fun progress(
        phase: ImportPhase = ImportPhase.READING,
        fraction: Float? = 0.42f,
        timeLeftMs: Long? = 120_000L,
        cancellable: Boolean = true,
        records: Long = 1_234_567L,
        elapsedMs: Long = 754_000L,
    ) = ImportProgress(phase, 10L, 100L, records, elapsedMs, fraction, timeLeftMs, cancellable)

    @Test
    fun `elapsed is m ss under an hour and h mm ss after`() {
        assertEquals("0:00", formatElapsed(0))
        assertEquals("12:34", formatElapsed(754_000))
        assertEquals("59:59", formatElapsed(3_599_999))
        assertEquals("1:00:00", formatElapsed(3_600_000))
        assertEquals("2:05:09", formatElapsed(7_509_000))
        assertEquals("0:00", formatElapsed(-5))
    }

    @Test
    fun `records use the locale grouping`() {
        assertEquals("1,234,567", formatRecords(1_234_567, Locale.US))
        assertEquals("1.234.567", formatRecords(1_234_567, Locale.GERMANY))
    }

    @Test
    fun `determinate bar exposes its percentage`() {
        composeRule.setContent { ImportProgressCard(progress(), onCancel = {}) }
        composeRule.onNodeWithContentDescription("Import progress, 42 percent").assertExists()
        composeRule.onNodeWithText("Importing…").assertExists()
        composeRule.onNodeWithText("1,234,567 records · 12:34 elapsed").assertExists()
        composeRule.onNodeWithText("about 2 min left").assertExists()
    }

    @Test
    fun `unknown total shows records but no percentage and no time left`() {
        composeRule.setContent {
            ImportProgressCard(progress(fraction = null, timeLeftMs = null), onCancel = {})
        }
        composeRule.onNodeWithText("1,234,567 records · 12:34 elapsed").assertExists()
        composeRule.onNodeWithContentDescription("Import progress, 42 percent").assertDoesNotExist()
        composeRule.onNodeWithText("about 2 min left").assertDoesNotExist()
    }

    /** F6: a bug report's import never counts records; the card shows the elapsed time alone. */
    @Test
    fun `zero records shows elapsed time only`() {
        composeRule.setContent { ImportProgressCard(progress(records = 0L), onCancel = {}) }
        composeRule.onNodeWithText("12:34 elapsed").assertExists()
        composeRule.onNodeWithText("0 records", substring = true).assertDoesNotExist()
    }

    @Test
    fun `finishing phase says finishing up`() {
        composeRule.setContent {
            ImportProgressCard(progress(phase = ImportPhase.FINISHING, fraction = null, timeLeftMs = null), {})
        }
        composeRule.onNodeWithText("Finishing up…").assertExists()
        composeRule.onNodeWithText("Importing…").assertDoesNotExist()
    }

    /** F1: an accepted cancel says Stopping at once; no percent (indeterminate) and no second Cancel. */
    @Test
    fun `stopping phase says stopping with no cancel and no percent`() {
        composeRule.setContent {
            ImportProgressCard(progress(phase = ImportPhase.STOPPING, fraction = 0.42f, cancellable = true), {})
        }
        composeRule.onNodeWithText("Stopping…").assertExists()
        composeRule.onNodeWithText("Importing…").assertDoesNotExist()
        composeRule.onNodeWithText("Cancel").assertDoesNotExist()
        composeRule.onNodeWithContentDescription("Import progress, 42 percent").assertDoesNotExist()
        composeRule.onNodeWithText("about 2 min left").assertDoesNotExist()
    }

    @Test
    fun `cancel then stop import calls onCancel once`() {
        var calls = 0
        composeRule.setContent { ImportProgressCard(progress(), onCancel = { calls++ }) }
        composeRule.onNodeWithText("Cancel").performClick()
        composeRule.onNodeWithText(CONFIRM).assertExists()
        assertEquals(0, calls)
        composeRule.onNodeWithText("Stop import").performClick()
        composeRule.waitForIdle()
        assertEquals(1, calls)
        composeRule.onNodeWithText(CONFIRM).assertDoesNotExist()
    }

    @Test
    fun `cancel then keep importing calls nothing`() {
        var calls = 0
        composeRule.setContent { ImportProgressCard(progress(), onCancel = { calls++ }) }
        composeRule.onNodeWithText("Cancel").performClick()
        composeRule.onNodeWithText("Keep importing").performClick()
        composeRule.waitForIdle()
        assertEquals(0, calls)
        composeRule.onNodeWithText(CONFIRM).assertDoesNotExist()
    }

    @Test
    fun `no cancel button once the import is not cancellable`() {
        composeRule.setContent { ImportProgressCard(progress(cancellable = false), onCancel = {}) }
        composeRule.onNodeWithText("Cancel").assertDoesNotExist()
    }

    @Test
    fun `an open confirmation closes when cancellable turns false and never calls onCancel`() {
        var calls = 0
        val state = mutableStateOf(progress())
        composeRule.setContent { ImportProgressCard(state.value, onCancel = { calls++ }) }
        composeRule.onNodeWithText("Cancel").performClick()
        composeRule.onNodeWithText(CONFIRM).assertExists()
        state.value = progress(cancellable = false)
        composeRule.waitForIdle()
        composeRule.onNodeWithText(CONFIRM).assertDoesNotExist()
        composeRule.onNodeWithText("Stop import").assertDoesNotExist()
        assertEquals(0, calls)
    }
}
