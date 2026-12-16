package com.androdr.ui.bugreport

import androidx.test.core.app.ApplicationProvider
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class ImportProgressTextTest {
    private val res = ApplicationProvider.getApplicationContext<android.content.Context>().resources

    @Test fun `under a minute`() {
        assertEquals("less than a minute left", timeLeftText(res, 30_000))
    }

    @Test fun `minutes round up`() {
        assertEquals("about 2 min left", timeLeftText(res, 90_000))
        assertEquals("about 1 min left", timeLeftText(res, 60_000))
    }

    @Test fun `hours with remainder`() {
        assertEquals("about 1 h 5 min left", timeLeftText(res, 3_900_000))
    }

    /** F7: a round hour says "about 1 h left", not "about 1 h 0 min left". */
    @Test fun `round hours have no zero minutes`() {
        assertEquals("about 1 h left", timeLeftText(res, 3_600_000))
        assertEquals("about 1 h left", timeLeftText(res, 3_570_000))
        assertEquals("about 2 h left", timeLeftText(res, 7_200_000))
    }

    /** F7: the record count is a plural, so one record never reads "1 records". */
    @Test fun `one record is singular, more are plural`() {
        assertEquals("1 record \u00b7 12:34 elapsed", countsText(res, 1, 754_000, Locale.US))
        assertEquals("2 records \u00b7 12:34 elapsed", countsText(res, 2, 754_000, Locale.US))
        assertEquals("1,234,567 records \u00b7 0:05 elapsed", countsText(res, 1_234_567, 5_000, Locale.US))
    }

    /** F6: a bug report counts no records (only intrusion-log lines are), so it shows elapsed time only. */
    @Test fun `no records shows elapsed only`() {
        assertEquals("12:34 elapsed", countsText(res, 0, 754_000, Locale.US))
    }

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
}
