package com.androdr.ui.bugreport

import androidx.test.core.app.ApplicationProvider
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
}
