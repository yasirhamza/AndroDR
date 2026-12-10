package com.androdr

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * #490: a unit test that never ends must fail the build, not hang it. A test that left a running
 * import's 250 ms progress sampler alive made runTest's final run-until-idle spin, and the local gate
 * ran for days. Every Test task (testDebugUnitTest, lowHeapTest) therefore has a timeout.
 */
class UnitTestTimeoutGateTest {

    private fun script(): String =
        listOf(File("build.gradle.kts"), File("app/build.gradle.kts")).first { it.isFile }.readText()

    @Test
    fun `every unit-test task has a timeout`() {
        val src = script()
        val start = src.indexOf("tasks.withType<Test>().configureEach {")
        assertTrue("the shared Test configuration exists", start >= 0)
        val block = src.substring(start, src.indexOf("\n}\n", start))
        assertTrue("the shared Test configuration sets a timeout", block.contains("timeout.set("))
        assertTrue("the default bound is defined", Regex("""val UNIT_TEST_TIMEOUT_SECONDS = \d""").containsMatchIn(src))
    }
}
