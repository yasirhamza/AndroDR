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

    private fun script(): String = scriptIn(File(".")).readText()

    /** F10: from the repo root both files exist; the module's must win over the root one. */
    @Test
    fun `the app module script is picked from the repo root`() {
        val root = kotlin.io.path.createTempDirectory("gate").toFile()
        try {
            File(root, "build.gradle.kts").writeText("root")
            File(root, "app").mkdirs()
            File(root, "app/build.gradle.kts").writeText("app")
            assertTrue(scriptIn(root).readText() == "app")
            val module = File(root, "app")
            assertTrue("from the module dir", scriptIn(module).readText() == "app")
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `every unit-test task has a timeout`() {
        val src = script()
        val start = src.indexOf("tasks.withType<Test>().configureEach {")
        assertTrue("the shared Test configuration exists", start >= 0)
        val block = src.substring(start, src.indexOf("\n}\n", start))
        assertTrue("the shared Test configuration sets a timeout", block.contains("timeout.set("))
        assertTrue("the default bound is defined", Regex("""val UNIT_TEST_TIMEOUT_SECONDS = \d""").containsMatchIn(src))
    }

    private companion object {
        /** The app module's build script, run from the module dir (Gradle) or the repo root (an IDE). */
        fun scriptIn(dir: File): File =
            listOf(File(dir, "app/build.gradle.kts"), File(dir, "build.gradle.kts")).first { it.isFile }
    }
}
