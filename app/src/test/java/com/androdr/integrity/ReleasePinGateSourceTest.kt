package com.androdr.integrity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Release builds bake the rollback floor from the pinned rules submodule, so a LOCAL release build
 * must refuse a pin that is not on rules main, as release.yml does in CI (#238). Running Gradle
 * from a unit test is not practical, so this pins the gate's wiring in app/build.gradle.kts.
 */
class ReleasePinGateSourceTest {

    private val script = listOf(File("build.gradle.kts"), File("app/build.gradle.kts"))
        .first { it.isFile && "VerifyRulesPinOnMain" in it.readText() }
        .readText()

    private val taskClass = script.substringAfter("abstract class VerifyRulesPinOnMain")
        .substringBefore("\nval verifyRulesPinOnMain")

    @Test
    fun `the gate fetches rules main and requires the pin to be its ancestor`() {
        assertTrue("+refs/heads/main:refs/remotes/origin/main" in taskClass)
        assertTrue("\"merge-base\", \"--is-ancestor\", \"HEAD\", \"origin/main\"" in taskClass)
        assertTrue("a failed fetch must fail the build", "check(git(\"fetch\"" in taskClass)
        assertTrue("safe ordering" in taskClass.lowercase())
    }

    @Test
    fun `the gate runs before assembleRelease and bundleRelease only`() {
        val wiring = Regex("""tasks\.matching \{ (.*?) \}\.configureEach \{\s*dependsOn\(verifyRulesPinOnMain\)""")
            .findAll(script).map { it.groupValues[1] }.toList()
        assertEquals(listOf("it.name == \"assembleRelease\" || it.name == \"bundleRelease\""), wiring)
        assertEquals(1, Regex("""dependsOn\(verifyRulesPinOnMain\)""").findAll(script).count())
    }

    @Test
    fun `the gate has no bypass`() {
        for (bypass in listOf("findProperty", "hasProperty", "System.getenv", "onlyIf", "enabled =")) {
            assertFalse("bypass hook $bypass in the gate", bypass in taskClass)
        }
        val registration = script.substringAfter("val verifyRulesPinOnMain by tasks.registering")
            .substringBefore("\n}\n")
        for (bypass in listOf("findProperty", "hasProperty", "System.getenv", "onlyIf", "enabled =")) {
            assertFalse("bypass hook $bypass in the registration", bypass in registration)
        }
    }
}
