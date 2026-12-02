package com.androdr.ioc

import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

/**
 * The release build cannot be pointed anywhere but the pinned rules repo (#238). The adversary
 * harness redirects a DEBUG build to a local server (app/src/debug RulesRepoOverride); none of
 * that code may exist in a release build. Runs as part of testReleaseUnitTest (CI runs `test`).
 */
class RulesRepoEndpointReleaseTest {

    @Test fun `release endpoint is the pinned rules repo`() {
        assertEquals(RULES_REPO_BASE_URL, RulesRepoEndpoint.baseUrl())
        assertEquals("https://raw.githubusercontent.com/android-sigma-rules/rules/main/", RULES_REPO_BASE_URL)
    }

    @Test fun `release build has no rules repo override class`() {
        try {
            Class.forName("com.androdr.ioc.RulesRepoOverride")
            fail("RulesRepoOverride (debug-only) is on the release classpath")
        } catch (expected: ClassNotFoundException) {
            // the debug-only redirect is absent, as it must be
        }
    }

    @Test fun `release endpoint has no state or extra entry points`() {
        val methods = RulesRepoEndpoint::class.java.declaredMethods.filterNot { it.isSynthetic }.map { it.name }.toSet()
        assertEquals(setOf("baseUrl"), methods)
        // `$`-prefixed fields are compiler-generated (the Compose compiler adds `$stable`).
        val fields = RulesRepoEndpoint::class.java.declaredFields
            .filterNot { it.isSynthetic || it.name.startsWith("$") }.map { it.name }.toSet()
        assertEquals(setOf("INSTANCE"), fields)
    }
}
