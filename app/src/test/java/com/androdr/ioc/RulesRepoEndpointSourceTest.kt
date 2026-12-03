package com.androdr.ioc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Source-level gates for the debug-only rules repo redirect (#238).
 *
 * - Every default-repo fetch goes through [RulesRepoEndpoint]: the repo URL is written once
 *   ([RULES_REPO_BASE_URL]) and no main-source-set fetcher reads it directly. Otherwise the
 *   adversary harness would redirect only part of the app and prove less than it claims.
 * - The redirect lives only in `src/debug`: nothing in `src/main` or `src/release` names it.
 *   (RulesRepoEndpointReleaseTest checks the compiled release classes.)
 */
class RulesRepoEndpointSourceTest {
    private val src = listOf(File("src"), File("app/src")).first { File(it, "main").isDirectory }

    private fun kotlinFiles(set: String) =
        File(src, "$set/java").walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()

    @Test fun `the rules repo URL is written once in main`() {
        val literal = "android-sigma-rules/rules/main"
        val holders = kotlinFiles("main").filter { literal in it.readText() }.map { it.name }
        assertEquals(listOf("IocDataManifest.kt"), holders)
    }

    @Test fun `no main fetcher reads the rules repo URL constant directly`() {
        val readers = kotlinFiles("main")
            .filter { f -> f.readLines().any { "RULES_REPO_BASE_URL" in it && !it.trimStart().startsWith("*") } }
            .map { it.name }
        // IocDataManifest.kt only declares it; the release endpoint (src/release) returns it.
        // SettingsRepository.kt fetches nothing: it refuses the default repo as a custom rule URL.
        assertEquals(setOf("IocDataManifest.kt", "SettingsRepository.kt"), readers.toSet())
        val decl = File(src, "main/java/com/androdr/ioc/IocDataManifest.kt").readLines()
            .filter { "RULES_REPO_BASE_URL" in it && !it.trimStart().startsWith("*") }
        assertEquals(listOf("const val RULES_REPO_BASE_URL"), decl.map { it.substringBefore(" =") })
    }

    @Test fun `the override exists only in the debug source set`() {
        val forbidden = listOf("RulesRepoOverride", "debug.androdr.rules_base_url", "/system/bin/getprop")
        for (set in listOf("main", "release")) {
            for (f in kotlinFiles(set)) {
                val text = f.readText()
                for (word in forbidden) assertTrue("$set/${f.name} mentions $word", word !in text)
            }
        }
        assertTrue(File(src, "debug/java/com/androdr/ioc/RulesRepoOverride.kt").isFile)
        val endpoints = listOf("debug", "release").map { File(src, "$it/java/com/androdr/ioc/RulesRepoEndpoint.kt") }
        assertTrue("one RulesRepoEndpoint per build type", endpoints.all { it.isFile })
        assertTrue(!File(src, "main/java/com/androdr/ioc/RulesRepoEndpoint.kt").exists())
    }
}
