package com.androdr.integrity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test

class ReleaseIndexTest {
    private val h1 = "a".repeat(64)
    private val h2 = "b".repeat(64)

    private fun json(
        format: String = "1",
        version: String = "50",
        manifests: String = """{"rules.sha256": "$h1", "ioc-data.sha256": "$h2"}""",
        extra: String = "",
    ) = """{"format": $format, "version": $version, "manifests": $manifests$extra}""".toByteArray()

    @Test fun `well formed index parses`() {
        val idx = ReleaseIndex.parse(json())!!
        assertEquals(50L, idx.version)
        assertEquals(mapOf("rules.sha256" to h1, "ioc-data.sha256" to h2), idx.manifestHashes)
    }

    @Test fun `version beyond int range parses as long`() {
        assertEquals(1796223551L, ReleaseIndex.parse(json(version = "1796223551"))!!.version)
        assertEquals(9000000000L, ReleaseIndex.parse(json(version = "9000000000"))!!.version)
    }

    @Test fun `format other than 1 is refused`() {
        assertNull(ReleaseIndex.parse(json(format = "2")))
        assertNull(ReleaseIndex.parse(json(format = "\"1\"")))
        assertNull(ReleaseIndex.parse(json(format = "1.0")))
    }

    @Test fun `version must be a positive integer`() {
        for (v in listOf("0", "-5", "1.5", "5.0", "\"50\"", "true", "null", "1e3")) {
            assertNull("version $v", ReleaseIndex.parse(json(version = v)))
        }
    }

    @Test fun `unexpected or missing top level keys are refused`() {
        assertNull(ReleaseIndex.parse(json(extra = """, "note": "x"""")))
        assertNull(ReleaseIndex.parse("""{"format": 1, "version": 5}""".toByteArray()))
    }

    @Test fun `manifest set must be exactly the two names`() {
        assertNull(ReleaseIndex.parse(json(manifests = """{"rules.sha256": "$h1"}""")))
        val extraName = """{"rules.sha256": "$h1", "ioc-data.sha256": "$h2", "x": "$h1"}"""
        assertNull(ReleaseIndex.parse(json(manifests = extraName)))
        assertNull(ReleaseIndex.parse(json(manifests = """{"rules.sha256": "$h1", "other.sha256": "$h2"}""")))
    }

    @Test fun `manifest hashes must be 64 lowercase hex`() {
        for (bad in listOf("a".repeat(63), "a".repeat(65), "A".repeat(64), "g".repeat(64), "")) {
            assertNull(ReleaseIndex.parse(json(manifests = """{"rules.sha256": "$bad", "ioc-data.sha256": "$h2"}""")))
        }
        assertNull(ReleaseIndex.parse(json(manifests = """{"rules.sha256": 5, "ioc-data.sha256": "$h2"}""")))
    }

    @Test fun `garbage and non object roots are refused`() {
        assertNull(ReleaseIndex.parse("not json".toByteArray()))
        assertNull(ReleaseIndex.parse("[]".toByteArray()))
        assertNull(ReleaseIndex.parse(ByteArray(0)))
    }

    @Test fun `matches compares the sha256 of the utf8 body with the named entry`() {
        val body = "abc"
        val idx = ReleaseIndex(1, mapOf("rules.sha256" to ManifestVerifier.sha256(body), "ioc-data.sha256" to h2))
        assertTrue(idx.matches("rules.sha256", body))
        assertTrue(idx.copy(manifestHashes = mapOf("rules.sha256" to ManifestVerifier.sha256(body).uppercase()))
            .matches("rules.sha256", body))
        assertFalse(idx.matches("rules.sha256", "abd"))
        assertFalse("an unknown name never matches", idx.matches("unknown.sha256", body))
    }
}
