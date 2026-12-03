package com.androdr.ioc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * The debug build's redirect of the default rules repo, used by the adversary harness's
 * signed-release scenarios (#238). Only the device's own loopback is accepted, so even a debug
 * build cannot be pointed at another host.
 */
class RulesRepoOverrideTest {

    @Test fun `a loopback URL with a port is accepted verbatim`() {
        assertEquals("http://127.0.0.1:18765/", RulesRepoOverride.parse("http://127.0.0.1:18765/"))
        assertEquals("http://127.0.0.1:1/", RulesRepoOverride.parse(" http://127.0.0.1:1/\n"))
    }

    @Test fun `unset or empty means no override`() {
        for (v in listOf(null, "", "  ", "\n")) assertNull(v, RulesRepoOverride.parse(v))
    }

    @Test fun `anything but http loopback with a port is refused`() {
        val refused = listOf(
            "https://raw.githubusercontent.com/android-sigma-rules/rules/main/",
            "http://evil.example/",
            "http://10.0.2.2:18765/",
            "http://localhost:18765/",
            "http://127.0.0.1/",
            "http://127.0.0.1:18765",
            "http://127.0.0.1:18765/sub/",
            "http://127.0.0.1:0/",
            "http://127.0.0.1:65536/",
            "http://127.0.0.1:18765@evil.example/",
            "file:///sdcard/rules/",
        )
        for (v in refused) assertNull(v, RulesRepoOverride.parse(v))
    }

    @Test fun `without a device property the debug endpoint is the pinned repo`() {
        assertNull(RulesRepoOverride.read())
        assertEquals(RULES_REPO_BASE_URL, RulesRepoEndpoint.baseUrl())
    }
}
