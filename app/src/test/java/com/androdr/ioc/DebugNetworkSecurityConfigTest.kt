package com.androdr.ioc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The debug build replaces the network security config (a resource of the same name in
 * `src/debug`) only to allow cleartext to 127.0.0.1, for the adversary harness's local rules
 * server (#238). Everything else must stay the main file verbatim, so the debug build keeps the
 * release pins and a pin change cannot be made in one copy only.
 */
class DebugNetworkSecurityConfigTest {
    private val src = listOf(File("src"), File("app/src")).first { File(it, "main").isDirectory }
    private val main = File(src, "main/res/xml/network_security_config.xml").readText()
    private val debug = File(src, "debug/res/xml/network_security_config.xml").readText()
    private val loopbackBlock = Regex(
        """\n    <!-- DEBUG BUILD ONLY.*?-->\n    <domain-config cleartextTrafficPermitted="true">\n""" +
            """        <domain includeSubdomains="false">127\.0\.0\.1</domain>\n    </domain-config>\n""",
        RegexOption.DOT_MATCHES_ALL,
    )

    @Test fun `debug config is the main config plus one loopback cleartext block`() {
        assertEquals(1, loopbackBlock.findAll(debug).count())
        assertEquals(main, debug.replace(loopbackBlock, ""))
    }

    @Test fun `the only cleartext the debug config allows is the loopback address`() {
        val cleartext = Regex("""cleartextTrafficPermitted="true"""").findAll(debug).count()
        assertEquals(1, cleartext)
        assertTrue(main.contains("""<base-config cleartextTrafficPermitted="false">"""))
        assertTrue(!main.contains("""cleartextTrafficPermitted="true""""))
    }
}
