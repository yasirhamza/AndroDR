package com.androdr.ioc

import android.util.Log
import java.util.concurrent.TimeUnit

/**
 * Debug-only redirect of the default rules repo to a server on the device's loopback, so the
 * adversary harness can serve unsigned, tampered, rolled-back and mismatched releases (#238).
 * Only `http://127.0.0.1:<port>/` is accepted: even a debug build cannot be pointed at another
 * host. Read from a `debug.` system property, which the adb shell can set and apps can read.
 */
internal object RulesRepoOverride {
    const val PROPERTY = "debug.androdr.rules_base_url"
    private const val TAG = "RulesRepoOverride"
    private const val GETPROP = "/system/bin/getprop"
    private const val READ_TIMEOUT_S = 2L
    private const val MAX_PORT = 65535
    private val LOOPBACK = Regex("""http://127\.0\.0\.1:(\d{1,5})/""")

    /** The override URL for [value], or null when it is unset or not a loopback URL. */
    fun parse(value: String?): String? {
        val v = value?.trim().orEmpty()
        if (v.isEmpty()) return null
        val port = LOOPBACK.matchEntire(v)?.groupValues?.get(1)?.toIntOrNull()
        if (port == null || port !in 1..MAX_PORT) {
            Log.w(TAG, "Ignoring $PROPERTY: only http://127.0.0.1:<port>/ is accepted")
            return null
        }
        Log.w(TAG, "Default rules repo redirected to $v (debug build)")
        return v
    }

    /** The property's value, or null where there is no getprop (JVM unit tests) or it fails. */
    @Suppress("TooGenericExceptionCaught", "SwallowedException")
    fun read(): String? = try {
        val process = ProcessBuilder(GETPROP, PROPERTY).redirectErrorStream(true).start()
        val out = process.inputStream.bufferedReader().use { it.readText() }
        if (process.waitFor(READ_TIMEOUT_S, TimeUnit.SECONDS) && process.exitValue() == 0) out else null
    } catch (e: Exception) {
        null
    }
}
