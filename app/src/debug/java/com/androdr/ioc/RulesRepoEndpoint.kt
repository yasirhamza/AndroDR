package com.androdr.ioc

/**
 * Where the default rules repo is fetched from, in a debug build: [RULES_REPO_BASE_URL], unless
 * the adversary harness has pointed it at a local server with
 * `adb shell setprop debug.androdr.rules_base_url http://127.0.0.1:<port>/` (served to the host
 * through `adb reverse`). This file exists only in the debug source set; the release build's
 * copy returns the constant and has no override.
 */
object RulesRepoEndpoint {
    fun baseUrl(): String = RulesRepoOverride.parse(RulesRepoOverride.read()) ?: RULES_REPO_BASE_URL
}
