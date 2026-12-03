package com.androdr.ioc

/**
 * Where the default rules repo is fetched from, in a release build: always the pinned
 * [RULES_REPO_BASE_URL]. There is no override of any kind in this build type; the debug
 * build's copy of this object (`src/debug`) is the only one that can be redirected.
 * `RulesRepoEndpointReleaseTest` (testRelease) gates both facts.
 */
object RulesRepoEndpoint {
    fun baseUrl(): String = RULES_REPO_BASE_URL
}
