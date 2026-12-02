package com.androdr.sigma

import android.util.Log
import com.androdr.data.repo.SettingsRepository
import com.androdr.integrity.IntegrityReason
import com.androdr.integrity.ManifestVerifier
import com.androdr.integrity.ReleaseCheck
import com.androdr.integrity.ReleaseGate
import com.androdr.integrity.ReleaseIndex
import com.androdr.integrity.ReleaseOutcome
import com.androdr.util.readTextCapped
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Fetches SIGMA rules from the default public repo and any custom rule URLs
 * configured in settings. Returns parsed rules for [SigmaRuleEngine.setRemoteRules].
 */
@Singleton
class SigmaRuleFeed(
    private val settingsRepository: SettingsRepository,
    private val releaseGate: ReleaseGate,
    private val textFetcher: TextFetcher,
) {
    @Inject constructor(settingsRepository: SettingsRepository, releaseGate: ReleaseGate) :
        this(settingsRepository, releaseGate, HttpTextFetcher)

    /** Blocking network seam: the body at a URL, or null on any failure. */
    fun interface TextFetcher {
        fun get(url: String): String?
    }

    /** The most recent [fetch]'s default-repo evaluation (custom URLs never affect it); null until the first one. */
    @Volatile
    var lastRelease: ReleaseCheck? = null
        private set

    /**
     * Remote rule files the most recent [fetch] verified but could not read (#288).
     *
     * Each one is a rule this build is missing -- usually a rule written against a
     * newer rules schema than this binary understands. Kept so a scan can say so in
     * its report instead of the loss living only in a log line. Replaced wholesale
     * by every fetch that completes.
     */
    @Volatile
    var lastRejected: List<RejectedRuleFile> = emptyList()
        private set

    /** The remote rules only; see [fetchWithRelease]. */
    suspend fun fetch(): List<SigmaRule> = fetchWithRelease().first

    /**
     * [fetch], plus the default-repo [ReleaseCheck] made by THIS fetch. Callers that act on the
     * check (the refresher's health row and floor commit) use this pair rather than [lastRelease],
     * which a concurrent fetch may have overwritten.
     */
    @Suppress("TooGenericExceptionCaught")
    suspend fun fetchWithRelease(): Pair<List<SigmaRule>, ReleaseCheck> = withContext(Dispatchers.IO) {
        val allRules = mutableListOf<SigmaRule>()
        val allRejected = mutableListOf<RejectedRuleFile>()

        // Default public repo — only under a verified signed release, and manifest REQUIRED
        // (fail closed if absent). Custom URLs below are independent of the release.
        val release = when (val outcome = releaseGate.current()) {
            is ReleaseOutcome.Refused -> {
                Log.e(TAG, "Default rules refused: ${outcome.reason.code}")
                ReleaseCheck(outcome.reason, null)
            }
            is ReleaseOutcome.Verified -> {
                val fetched = fetchFromRepo(DEFAULT_BASE_URL, requireManifest = true, release = outcome.index)
                allRules.addAll(fetched.rules)
                allRejected.addAll(fetched.rejected)
                ReleaseCheck(fetched.integrity, if (fetched.integrity == null) outcome.index else null)
            }
        }
        lastRelease = release

        // Custom rule URLs from settings
        @Suppress("TooGenericExceptionCaught", "SwallowedException")
        val customUrls = try {
            settingsRepository.getCustomRuleUrlsList()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to read custom rule URLs: ${e.message}")
            emptyList()
        }
        val failedUrls = mutableListOf<String>()
        for (url in customUrls) {
            val baseUrl = if (url.endsWith("/")) url else "$url/"
            // Custom feeds are user-chosen and may not ship a hash manifest; stay lenient.
            val fetched = fetchFromRepo(baseUrl, requireManifest = false)
            if (fetched.rules.isEmpty()) failedUrls.add(url)
            allRules.addAll(fetched.rules)
            allRejected.addAll(fetched.rejected)
        }

        if (failedUrls.isNotEmpty()) {
            Log.e(TAG, "Failed to fetch from ${failedUrls.size} custom rule URL(s): $failedUrls")
        }
        Log.i(TAG, "Fetched ${allRules.size} remote SIGMA rules from ${1 + customUrls.size} source(s)" +
            if (allRejected.isEmpty()) "" else ", ${allRejected.size} rejected")
        lastRejected = allRejected
        allRules to release
    }

    @Suppress("TooGenericExceptionCaught", "ReturnCount")
    private fun fetchFromRepo(baseUrl: String, requireManifest: Boolean, release: ReleaseIndex? = null): RuleFetch {
        val rules = mutableListOf<SigmaRule>()
        val rejected = mutableListOf<RejectedRuleFile>()
        // For the default repo (release != null) every early exit is an integrity failure, not a success.
        val unreachable = if (release != null) IntegrityReason.RELEASE_UNREACHABLE else null
        try {
            val manifest = textFetcher.get("${baseUrl}rules.txt")
                ?: return RuleFetch(emptyList(), emptyList(), unreachable)
            val ruleFiles = parseManifest(manifest)

            val hashManifest = textFetcher.get("${baseUrl}rules.sha256")
            if (release != null) {
                if (hashManifest == null) return RuleFetch(emptyList(), emptyList(), unreachable)
                releaseGate.checkManifest(release, "rules.sha256", hashManifest)?.let {
                    Log.e(TAG, "rules.sha256 does not match the signed release - refusing default rules")
                    return RuleFetch(emptyList(), emptyList(), it)
                }
            }
            val expectedHashes = if (hashManifest != null) ManifestVerifier.parse(hashManifest) else emptyMap()
            // Fail CLOSED for the trusted default repo: no usable hash manifest means
            // we cannot verify integrity, so we ship nothing rather than accept
            // unverified rules. This covers BOTH a missing/unfetchable rules.sha256
            // AND a present-but-unparseable one (an attacker who can tamper with the
            // channel could otherwise drop OR corrupt rules.sha256 to disable the
            // check — a corrupt manifest parses to an empty map, so guard on that).
            if (expectedHashes.isEmpty() && requireManifest) {
                Log.e(TAG, "No usable hash manifest (rules.sha256) for $baseUrl — " +
                    "refusing to load unverified rules (fail closed)")
                // Under a release this body already matched the signed hash, so empty means a bad publish.
                return RuleFetch(
                    emptyList(), emptyList(),
                    if (release != null) IntegrityReason.RELEASE_MISMATCH else null,
                )
            }

            // Streamed: each body is verified, parsed and released before the next is
            // fetched, so peak memory is one file, not the whole feed.
            val fetched = ruleFiles.asSequence()
                .mapNotNull { file -> textFetcher.get("$baseUrl$file")?.let { file to it } }
            val loaded = loadRuleFiles(fetched, expectedHashes, requireManifest)
            rules.addAll(loaded.rules)
            rejected.addAll(loaded.rejected)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to fetch rules from $baseUrl: ${e.message}")
            return RuleFetch(rules, rejected, unreachable)
        }
        return RuleFetch(rules, rejected)
    }

    /** Outcome of the per-file integrity decision. */
    sealed interface RuleFileDecision {
        object Accept : RuleFileDecision
        data class Skip(val reason: String) : RuleFileDecision
    }

    /** A remote rule file that passed integrity checks and could not be read by this build. */
    data class RejectedRuleFile(
        val file: String,
        /** The `id:` the file declares, when it can be read without parsing the rule. */
        val ruleId: String?,
        val reason: String,
    )

    /**
     * What one repository yielded: the rules it loaded and the files it could not.
     * [integrity] is non-null only when a default-repo fetch was refused or did not complete.
     */
    data class RuleFetch(
        val rules: List<SigmaRule>,
        val rejected: List<RejectedRuleFile>,
        val integrity: IntegrityReason? = null,
    )

    /** Production fetcher: plain HTTPS GET, 10 s timeouts, no redirects, 500 KB streaming cap. */
    private object HttpTextFetcher : TextFetcher {
    @Suppress("TooGenericExceptionCaught")
    override fun get(url: String): String? {
        val conn = try {
            URL(url).openConnection() as HttpURLConnection
        } catch (e: Exception) {
            Log.w(TAG, "Failed to open connection to $url: ${e.message}")
            return null
        }
        return try {
            conn.connectTimeout = TIMEOUT_MS
            conn.readTimeout = TIMEOUT_MS
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("User-Agent", "AndroDR/1.0")
            if (conn.responseCode == HttpURLConnection.HTTP_OK) {
                // Streaming cap: stops reading past the limit instead of buffering first.
                conn.inputStream.bufferedReader().use { it.readTextCapped(MAX_RESPONSE_SIZE) }
            } else {
                null
            }
        } catch (e: Exception) {
            Log.w(TAG, "HTTP fetch failed for $url: ${e.message}")
            null
        } finally {
            conn.disconnect()
        }
    }
    }

    companion object {
        private const val TAG = "SigmaRuleFeed"
        private const val DEFAULT_BASE_URL =
            "https://raw.githubusercontent.com/android-sigma-rules/rules/main/"
        private const val TIMEOUT_MS = 10_000
        private const val MAX_RESPONSE_SIZE = 500_000 // 500 KB per rule file
        private const val TOO_DEEP = "nested too deeply to parse"

        /** Parse a rules.txt manifest into a list of .yml file paths. */
        fun parseManifest(manifest: String): List<String> =
            manifest.lines()
                .map { it.trim() }
                .filter { it.endsWith(".yml") && !it.startsWith("#") }

        /**
         * Verifies and parses each fetched file, independently (#288).
         *
         * The parser throws [SigmaRuleParseException] for a rule it refuses to guess
         * about. That used to escape the loop into the fetch's outer catch, so one
         * unreadable file silently dropped every rule after it -- fleet-wide, since
         * rules ship from the rules repo without an app release. Now it costs that one
         * file, which is reported. A file the parser returns null for (not a rule at
         * all) is dropped quietly, as it always was; a file failing the integrity
         * check is dropped and logged -- a publishing error, gated in CI, not a gap in
         * what this build can read.
         */
        fun loadRuleFiles(
            files: Sequence<Pair<String, String>>,
            expectedHashes: Map<String, String>,
            requireManifest: Boolean,
        ): RuleFetch {
            val rules = mutableListOf<SigmaRule>()
            val rejected = mutableListOf<RejectedRuleFile>()
            for ((file, yaml) in files) {
                when (val decision = decideRuleFile(file, yaml, expectedHashes, requireManifest)) {
                    is RuleFileDecision.Skip -> Log.e(TAG, decision.reason)
                    is RuleFileDecision.Accept -> try {
                        SigmaRuleParser.parse(yaml)?.let { rules.add(it) }
                    } catch (e: SigmaRuleParseException) {
                        Log.e(TAG, "Rejected remote rule $file: ${e.message}")
                        rejected.add(RejectedRuleFile(file, declaredId(yaml), e.message ?: "unreadable"))
                    } catch (e: StackOverflowError) {
                        // snakeyaml-engine composes nodes recursively with no depth
                        // limit, so a few thousand nested brackets -- kilobytes, well
                        // inside the fetch cap -- overflow the parse stack. An Error
                        // passes every `catch (e: Exception)` above this loop, up to
                        // the scan coroutine; cost the one file instead (PASTA F-006).
                        Log.e(TAG, "Rejected remote rule $file: $TOO_DEEP")
                        rejected.add(RejectedRuleFile(file, declaredId(yaml), TOO_DEEP))
                    }
                }
            }
            return RuleFetch(rules, rejected)
        }

        private val DECLARED_ID = Regex("""(?m)^id:\s*['"]?([A-Za-z0-9._-]+)""")

        /** The rule id a file declares, read without trusting the rest of it. */
        internal fun declaredId(yaml: String): String? = DECLARED_ID.find(yaml)?.groupValues?.get(1)

        /**
         * Pure integrity decision for a single fetched rule file. Kept separate
         * from the network glue so the fail-closed behaviour is unit-tested.
         *
         * Three cases:
         *  1. File has a hash in the map → content must match it (else Skip),
         *     independent of [requireManifest].
         *  2. File is not in the map — either the map is empty (missing or corrupt
         *     rules.sha256) or the manifest lists other files but not this one →
         *     Skip when [requireManifest] (default repo: unverified is untrusted),
         *     Accept when not (custom feeds may ship no manifest at all).
         *
         * fetchFromRepo additionally aborts the whole repo up front when the map
         * is empty and a manifest is required; this function stays correct on its
         * own regardless of that caller guard.
         */
        fun decideRuleFile(
            file: String,
            yaml: String,
            expectedHashes: Map<String, String>,
            requireManifest: Boolean,
        ): RuleFileDecision {
            val expected = expectedHashes[file]
            if (expected == null) {
                return if (requireManifest) {
                    RuleFileDecision.Skip("No verified hash for $file — skipping (fail closed)")
                } else {
                    RuleFileDecision.Accept
                }
            }
            val actual = ManifestVerifier.sha256(yaml)
            return if (actual.equals(expected, ignoreCase = true)) {
                RuleFileDecision.Accept
            } else {
                RuleFileDecision.Skip(
                    "Integrity check FAILED for $file: expected=$expected actual=$actual — skipping",
                )
            }
        }
    }
}
