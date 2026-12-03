package com.androdr.sigma

import android.util.Log
import com.androdr.data.repo.SettingsRepository
import com.androdr.integrity.IntegrityReason
import com.androdr.integrity.ManifestVerifier
import com.androdr.integrity.ReleaseCheck
import com.androdr.integrity.ReleaseGate
import com.androdr.integrity.ReleaseIndex
import com.androdr.integrity.ReleaseOutcome
import com.androdr.ioc.RulesRepoEndpoint
import com.androdr.util.readTextCapped
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Fetches SIGMA rules from the default public repo and any custom rule URLs
 * configured in settings. Returns them, by source, for [SigmaRuleEngine.setRemoteRules].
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

    /**
     * One repository's rules, and the files it verified but could not read (#288). Each one is a
     * rule this build is missing -- usually a rule written against a newer rules schema than this
     * binary understands -- kept so a scan can say so in its report.
     */
    data class RuleSet(val rules: List<SigmaRule>, val rejected: List<RejectedRuleFile>)

    /**
     * What one [fetch] yielded, default repo and custom URLs kept apart: a refused default repo
     * must not cost the engine its last verified default rules, and custom rules may not replace
     * bundled or default-repo ids (both enforced by [SigmaRuleEngine.setRemoteRules]).
     */
    data class RemoteRules(
        /** Verified default-repo rules; null when this fetch loaded none (keep the last good set). */
        val default: RuleSet?,
        val custom: RuleSet,
        /** This fetch's own default-repo check; custom URLs never affect it. */
        val release: ReleaseCheck,
    ) {
        val all: List<SigmaRule> get() = default?.rules.orEmpty() + custom.rules
    }

    /**
     * Fetches the default repo (only under a verified signed release) and every custom rule URL.
     * The returned [RemoteRules.release] is this fetch's own check, which a concurrent fetch
     * cannot overwrite.
     */
    @Suppress("TooGenericExceptionCaught")
    suspend fun fetch(): RemoteRules = withContext(Dispatchers.IO) {
        val (default, release) = when (val outcome = releaseGate.current()) {
            is ReleaseOutcome.Refused -> {
                Log.e(TAG, "Default rules refused: ${outcome.reason.code}")
                null to ReleaseCheck(outcome.reason, null)
            }
            is ReleaseOutcome.Verified -> {
                val fetched = fetchDefault(outcome.index)
                val rules = RuleSet(fetched.rules, fetched.rejected).takeIf { fetched.rules.isNotEmpty() }
                rules to ReleaseCheck(fetched.integrity, if (fetched.integrity == null) outcome.index else null)
            }
        }

        // Custom rule URLs from settings: user-chosen, unsigned, independent of the release.
        @Suppress("SwallowedException")
        val customUrls = try {
            settingsRepository.getCustomRuleUrlsList()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to read custom rule URLs: ${e.message}")
            emptyList()
        }
        val customRules = mutableListOf<SigmaRule>()
        val customRejected = mutableListOf<RejectedRuleFile>()
        val failedUrls = mutableListOf<String>()
        for (url in customUrls) {
            val baseUrl = if (url.endsWith("/")) url else "$url/"
            // Custom feeds may not ship a hash manifest; stay lenient.
            val fetched = fetchCustom(baseUrl)
            if (fetched.rules.isEmpty()) failedUrls.add(url)
            customRules.addAll(fetched.rules)
            customRejected.addAll(fetched.rejected)
        }

        if (failedUrls.isNotEmpty()) {
            Log.e(TAG, "Failed to fetch from ${failedUrls.size} custom rule URL(s): $failedUrls")
        }
        val result = RemoteRules(default, RuleSet(customRules, customRejected), release)
        Log.i(TAG, "Fetched ${result.all.size} remote SIGMA rules from ${1 + customUrls.size} source(s)")
        result
    }

    /**
     * The default repo under a verified [release]. The rule file list is the keys of the signed
     * `rules.sha256`; the unsigned `rules.txt` is never read here, so it cannot strip a rule. Every
     * listed file must be fetched, match, and parse as a rule (the files that did verify still load).
     * A body that never arrived (the fetcher returns null for an unreadable or oversized body, which
     * is indistinguishable, or throws) makes the fetch [IntegrityReason.RELEASE_UNREACHABLE]; a body
     * that arrived but mismatches or is not a rule makes it [IntegrityReason.RELEASE_MISMATCH],
     * which wins when both happen. A rule the parser
     * refuses as newer than this build is a #288 rejection, not a mismatch.
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount")
    private fun fetchDefault(release: ReleaseIndex): RuleFetch {
        val baseUrl = RulesRepoEndpoint.baseUrl()
        return try {
            val hashManifest = textFetcher.get("${baseUrl}rules.sha256")
                ?: return RuleFetch(emptyList(), emptyList(), IntegrityReason.RELEASE_UNREACHABLE)
            releaseGate.checkManifest(release, "rules.sha256", hashManifest)?.let {
                Log.e(TAG, "rules.sha256 does not match the signed release - refusing default rules")
                return RuleFetch(emptyList(), emptyList(), it)
            }
            val expectedHashes = ManifestVerifier.parse(hashManifest)
            // This body matched the signed hash, so an empty or unparseable one is a bad publish.
            if (expectedHashes.isEmpty()) {
                Log.e(TAG, "Signed rules.sha256 lists no rules - refusing default rules")
                return RuleFetch(emptyList(), emptyList(), IntegrityReason.RELEASE_MISMATCH)
            }
            val unfetched = mutableListOf<String>()
            // Streamed: each body is verified, parsed and released before the next is fetched.
            val fetched = expectedHashes.keys.asSequence().mapNotNull { file ->
                textFetcher.get("$baseUrl$file")?.let { file to it } ?: null.also { unfetched += file }
            }
            val loaded = loadRuleFiles(fetched, expectedHashes, requireManifest = true)
            val bad = loaded.skipped > 0 || loaded.notRules > 0
            if (unfetched.isEmpty() && !bad) {
                loaded
            } else {
                val reason = if (bad) IntegrityReason.RELEASE_MISMATCH else IntegrityReason.RELEASE_UNREACHABLE
                Log.e(TAG, "Signed rule files failed: ${unfetched.size} unfetchable (incl. oversized), " +
                    "${loaded.skipped} hash mismatch, ${loaded.notRules} not a rule - $reason")
                loaded.copy(integrity = reason)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to fetch default rules: ${e.message}")
            RuleFetch(emptyList(), emptyList(), IntegrityReason.RELEASE_UNREACHABLE)
        }
    }

    /** A user-configured rule URL: `rules.txt` lists the files; `rules.sha256`, if present, is enforced per file. */
    @Suppress("TooGenericExceptionCaught", "ReturnCount")
    private fun fetchCustom(baseUrl: String): RuleFetch {
        try {
            val manifest = textFetcher.get("${baseUrl}rules.txt") ?: return RuleFetch(emptyList(), emptyList())
            val ruleFiles = parseManifest(manifest)
            val hashManifest = textFetcher.get("${baseUrl}rules.sha256")
            val expectedHashes = if (hashManifest != null) ManifestVerifier.parse(hashManifest) else emptyMap()
            val fetched = ruleFiles.asSequence()
                .mapNotNull { file -> textFetcher.get("$baseUrl$file")?.let { file to it } }
            return loadRuleFiles(fetched, expectedHashes, requireManifest = false)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to fetch rules from $baseUrl: ${e.message}")
            return RuleFetch(emptyList(), emptyList())
        }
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
     * What one repository yielded: the rules it loaded and the files it could not. [skipped] counts
     * files dropped by the integrity check, [notRules] files that parsed as no rule at all (a
     * newer-schema rule the parser refuses is [rejected] instead, #288). [integrity] is non-null
     * only when a default-repo fetch was refused or did not complete.
     */
    data class RuleFetch(
        val rules: List<SigmaRule>,
        val rejected: List<RejectedRuleFile>,
        val integrity: IntegrityReason? = null,
        val skipped: Int = 0,
        val notRules: Int = 0,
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
            var skipped = 0
            var notRules = 0
            for ((file, yaml) in files) {
                when (val decision = decideRuleFile(file, yaml, expectedHashes, requireManifest)) {
                    is RuleFileDecision.Skip -> {
                        Log.e(TAG, decision.reason)
                        skipped++
                    }
                    is RuleFileDecision.Accept -> try {
                        val rule = SigmaRuleParser.parse(yaml)
                        if (rule != null) rules.add(rule) else notRules++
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
            return RuleFetch(rules, rejected, skipped = skipped, notRules = notRules)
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
         * fetchDefault additionally aborts the whole repo up front when the map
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
