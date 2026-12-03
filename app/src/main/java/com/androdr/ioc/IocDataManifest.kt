package com.androdr.ioc

import android.util.Log
import com.androdr.integrity.IntegrityReason
import com.androdr.integrity.ManifestVerifier
import com.androdr.integrity.ReleaseCheck
import com.androdr.integrity.ReleaseGate
import com.androdr.integrity.ReleaseIndex
import com.androdr.integrity.ReleaseOutcome
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject
import javax.inject.Singleton

/**
 * The default rules repo. Fetchers never read this directly: they call [RulesRepoEndpoint.baseUrl],
 * one per build type (`src/release` returns this constant; `src/debug` lets the adversary harness
 * point a debug build at a local server). Manifest, files and release index cannot drift apart.
 */
const val RULES_REPO_BASE_URL = "https://raw.githubusercontent.com/android-sigma-rules/rules/main/"

/** Network seam: returns the body at [url], or null on any failure. */
fun interface RemoteText {
    suspend fun get(url: String): String?
}

/** Production fetcher: [SafeHttpFetch] with a [maxBytes] cap enforced while reading, 15 s timeout. */
class CappedRemoteText(private val maxBytes: Int) : RemoteText {
    override suspend fun get(url: String): String? =
        SafeHttpFetch.fetch(url, maxBytes = maxBytes, timeoutMs = TIMEOUT_MS)

    private companion object {
        const val TIMEOUT_MS = 15_000
    }
}

/**
 * Fail-closed verification of default-repo ioc-data YAML files against `ioc-data.sha256`.
 *
 * [verified] returns a file's content only when its SHA-256 equals the manifest entry.
 * A missing, unfetchable or empty/corrupt manifest means NO remote file is used.
 * The manifest is cached 10 minutes, and only when it parsed non-empty.
 *
 * The manifest itself is only trusted when its SHA-256 equals the entry in the signed release
 * index ([ReleaseGate]); a refused release or a mismatch yields no hashes at all. The cache is
 * valid only together with the index it was checked against.
 *
 * A manifest-listed file is remembered until [resetFileFailures] (IntelRefresher calls it as each
 * refresh starts) when it fails, and the failure kind decides [releaseCheck]: a body that never
 * arrived (fetch returned null or threw; the size cap is indistinguishable) is
 * [IntegrityReason.RELEASE_UNREACHABLE]; a body that arrived but mismatches its hash or exceeds
 * `maxChars` is [IntegrityReason.RELEASE_MISMATCH]. Both in one refresh: mismatch wins.
 */
@Singleton
class IocDataManifest(
    private val remote: RemoteText,
    private val releaseGate: ReleaseGate,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    @Inject constructor(releaseGate: ReleaseGate) : this(CappedRemoteText(MAX_FILE_BYTES), releaseGate)

    private val mutex = Mutex()
    private var cached: Map<String, String>? = null
    private var cachedIndex: ReleaseIndex? = null
    private var cachedAt = 0L
    private val unreachableFiles: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val mismatchedFiles: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /**
     * Evaluates the release and manifest now (cache-aware, like [verified]) and returns that
     * evaluation's own [ReleaseCheck], which a concurrent evaluation cannot overwrite. A verified
     * release still reports [IntegrityReason.RELEASE_MISMATCH] when a manifest-listed body arrived
     * but failed verification since the last [resetFileFailures], else
     * [IntegrityReason.RELEASE_UNREACHABLE] when one never arrived.
     */
    suspend fun releaseCheck(): ReleaseCheck {
        val check = evaluate().second
        val failure = when {
            check.reason != null -> null
            mismatchedFiles.isNotEmpty() -> IntegrityReason.RELEASE_MISMATCH
            unreachableFiles.isNotEmpty() -> IntegrityReason.RELEASE_UNREACHABLE
            else -> null
        } ?: return check
        Log.e(TAG, "signed ioc-data file failures: ${mismatchedFiles.size} mismatch, " +
            "${unreachableFiles.size} unreachable - $failure")
        return ReleaseCheck(failure, null)
    }

    /** Forgets the per-file failures recorded by [verified]; called as each refresh starts. */
    fun resetFileFailures() {
        unreachableFiles.clear()
        mismatchedFiles.clear()
    }

    /**
     * [path] is repo-relative, e.g. `ioc-data/c2-domains.yml`. Null = unusable, keep last good data.
     * A manifest-listed [path] that yields no usable body is recorded for [releaseCheck]: unreachable if
     * no body arrived (fetch failed or threw), mismatch if one arrived but was too large or did not match.
     */
    suspend fun verified(path: String, maxChars: Int = Int.MAX_VALUE): String? {
        val expected = expectedHash(path) ?: return null
        val body = fetchBody(path) ?: return null.also { unreachableFiles += path }
        val actual = ManifestVerifier.sha256(body)
        return when {
            body.length > maxChars -> {
                Log.w(TAG, "$path too large: ${body.length} chars, limit $maxChars")
                mismatchedFiles += path
                null
            }
            !actual.equals(expected, ignoreCase = true) -> {
                Log.e(TAG, "Integrity check FAILED for $path: expected=$expected actual=$actual - skipping")
                mismatchedFiles += path
                null
            }
            else -> body
        }
    }

    private suspend fun expectedHash(path: String): String? {
        val hashes = hashes()
        val expected = hashes[path]
        when {
            hashes.isEmpty() ->
                Log.e(TAG, "No usable hash manifest (ioc-data.sha256) - refusing unverified $path (fail closed)")
            expected == null -> Log.e(TAG, "No verified hash for $path - skipping (fail closed)")
        }
        return expected
    }

    @Suppress("TooGenericExceptionCaught")
    private suspend fun fetchBody(path: String): String? = try {
        remote.get("${RulesRepoEndpoint.baseUrl()}$path")
    } catch (c: CancellationException) {
        throw c
    } catch (e: Exception) {
        Log.w(TAG, "Fetch failed for $path: ${e.message}")
        null
    }

    private suspend fun hashes(): Map<String, String> = evaluate().first

    @Suppress("TooGenericExceptionCaught", "ReturnCount")
    private suspend fun evaluate(): Pair<Map<String, String>, ReleaseCheck> = mutex.withLock {
        val index = when (val outcome = releaseGate.current()) {
            is ReleaseOutcome.Refused -> {
                cached = null
                cachedIndex = null
                return@withLock refuse(outcome.reason)
            }
            is ReleaseOutcome.Verified -> outcome.index
        }
        cached?.let {
            if (cachedIndex == index && clock() - cachedAt < TTL_MS) return@withLock accept(index, it)
        }
        cached = null
        cachedIndex = null
        val body = try {
            remote.get("${RulesRepoEndpoint.baseUrl()}$MANIFEST_NAME")
        } catch (c: CancellationException) {
            throw c
        } catch (e: Exception) {
            Log.w(TAG, "Manifest fetch failed: ${e.message}")
            null
        } ?: return@withLock refuse(IntegrityReason.RELEASE_UNREACHABLE)
        releaseGate.checkManifest(index, MANIFEST_NAME, body)?.let { return@withLock refuse(it) }
        val parsed = ManifestVerifier.parse(body)
        if (parsed.isEmpty()) return@withLock refuse(IntegrityReason.RELEASE_MISMATCH)
        cached = parsed
        cachedIndex = index
        cachedAt = clock()
        accept(index, parsed)
    }

    private fun refuse(reason: IntegrityReason): Pair<Map<String, String>, ReleaseCheck> =
        emptyMap<String, String>() to ReleaseCheck(reason, null)

    private fun accept(index: ReleaseIndex, hashes: Map<String, String>): Pair<Map<String, String>, ReleaseCheck> =
        hashes to ReleaseCheck(null, index)

    companion object {
        private const val TAG = "IocDataManifest"
        private const val MANIFEST_NAME = "ioc-data.sha256"
        private const val TTL_MS = 10 * 60 * 1000L

        /** The 1 MB cap the ioc-data fetchers have always used. */
        private const val MAX_FILE_BYTES = 1_000_000
    }
}
