package com.androdr.integrity

import android.util.Log
import com.androdr.BuildConfig
import com.androdr.ioc.RemoteText
import com.androdr.ioc.RulesRepoEndpoint
import com.androdr.ioc.SafeHttpFetch
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import javax.inject.Inject
import javax.inject.Singleton

/** Why remote default-repo content was refused. [code] is the stable label stored/shown. */
enum class IntegrityReason(val code: String) {
    SIGNATURE_INVALID("signature_invalid"),
    ROLLBACK_REFUSED("rollback_refused"),
    RELEASE_UNREACHABLE("release_unreachable"),
    RELEASE_MISMATCH("release_mismatch");

    /**
     * Reasons that indicate tampering or replay rather than a flaky network. Metadata only: the alarm
     * for every integrity reason waits until it is re-observed 1 h after it began (IntegrityStatus),
     * since CDN skew mimics these too.
     */
    val securityClass: Boolean get() = this == SIGNATURE_INVALID || this == ROLLBACK_REFUSED
}

sealed interface ReleaseOutcome {
    data class Verified(val index: ReleaseIndex) : ReleaseOutcome
    data class Refused(val reason: IntegrityReason) : ReleaseOutcome
}

/**
 * One feed's latest default-repo evaluation, published atomically. Success is `ReleaseCheck(null, index)`,
 * failure `ReleaseCheck(reason, null)`; a feed that has not evaluated yet holds no check at all (null).
 */
data class ReleaseCheck(val reason: IntegrityReason?, val index: ReleaseIndex?)

/** What the default-repo fetchers need from the signed release; [SignedReleaseVerifier] is the one implementation. */
interface ReleaseGate {
    suspend fun current(): ReleaseOutcome

    /** Null when [manifestBody]'s SHA-256 matches the verified [index] entry for [name]. */
    fun checkManifest(index: ReleaseIndex, name: String, manifestBody: String): IntegrityReason?
}

/** Production fetcher for the release files: [SafeHttpFetch] with a 4 KB cap, enforced while reading. */
object ReleaseRemoteText : RemoteText {
    internal const val MAX_BYTES = 4096
    private const val TIMEOUT_MS = 15_000
    override suspend fun get(url: String): String? =
        SafeHttpFetch.fetch(url, maxBytes = MAX_BYTES, timeoutMs = TIMEOUT_MS)
}

/**
 * Fetches `release.json` + `release.json.sig`, verifies the signature against the baked-in keys,
 * and enforces the rollback floor `max(persisted, buildMin)`.
 *
 * [current] never raises the floor; [commit] does, and is called only once both manifests the
 * release covers have matched ([checkManifest]). Only a [ReleaseOutcome.Verified] result is cached.
 */
@Singleton
class SignedReleaseVerifier(
    private val remote: RemoteText,
    private val floorStore: ReleaseFloorStore,
    private val keys: List<ByteArray>,
    private val buildMin: Long,
    private val clock: () -> Long = System::currentTimeMillis,
) : ReleaseGate {
    @Inject constructor(floorStore: ReleaseFloorStore) : this(
        ReleaseRemoteText, floorStore, ReleaseKeys.blobs(), BuildConfig.MIN_RELEASE_VERSION, System::currentTimeMillis,
    )

    private val mutex = Mutex()
    private var cached: ReleaseOutcome.Verified? = null
    private var cachedAt = 0L

    override suspend fun current(): ReleaseOutcome = mutex.withLock {
        cached?.let { if (clock() - cachedAt < TTL_MS) return it }
        cached = null
        val outcome = fetchAndVerify()
        if (outcome is ReleaseOutcome.Verified) {
            cached = outcome
            cachedAt = clock()
        } else {
            Log.w(TAG, "Release refused: ${(outcome as ReleaseOutcome.Refused).reason.code}")
        }
        outcome
    }

    override fun checkManifest(index: ReleaseIndex, name: String, manifestBody: String): IntegrityReason? {
        val expected = index.manifestHashes[name]
        return if (expected != null && ManifestVerifier.sha256(manifestBody).equals(expected, ignoreCase = true)) {
            null
        } else {
            IntegrityReason.RELEASE_MISMATCH
        }
    }

    /** Raises the persisted floor to [index]'s version. Call only after every covered manifest matched. */
    suspend fun commit(index: ReleaseIndex) = floorStore.raiseTo(index.version)

    @Suppress("ReturnCount")
    private suspend fun fetchAndVerify(): ReleaseOutcome {
        val body = fetch(INDEX_FILE) ?: return refused(IntegrityReason.RELEASE_UNREACHABLE)
        val sig = fetch(SIG_FILE) ?: return refused(IntegrityReason.RELEASE_UNREACHABLE)
        val bodyBytes = body.toByteArray(Charsets.UTF_8)
        if (bodyBytes.size > ReleaseRemoteText.MAX_BYTES || sig.length > ReleaseRemoteText.MAX_BYTES) {
            return refused(IntegrityReason.RELEASE_UNREACHABLE)
        }
        if (SshSig.verify(sig, bodyBytes, NAMESPACE, keys) !is SshSig.Result.Valid) {
            return refused(IntegrityReason.SIGNATURE_INVALID)
        }
        val index = ReleaseIndex.parse(bodyBytes) ?: return refused(IntegrityReason.SIGNATURE_INVALID)
        val floor = maxOf(floorStore.get(), buildMin)
        if (index.version < floor) return refused(IntegrityReason.ROLLBACK_REFUSED)
        return ReleaseOutcome.Verified(index)
    }

    private fun refused(reason: IntegrityReason) = ReleaseOutcome.Refused(reason)

    @Suppress("TooGenericExceptionCaught")
    private suspend fun fetch(file: String): String? = try {
        remote.get("${RulesRepoEndpoint.baseUrl()}$file")
    } catch (c: CancellationException) {
        throw c
    } catch (e: Exception) {
        Log.w(TAG, "Fetch failed for $file: ${e.message}")
        null
    }

    companion object {
        private const val TAG = "SignedReleaseVerifier"
        private const val TTL_MS = 10 * 60 * 1000L
        private const val NAMESPACE = "androdr-intel-release"
        private const val INDEX_FILE = "release.json"
        private const val SIG_FILE = "release.json.sig"
    }
}
