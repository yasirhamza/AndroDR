package com.androdr.integrity

import com.androdr.ioc.IocDataManifest
import com.androdr.ioc.RemoteText

/**
 * Test double for [ReleaseGate].
 *
 * Default: [strict] = false, so every manifest body "matches" the verified [outcome]; existing
 * feed tests serve arbitrary manifests and assert on the feed's own behaviour. With
 * [strict] = true the body's SHA-256 must equal the index entry, as the real verifier requires.
 */
class FakeReleaseGate(
    var outcome: ReleaseOutcome = ReleaseOutcome.Verified(DEFAULT_INDEX),
    private val strict: Boolean = false,
) : ReleaseGate {
    var currentCalls = 0
        private set

    override suspend fun current(): ReleaseOutcome { currentCalls++; return outcome }

    override fun checkManifest(index: ReleaseIndex, name: String, manifestBody: String): IntegrityReason? {
        if (!strict) return null
        val expected = index.manifestHashes[name]
        return if (expected != null && ManifestVerifier.sha256(manifestBody).equals(expected, true)) {
            null
        } else {
            IntegrityReason.RELEASE_MISMATCH
        }
    }

    companion object {
        private val ZERO = "0".repeat(64)
        val DEFAULT_INDEX = ReleaseIndex(1, mapOf("rules.sha256" to ZERO, "ioc-data.sha256" to ZERO))
        fun refusing(reason: IntegrityReason = IntegrityReason.RELEASE_UNREACHABLE) =
            FakeReleaseGate(ReleaseOutcome.Refused(reason))
        fun indexFor(rulesManifest: String, iocManifest: String, version: Long = 1) = ReleaseIndex(
            version,
            mapOf(
                "rules.sha256" to ManifestVerifier.sha256(rulesManifest),
                "ioc-data.sha256" to ManifestVerifier.sha256(iocManifest),
            ),
        )
    }
}

/** A manifest that never touches the network: for tests that construct a feed but do not refresh. */
fun offlineIocManifest() = IocDataManifest(RemoteText { null }, FakeReleaseGate.refusing())
