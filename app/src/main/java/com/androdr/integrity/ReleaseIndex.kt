package com.androdr.integrity

import org.json.JSONObject

/** The signed `release.json`: a monotonic [version] and the SHA-256 of each delivered manifest. */
data class ReleaseIndex(val version: Long, val manifestHashes: Map<String, String>) {
    /** Whether [body]'s SHA-256 (over its UTF-8 bytes) equals this index's entry for manifest [name]. */
    fun matches(name: String, body: String): Boolean {
        val expected = manifestHashes[name] ?: return false
        return ManifestVerifier.sha256(body).equals(expected, ignoreCase = true)
    }

    companion object {
        private const val FORMAT = 1
        private val TOP_KEYS = setOf("format", "version", "manifests")
        private val MANIFEST_NAMES = setOf("rules.sha256", "ioc-data.sha256")
        private val SHA256_HEX = Regex("[0-9a-f]{64}")

        /** Parses the exact signed bytes. Null for any deviation from format 1, however well signed. */
        @Suppress("TooGenericExceptionCaught", "ReturnCount", "SwallowedException")
        fun parse(bytes: ByteArray): ReleaseIndex? {
            return try {
                val root = JSONObject(String(bytes, Charsets.UTF_8))
                if (root.keys().asSequence().toSet() != TOP_KEYS) return null
                if (root.get("format").asInteger() != FORMAT.toLong()) return null
                val version = root.get("version").asInteger()?.takeIf { it > 0 } ?: return null
                val manifests = root.get("manifests") as? JSONObject ?: return null
                if (manifests.keys().asSequence().toSet() != MANIFEST_NAMES) return null
                val hashes = MANIFEST_NAMES.associateWith { name ->
                    (manifests.get(name) as? String)?.takeIf { SHA256_HEX.matches(it) } ?: return null
                }
                ReleaseIndex(version, hashes)
            } catch (e: Exception) {
                null
            }
        }

        /** Whole JSON numbers only: a float, string or boolean is not an integer. */
        private fun Any.asInteger(): Long? = when (this) {
            is Int -> toLong()
            is Long -> this
            else -> null
        }
    }
}
