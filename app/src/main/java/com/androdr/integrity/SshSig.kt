package com.androdr.integrity

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.MessageDigest
import java.util.Base64

/**
 * Verifier for OpenSSH `SSHSIG` signatures (`ssh-keygen -Y sign`) made by a FIDO2
 * `sk-ssh-ed25519@openssh.com` key. Wire format per OpenSSH `PROTOCOL.sshsig` and
 * `PROTOCOL.u2f`. Pure: no I/O, no Android dependencies.
 *
 * Accepts only: magic `SSHSIG`, version 1, publickey and signature both of type
 * `sk-ssh-ed25519@openssh.com`, a publickey string byte-equal to one of the allowed keys
 * (application included) that is a valid Ed25519 point, an `ssh:` application, the expected
 * namespace, an empty reserved field (what OpenSSH writes), hash `sha512`, authenticator flags
 * with user-present and user-verified set, and no trailing bytes at any level. Everything else
 * is [Result.Invalid], including a corrupt allowed key; bad input never throws.
 */
object SshSig {

    sealed interface Result {
        data object Valid : Result

        /** [why] is a fixed internal label for logs; it never carries input bytes and never reaches the UI. */
        data class Invalid(val why: String) : Result
    }

    private const val SK_ED25519 = "sk-ssh-ed25519@openssh.com"
    private const val MAGIC = "SSHSIG"
    private const val VERSION = 1L
    private const val HASH_ALG = "sha512"
    private const val APPLICATION_PREFIX = "ssh:"
    private const val ED25519_KEY_LEN = 32
    private const val ED25519_SIG_LEN = 64
    private const val COUNTER_LEN = 4
    private const val FLAG_USER_PRESENT = 0x01
    private const val FLAG_USER_VERIFIED = 0x04
    private const val ARMOR_BEGIN = "-----BEGIN SSH SIGNATURE-----"
    private const val ARMOR_END = "-----END SSH SIGNATURE-----"

    /**
     * Verify [armored] over [message] under [namespace].
     * [allowedKeys]: raw SSH public key blobs (the base64-decoded `.pub` middle field).
     */
    fun verify(armored: String, message: ByteArray, namespace: String, allowedKeys: List<ByteArray>): Result =
        try {
            check(armored, message, namespace, allowedKeys)
            Result.Valid
        } catch (refusal: Refusal) {
            Result.Invalid(refusal.why)
        }

    /** A refusal with a fixed label. Never constructed with input-derived text. */
    private class Refusal(val why: String) : Exception(why)

    private fun refuse(why: String): Nothing = throw Refusal(why)

    private fun check(armored: String, message: ByteArray, namespace: String, allowedKeys: List<ByteArray>) {
        val outer = Reader(decodeArmor(armored))
        if (!outer.readRaw(MAGIC.length).contentEquals(ascii(MAGIC))) refuse("bad_magic")
        if (outer.readU32() != VERSION) refuse("bad_version")
        val publicKey = outer.readString()
        val sigNamespace = outer.readString()
        val reserved = outer.readString()
        val hashAlg = outer.readString()
        val signature = outer.readString()
        if (!outer.atEnd()) refuse("trailing_bytes")
        if (reserved.isNotEmpty()) refuse("bad_reserved")

        val key = Reader(publicKey)
        if (!key.readString().contentEquals(ascii(SK_ED25519))) refuse("wrong_key_type")
        val rawKey = key.readString()
        if (rawKey.size != ED25519_KEY_LEN) refuse("bad_key_length")
        val application = key.readString()
        if (!key.atEnd()) refuse("trailing_key_bytes")
        if (!startsWith(application, ascii(APPLICATION_PREFIX))) refuse("bad_application")
        if (allowedKeys.none { it.contentEquals(publicKey) }) refuse("key_not_allowed")

        if (!sigNamespace.contentEquals(namespace.toByteArray(Charsets.UTF_8))) refuse("wrong_namespace")
        if (!hashAlg.contentEquals(ascii(HASH_ALG))) refuse("bad_hash_alg")

        val sig = Reader(signature)
        if (!sig.readString().contentEquals(ascii(SK_ED25519))) refuse("wrong_sig_type")
        val ed25519Sig = sig.readString()
        if (ed25519Sig.size != ED25519_SIG_LEN) refuse("bad_sig_length")
        val flags = sig.readRaw(1)
        val counter = sig.readRaw(COUNTER_LEN)
        if (!sig.atEnd()) refuse("trailing_sig_bytes")
        val flagBits = flags[0].toInt()
        if (flagBits and FLAG_USER_PRESENT == 0) refuse("flags_missing_up")
        if (flagBits and FLAG_USER_VERIFIED == 0) refuse("flags_missing_uv")

        // SSHSIG signed data: MAGIC ‖ string(namespace) ‖ string(reserved) ‖ string(hash_alg) ‖ string(H(message))
        val signedData = ascii(MAGIC) + sshString(sigNamespace) + sshString(reserved) +
            sshString(hashAlg) + sshString(sha512(message))
        // What the authenticator signed: SHA-256(application) ‖ flags ‖ counter ‖ SHA-256(signed data)
        val fidoMessage = sha256(application) + flags + counter + sha256(signedData)

        val keyParams = try {
            Ed25519PublicKeyParameters(rawKey, 0)
        } catch (_: IllegalArgumentException) {
            refuse("bad_key")
        }
        val verifier = Ed25519Signer()
        verifier.init(false, keyParams)
        verifier.update(fidoMessage, 0, fidoMessage.size)
        if (!verifier.verifySignature(ed25519Sig)) refuse("bad_signature")
    }

    /** Base64 body between the armor markers; `\r` and surrounding whitespace are ignored. */
    private fun decodeArmor(armored: String): ByteArray {
        val lines = armored.replace("\r", "").trim().lines().map { it.trim() }
        if (lines.size < 2 || lines.first() != ARMOR_BEGIN || lines.last() != ARMOR_END) refuse("bad_armor")
        val body = lines.subList(1, lines.size - 1).joinToString("")
        if (body.isEmpty()) refuse("bad_armor")
        return try {
            Base64.getDecoder().decode(body)
        } catch (_: IllegalArgumentException) {
            refuse("bad_base64")
        }
    }

    /** Bounds-checked reader over SSH wire encoding. Any overrun refuses with `truncated`. */
    private class Reader(private val buf: ByteArray) {
        private var pos = 0

        fun atEnd(): Boolean = pos == buf.size

        fun readRaw(n: Int): ByteArray {
            if (n < 0 || n > buf.size - pos) refuse("truncated")
            return buf.copyOfRange(pos, pos + n).also { pos += n }
        }

        fun readU32(): Long =
            readRaw(4).fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xFF) }

        fun readString(): ByteArray {
            val len = readU32()
            if (len > buf.size - pos) refuse("truncated")
            return readRaw(len.toInt())
        }
    }

    private fun ascii(s: String): ByteArray = s.toByteArray(Charsets.US_ASCII)

    private fun startsWith(bytes: ByteArray, prefix: ByteArray): Boolean =
        bytes.size >= prefix.size && bytes.copyOfRange(0, prefix.size).contentEquals(prefix)

    private fun sshString(b: ByteArray): ByteArray {
        val len = b.size
        return byteArrayOf((len ushr 24).toByte(), (len ushr 16).toByte(), (len ushr 8).toByte(), len.toByte()) + b
    }

    private fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    private fun sha512(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(b)
}
