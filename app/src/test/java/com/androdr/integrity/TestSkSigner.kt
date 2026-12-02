package com.androdr.integrity

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64

/**
 * Test-only SSHSIG signer that emits the same armor `ssh-keygen -Y sign` produces for an
 * `sk-ssh-ed25519@openssh.com` key, with every field under the test's control so each
 * negative case is a genuinely signed blob, not a hand-corrupted one. The private key comes
 * from a fixed seed, so output is deterministic.
 *
 * The real-YubiKey fixture in `release-sig/` guards against this signer and [SshSig] sharing
 * a misreading of the wire format.
 */
internal class TestSkSigner(
    seed: Byte = 7,
    val application: String = "ssh:androdr-release",
) {
    private val privateKey = Ed25519PrivateKeyParameters(ByteArray(32) { seed }, 0)
    private val rawPublicKey: ByteArray = privateKey.generatePublicKey().encoded

    /** The publickey string `sk-ssh-ed25519@openssh.com` ‖ pk ‖ application (an allowed-keys entry). */
    val publicKeyBlob: ByteArray = skKeyBlob(SK_TYPE)

    /** The publickey string of a plain `ssh-ed25519` key with the same raw key. */
    val plainPublicKeyBlob: ByteArray = ssh(PLAIN_TYPE) + ssh(rawPublicKey)

    /** Knobs for building a signature; the defaults produce a valid release signature. */
    data class Options(
        val namespace: String = NAMESPACE,
        val flags: Int = FLAG_UP or FLAG_UV,
        val counter: Int = 42,
        val hashAlg: String = "sha512",
        val magic: String = "SSHSIG",
        val version: Int = 1,
        val reserved: ByteArray = ByteArray(0),
        val pubKeyType: String = SK_TYPE,
        val sigKeyType: String = SK_TYPE,
        val pubKeyTrailing: ByteArray = ByteArray(0),
        val sigTrailing: ByteArray = ByteArray(0),
        val outerTrailing: ByteArray = ByteArray(0),
    )

    fun sign(message: ByteArray, options: Options = Options()): String = armor(blob(message, options))

    fun blob(message: ByteArray, o: Options = Options()): ByteArray {
        val signedData = signedData(o.magic, o.namespace, o.reserved, o.hashAlg, message)
        val counter = ByteBuffer.allocate(4).putInt(o.counter).array()
        val fidoMessage = sha256(application.toByteArray()) + byteArrayOf(o.flags.toByte()) +
            counter + sha256(signedData)
        val signature = ssh(o.sigKeyType) + ssh(ed25519(fidoMessage)) +
            byteArrayOf(o.flags.toByte()) + counter + o.sigTrailing
        val keyBlob = skKeyBlob(o.pubKeyType) + o.pubKeyTrailing
        return o.magic.toByteArray() + ByteBuffer.allocate(4).putInt(o.version).array() +
            ssh(keyBlob) + ssh(o.namespace) + ssh(o.reserved) + ssh(o.hashAlg) + ssh(signature) +
            o.outerTrailing
    }

    /** A genuine SSHSIG from a plain (non-FIDO) `ssh-ed25519` key: no flags, no counter. */
    fun signPlain(message: ByteArray, namespace: String = NAMESPACE): String {
        val signedData = signedData("SSHSIG", namespace, ByteArray(0), "sha512", message)
        val signature = ssh(PLAIN_TYPE) + ssh(ed25519(signedData))
        return armor(
            "SSHSIG".toByteArray() + ByteBuffer.allocate(4).putInt(1).array() +
                ssh(plainPublicKeyBlob) + ssh(namespace) + ssh(ByteArray(0)) + ssh("sha512") +
                ssh(signature)
        )
    }

    private fun skKeyBlob(type: String) = ssh(type) + ssh(rawPublicKey) + ssh(application)

    private fun signedData(magic: String, namespace: String, reserved: ByteArray, hashAlg: String, message: ByteArray) =
        magic.toByteArray() + ssh(namespace) + ssh(reserved) + ssh(hashAlg) + ssh(digest(hashAlg, message))

    private fun digest(hashAlg: String, message: ByteArray): ByteArray = when (hashAlg) {
        "sha256" -> sha256(message)
        else -> MessageDigest.getInstance("SHA-512").digest(message)
    }

    private fun ed25519(data: ByteArray): ByteArray =
        Ed25519Signer().run {
            init(true, privateKey)
            update(data, 0, data.size)
            generateSignature()
        }

    companion object {
        const val SK_TYPE = "sk-ssh-ed25519@openssh.com"
        const val PLAIN_TYPE = "ssh-ed25519"
        const val NAMESPACE = "androdr-intel-release"
        const val FLAG_UP = 0x01
        const val FLAG_UV = 0x04

        fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

        fun ssh(s: String): ByteArray = ssh(s.toByteArray())

        fun ssh(b: ByteArray): ByteArray = ByteBuffer.allocate(4).putInt(b.size).array() + b

        /** OpenSSH armor: 70-column base64 lines between the BEGIN/END markers, LF line ends. */
        fun armor(blob: ByteArray): String {
            val b64 = Base64.getEncoder().encodeToString(blob)
            val out = ByteArrayOutputStream()
            out.write("-----BEGIN SSH SIGNATURE-----\n".toByteArray())
            b64.chunked(70).forEach { out.write("$it\n".toByteArray()) }
            out.write("-----END SSH SIGNATURE-----\n".toByteArray())
            return out.toString(Charsets.US_ASCII.name())
        }
    }
}
