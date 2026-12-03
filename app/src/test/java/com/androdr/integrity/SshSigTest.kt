package com.androdr.integrity

import com.androdr.integrity.TestSkSigner.Companion.FLAG_UP
import com.androdr.integrity.TestSkSigner.Companion.FLAG_UV
import com.androdr.integrity.TestSkSigner.Companion.NAMESPACE
import com.androdr.integrity.TestSkSigner.Options
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class SshSigTest {

    private val signer = TestSkSigner()
    private val message = resource("yubikey-release.json")
    private val allowed = listOf(signer.publicKeyBlob)

    private fun resource(name: String): ByteArray =
        checkNotNull(javaClass.getResourceAsStream("/release-sig/$name")) { "missing fixture $name" }
            .use { it.readBytes() }

    private fun pubKeyBlob(pubLine: String): ByteArray = Base64.getDecoder().decode(pubLine.trim().split(" ")[1])

    private val yubikeySig = String(resource("yubikey-release.json.sig"), Charsets.US_ASCII)
    private val yubikeyKey = pubKeyBlob(String(resource("yubikey-primary.pub"), Charsets.US_ASCII))

    private fun verify(
        armored: String,
        msg: ByteArray = message,
        namespace: String = NAMESPACE,
        keys: List<ByteArray> = allowed,
    ): SshSig.Result = SshSig.verify(armored, msg, namespace, keys)

    private fun assertInvalid(expectedWhy: String?, result: SshSig.Result) {
        assertTrue("expected Invalid, got $result", result is SshSig.Result.Invalid)
        val why = (result as SshSig.Result.Invalid).why
        assertTrue("why must be a fixed label, got '$why'", Regex("^[a-z0-9_]+$").matches(why))
        if (expectedWhy != null) assertEquals(expectedWhy, why)
    }

    // --- valid signatures ---

    @Test
    fun `valid sk signature verifies`() {
        assertEquals(SshSig.Result.Valid, verify(signer.sign(message)))
    }

    @Test
    fun `real yubikey signature verifies`() {
        assertEquals(SshSig.Result.Valid, verify(yubikeySig, keys = listOf(yubikeyKey)))
    }

    @Test
    fun `real yubikey signature fails for a one-byte-changed message`() {
        val changed = message.copyOf().also { it[it.size / 2] = (it[it.size / 2] + 1).toByte() }
        assertInvalid("bad_signature", verify(yubikeySig, msg = changed, keys = listOf(yubikeyKey)))
    }

    @Test
    fun `real yubikey signature is refused when its key is not allowed`() {
        assertInvalid("key_not_allowed", verify(yubikeySig))
    }

    @Test
    fun `extra flag bits beyond UP and UV do not invalidate`() {
        assertEquals(SshSig.Result.Valid, verify(signer.sign(message, Options(flags = FLAG_UP or FLAG_UV or 0x40))))
    }

    @Test
    fun `allowed list may hold several keys`() {
        val other = TestSkSigner(seed = 9)
        val keys = listOf(other.publicKeyBlob, signer.publicKeyBlob)
        assertEquals(SshSig.Result.Valid, verify(signer.sign(message), keys = keys))
    }

    // --- authenticator flags ---

    @Test
    fun `missing user-verified flag is refused`() {
        assertInvalid("flags_missing_uv", verify(signer.sign(message, Options(flags = FLAG_UP))))
    }

    @Test
    fun `missing user-present flag is refused`() {
        assertInvalid("flags_missing_up", verify(signer.sign(message, Options(flags = FLAG_UV))))
    }

    // --- namespace, hash, header ---

    @Test
    fun `wrong namespace is refused`() {
        assertInvalid("wrong_namespace", verify(signer.sign(message, Options(namespace = "other"))))
    }

    @Test
    fun `signature checked against a different expected namespace is refused`() {
        assertInvalid("wrong_namespace", verify(signer.sign(message), namespace = "file"))
    }

    @Test
    fun `sha256 hash algorithm is refused`() {
        assertInvalid("bad_hash_alg", verify(signer.sign(message, Options(hashAlg = "sha256"))))
    }

    @Test
    fun `bad magic is refused`() {
        assertInvalid("bad_magic", verify(signer.sign(message, Options(magic = "SSHSIX"))))
    }

    @Test
    fun `version other than 1 is refused`() {
        assertInvalid("bad_version", verify(signer.sign(message, Options(version = 2))))
    }

    // --- key type, key identity, application ---

    @Test
    fun `non-sk ed25519 key is refused`() {
        assertInvalid("wrong_key_type", verify(signer.signPlain(message), keys = listOf(signer.plainPublicKeyBlob)))
    }

    @Test
    fun `non-sk type inside the publickey string is refused`() {
        val o = Options(pubKeyType = TestSkSigner.PLAIN_TYPE)
        assertInvalid("wrong_key_type", verify(signer.sign(message, o)))
    }

    @Test
    fun `non-sk type inside the signature string is refused`() {
        val o = Options(sigKeyType = TestSkSigner.PLAIN_TYPE)
        assertInvalid("wrong_sig_type", verify(signer.sign(message, o)))
    }

    @Test
    fun `key not in allowed list is refused`() {
        val other = TestSkSigner(seed = 9)
        assertInvalid("key_not_allowed", verify(signer.sign(message), keys = listOf(other.publicKeyBlob)))
    }

    @Test
    fun `empty allowed list refuses everything`() {
        assertInvalid("key_not_allowed", verify(signer.sign(message), keys = emptyList()))
    }

    @Test
    fun `same raw key with a different application is not the allowed key`() {
        val otherApp = TestSkSigner(application = "ssh:something-else")
        assertInvalid("key_not_allowed", verify(otherApp.sign(message), keys = listOf(signer.publicKeyBlob)))
    }

    @Test
    fun `application not starting with ssh colon is refused even when allowed`() {
        val web = TestSkSigner(application = "https://androdr.example")
        assertInvalid("bad_application", verify(web.sign(message), keys = listOf(web.publicKeyBlob)))
    }

    // --- trailing bytes ---

    @Test
    fun `trailing bytes after the outer blob are refused`() {
        assertInvalid("trailing_bytes", verify(signer.sign(message, Options(outerTrailing = byteArrayOf(0)))))
    }

    @Test
    fun `trailing bytes inside the publickey string are refused`() {
        val o = Options(pubKeyTrailing = byteArrayOf(0, 0, 0, 0))
        val keyWithTrailer = signer.publicKeyBlob + byteArrayOf(0, 0, 0, 0)
        assertInvalid("trailing_key_bytes", verify(signer.sign(message, o), keys = listOf(keyWithTrailer)))
    }

    @Test
    fun `trailing bytes after the signature counter are refused`() {
        assertInvalid("trailing_sig_bytes", verify(signer.sign(message, Options(sigTrailing = byteArrayOf(1)))))
    }

    // --- message integrity ---

    @Test
    fun `any single byte flip in message is refused`() {
        val armored = signer.sign(message)
        for (i in message.indices) {
            val flipped = message.copyOf().also { it[i] = (it[i].toInt() xor 0x01).toByte() }
            assertInvalid("bad_signature", verify(armored, msg = flipped))
        }
    }

    @Test
    fun `BOM-prefixed message is refused`() {
        val bom = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())
        assertInvalid("bad_signature", verify(signer.sign(message), msg = bom + message))
        assertInvalid("bad_signature", verify(yubikeySig, msg = bom + message, keys = listOf(yubikeyKey)))
    }

    @Test
    fun `appended newline in message is refused`() {
        assertInvalid("bad_signature", verify(signer.sign(message), msg = message + byteArrayOf('\n'.code.toByte())))
    }

    @Test
    fun `flipped bit in the signature blob is refused without throwing`() {
        val blob = signer.blob(message)
        for (i in blob.indices) {
            val corrupted = blob.copyOf().also { it[i] = (it[i].toInt() xor 0x01).toByte() }
            assertInvalid(null, verify(TestSkSigner.armor(corrupted)))
        }
    }

    // --- armor robustness ---

    @Test
    fun `CRLF armor does not crash`() {
        val crlf = signer.sign(message).replace("\n", "\r\n")
        assertEquals(SshSig.Result.Valid, verify(crlf))
        val yubikeyCrlf = yubikeySig.replace("\n", "\r\n")
        assertEquals(SshSig.Result.Valid, verify(yubikeyCrlf, keys = listOf(yubikeyKey)))
    }

    @Test
    fun `truncated, empty and garbage armor are refused without throwing`() {
        val armored = signer.sign(message)
        assertInvalid(null, verify(""))
        assertInvalid(null, verify("garbage"))
        assertInvalid(null, verify("-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n"))
        assertInvalid(null, verify("-----BEGIN SSH SIGNATURE-----\n!!!!\n-----END SSH SIGNATURE-----\n"))
        assertInvalid(null, verify(armored.replace("-----END SSH SIGNATURE-----", "")))
        assertInvalid(null, verify(armored.replace("-----BEGIN SSH SIGNATURE-----", "")))
        assertInvalid(null, verify("junk\n$armored"))
        for (cut in 0 until armored.trimEnd().length) assertInvalid(null, verify(armored.substring(0, cut)))
    }

    @Test
    fun `every truncation of the decoded blob is refused without throwing`() {
        val blob = signer.blob(message)
        for (len in 0 until blob.size) {
            assertInvalid(null, verify(TestSkSigner.armor(blob.copyOf(len))))
        }
    }

    @Test
    fun `huge declared string length is refused without throwing`() {
        val blob = signer.blob(message)
        // Overwrite the publickey string length (offset 10: "SSHSIG" + u32 version) with 0xFFFFFFFF.
        for (i in 10..13) blob[i] = 0xFF.toByte()
        assertInvalid("truncated", verify(TestSkSigner.armor(blob)))
    }

    @Test
    fun `non-empty reserved field is refused`() {
        // OpenSSH writes an empty reserved string; a non-empty one is not a signature it made.
        val o = Options(reserved = byteArrayOf(1))
        assertInvalid("bad_reserved", verify(signer.sign(message, o)))
    }

    @Test
    fun `an allowed key whose raw bytes are not a valid point is refused without throwing`() {
        // y = 2^255 - 1 is not canonical (>= p); BouncyCastle rejects it when building the key.
        val goodKey = signer.publicKeyBlob
        val rawAt = 4 + TestSkSigner.SK_TYPE.length + 4
        val badKey = goodKey.copyOf().also { k -> for (i in rawAt until rawAt + 32) k[i] = 0xFF.toByte() }
        badKey[rawAt + 31] = 0x7F
        val blob = signer.blob(message)
        val at = (0..blob.size - goodKey.size).first { i -> goodKey.indices.all { blob[i + it] == goodKey[it] } }
        badKey.copyInto(blob, at)
        assertInvalid("bad_key", verify(TestSkSigner.armor(blob), keys = listOf(badKey)))
    }
}
