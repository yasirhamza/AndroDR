package com.androdr.integrity

import java.util.Base64

/**
 * The baked-in release signing keys: the primary and the backup `sk-ssh-ed25519@openssh.com`
 * public keys (the owner's FIDO2 keys), as the full `.pub` lines. A release signature is
 * accepted only if it was made by one of these.
 */
object ReleaseKeys {
    const val PRIMARY =
        "sk-ssh-ed25519@openssh.com " +
            "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBLg76V3z/FVRivB" +
            "AibQIFuR5BcmIxYmuwBMVbRIvfl6AAAAE3NzaDphbmRyb2RyLXJlbGVhc2U=" +
            " androdr-release-primary"
    const val BACKUP =
        "sk-ssh-ed25519@openssh.com " +
            "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAILdeDVwNIUZa5o1V" +
            "23Zi+dWKSSfq9orgYc41GUzt6dbiAAAAE3NzaDphbmRyb2RyLXJlbGVhc2U=" +
            " androdr-release-backup"

    /** Raw SSH public key blobs (the base64-decoded middle field of each `.pub` line), primary first. */
    fun blobs(): List<ByteArray> = listOf(PRIMARY, BACKUP).map { Base64.getDecoder().decode(it.split(' ')[1]) }
}
