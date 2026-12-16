# release-sig fixtures

Real-hardware fixture for `SshSigTest`. It protects against `SshSig` and the test-only
signer (`app/src/test/java/com/androdr/integrity/TestSkSigner.kt`) sharing a misreading of
the SSHSIG / `sk-ssh-ed25519` wire format: only a signature made by a real FIDO2
authenticator can catch that.

| File | Source |
|---|---|
| `yubikey-release.json` | `release.json` at `android-sigma-rules` commit `ed930cc` (`git show ed930cc:release.json`) |
| `yubikey-release.json.sig` | `release.json.sig` at the same commit: `ssh-keygen -Y sign -n androdr-intel-release`, flags UP+UV |
| `yubikey-primary.pub` | the owner's primary release public key (`id_ed25519_sk_androdr_release.pub`) |
| `yubikey-backup.pub` | the owner's backup release public key (`id_ed25519_sk_androdr_release_backup.pub`, YubiKey 5Ci, PIN) |
| `yubikey-backup-release.json` | `release.json` at `android-sigma-rules` commit `0f71fd2` (the v1.0 release, version 1796316347) |
| `yubikey-backup-release.json.sig` | `release.json.sig` at the same commit, signed with the backup key; `ReleaseSignatureIntegrityTest` uses it to prove the app accepts a backup-signed release, so routine releases can use the primary key |

Key: `sk-ssh-ed25519@openssh.com`, application `ssh:androdr-release`,
fingerprint `SHA256:8GY4qsUYG4UA4ucEoduUKuXXYvMHLhrQDD79VgSKTWY` (YubiKey).

All these files are byte-exact copies. Do not edit them, reformat them, or change their
trailing newlines: any change to a `*release.json` breaks the signature by design.

All negative cases (missing UV, wrong namespace, wrong key, plain `ssh-ed25519`, trailing
bytes, ...) are generated in-test by `TestSkSigner` from a fixed seed, not stored here.
