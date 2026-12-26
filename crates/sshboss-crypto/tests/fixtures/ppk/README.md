# Disposable PPK interoperability fixtures

Four PuTTYgen files (PuTTY source mirror commit
`503d6139d5e1a7c727343e7c06c39778f18dfb25`): v2 and v3, each unencrypted and
encrypted, all holding the same **publicly known, test-only Ed25519 private
key**. Never use them for authentication or trust them in any real system.

- Passphrase of the encrypted two: `test-only-passphrase`. The v3 files derive
  it with Argon2id at `Argon2-Memory: 64`, `Argon2-Passes: 2`,
  `Argon2-Parallelism: 1` — deliberately low for fast tests; real keys need
  much stronger.
- Read by the ppk and tunnel tests in `crates/sshboss-crypto`/`-proto`,
  including independent header and MAC format verification in
  `crates/sshboss-crypto/src/ppk.rs`.
- The key material and encrypted private blobs are PuTTYgen's. The comment and
  `Private-MAC` lines were rewritten when the program was renamed (the MAC
  covers the comment); each MAC was recomputed from the same passphrase after
  first reproducing the original four values.
