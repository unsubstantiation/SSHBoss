# Dependency locking and reproducible builds

## Dependency resolution

The repository commits a workspace `Cargo.lock`. CI uses locked Cargo commands; `cargo xtask run-cargo-ci` adds `--locked` where needed, and repository-hygiene checks guard the lockfile and command usage. A dependency change should regenerate the lock with Cargo, review the diff, and commit it. Builds fail rather than silently changing the committed graph.

Some build workflows upload a `cargo-resolution` artifact containing the lockfile and metadata such as its digest, commit, run, and tool versions. `cargo xtask review-cargo-resolutions` compares captured package graphs and checks report consistency. It is an offline review aid—not a complete Cargo parser, dependency-source or license audit, checksum verification against downloaded crate contents, or reproducibility proof. Equal graphs do not establish that dependencies are safe or that builds are identical.

## Build reproducibility

CI sets `SOURCE_DATE_EPOCH` to the source commit's timestamp for version stamping. This makes the displayed build stamp deterministic for that commit; it does not make the resulting binaries reproducible. Toolchains, SDKs, build paths, signing, packaging, and other inputs may still affect output.

The repository does not claim bit-for-bit reproducibility. Establishing that would require comparing outputs from isolated clean builds of the same commit, lockfile, and pinned toolchains, then accounting for any differences (including signing and packaging). A committed lockfile pins dependency resolution; it is not a supply-chain or build certification.

Useful checks:

```sh
cargo metadata --locked
cargo test --locked --workspace --all-targets
cargo build --locked --release -p sshboss-tauri --features native-shell
cargo xtask check-repo-hygiene
```
