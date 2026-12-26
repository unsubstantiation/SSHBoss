# Vendored russh with GSSAPI key exchange

`vendor/russh` is the crates.io `russh` 0.66.1 crate, vendored because
SSHBoss needs RFC 4462 GSSAPI-authenticated key exchange and upstream
russh has no public KEX extension point (its `KexAlgorithmImplementor`
trait and `KEXES` registry are crate-private). The workspace replaces
the registry crate with this path copy via `[patch.crates-io]` in the
root `Cargo.toml`; the version stays `0.66.1` so the patch is a drop-in
replacement.

## What differs from upstream 0.66.1

Everything except the files below is byte-identical to the published
crate (manifest aside: workspace inheritance resolved to concrete
versions, sibling `path` deps converted to registry versions,
dev-dependencies/benches dropped).

- `src/msg.rs` — RFC 4462 message numbers (30-34, 40-41), strict-kex
  exemption for GSS messages (the exchange has an optional HOSTKEY
  packet and a variable number of CONTINUE round trips, which the
  positional strict-kex patterns cannot describe), and `ALL_KEX_MESSAGES`
  membership.
- `src/kex/gssapi.rs` (new) — supported `gss-<base>-<mech>` name
  parsing. Bases map to the existing inner DH/ECDH algorithms;
  `gss-gex-*` is not offered.
- `src/kex/mod.rs` — `Name::try_from` accepts validated GSSAPI names and
  `Name::from_gssapi_name` constructs them (names are `&'static str`, so
  construction leaks the string; build them once per config).
- `src/auth.rs` — `GssapiKexProvider`, a synchronous provider trait
  (`step` for tokens, `mic` for the exchange-hash MIC,
  `mechanism_for_suffix` to match the negotiated suffix to a mechanism
  OID). Synchronous because the client KEX state machine is.
- `src/client/mod.rs` — `Config::gssapi_kex_provider` factory field.
- `src/client/kex.rs` — client driver: when a `gss-*` algorithm is
  negotiated it runs the RFC 4462 Section 2.1 exchange
  (INIT/token loop/COMPLETE), reusing the inner algorithm for the
  ephemeral values, exchange hash and key derivation; the server MIC
  over the exchange hash is verified with the provider. The host key
  arrives in the optional KEXGSS_HOSTKEY message and goes through the
  normal `check_server_key` path; with the `null` host-key algorithm
  there is no key to check (`WaitingForNewKeysNoHostKey`).

Not implemented: server-side GSSAPI KEX, `gss-gex-*` group exchange,
and the RFC 4462 Section 4 `gssapi-keyex` authentication method (the
KEX GSS context is discarded after the MIC check; use
`gssapi-with-mic` afterwards, which establishes a fresh context).

## Rebasing onto a newer russh

1. Drop in the new upstream `src/` (and manifest, re-resolving workspace
   inheritance the same way).
2. Reapply the six file changes above; `src/client/kex.rs` is the only
   intricate one — the `WaitingForGssapiReply` state and the intercept
   in the `Created` state are self-contained.
3. Keep `version` in the vendored manifest equal to the upstream version
   being replaced and update the root `[patch.crates-io]` comment.
