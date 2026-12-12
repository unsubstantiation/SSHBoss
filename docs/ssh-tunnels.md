# SSH jump hosts

SSHBoss supports an SSH jump host for SSH, SFTP and SCP sessions, and for
FTP/FTPS, WebDAV and S3 through a loopback SOCKS relay. Up to seven preceding
hops can be configured as described below. Configure **Use SSH
tunnel** and the jump host's connection details in the Site Manager. Verify
both jump and destination host keys through an independent trusted source;
they are checked and remembered separately. A configured parent proxy is used
to reach the jump. Forwarding failure is reported, not silently retried direct.

The jump resolves the destination. For SFTP/SCP/SSH the destination transport uses
its own SSH connection and credentials. FTP/FTPS uses passive data connections;
TLS and S3 signing retain the target hostname. The loopback relay uses a fresh
per-relay SOCKS credential. An explicitly selected local tunnel port is reserved
for the client's own connection. These controls do not defend against a
privileged process or one able to inspect the application's memory; a local
attacker may still cause denial of service.

External RDP/VNC/SPICE viewers use a separate unauthenticated loopback forward
and require a trusted local environment. If a requested forward cannot be
established, the desktop launch fails rather than falling back to direct.
A SPICE session with a separate TLS port is tunneled with two loopback forwards
- one per port, opened together, listed together and closed together - and the
viewer's URI names the TLS port only as its own loopback endpoint, never as the
server's, so no part of the session bypasses the tunnel. The forward relays
bytes; it does not terminate TLS, and the viewer still verifies (or is told not
to verify, by the session's own `insecure` option) the server's certificate. If
either forward cannot be established the launch fails and the other forward is
shut down. X11/Waypipe jump forwarding is not supported. See
[authentication and IPC boundaries](authentication-ipc-security.md).

## Kerberos

The current Rust SSH implementation uses system GSSAPI on Linux or SSPI on
Windows. Delegation is off by default; explicitly enabling it can expose
credentials to the destination server. Destination GSSAPI settings do **not**
enable GSSAPI or delegation to the jump host. Separate tunnel options opt in to
jump-host authentication, its service name and (independently) delegation.
Delegation exposes credentials to the jump host; it is off by default.
Android system GSSAPI and GSSAPI key exchange are unsupported. The isolated Linux MIT KDC/OpenSSH fixture tests
missing credentials, wrong service identity, mutual authentication and opt-in
delegation; production KDCs, Windows AD, cross-realm behavior and an independent
security review remain open. See the [delegation review brief](gssapi-delegation-review.md).

## Threat model

The relay and viewer-forward threats, their controls and the accepted residual
risks are collected in [threat models and lifecycle policies](threat-model-and-lifecycle-policies.md),
together with the relay lifetime and revocation rules.

## Verification

Linux and Windows Rust tests cover mock SSH jump routing, host-key checks,
authenticated SOCKS relay and proxy failure behavior. The Linux KDC fixture is
run by `cargo xtask live-kerberos-ci` in an isolated CI environment with its
required MIT Kerberos, OpenSSH and sudo dependencies. The older
`source/linux/tests/LiveTunnelTest.py` targets the retired `sshboss` executable
and is not evidence for the current GUI. See
[capabilities and verification](capabilities.md) for current verification scope.

### OpenSSH import boundary

The importer resolves declared jump aliases even if they occur later in the file
or an included file. It can preserve an explicit comma-separated `ProxyJump`
chain of up to eight hosts. Imported preceding hops have **empty host-key
pins**: the site cannot connect until the user independently verifies each key
and enters its SHA-256 fingerprint in the Site Manager's preceding-jumps field.
The import preview flags these sites. Earlier hops use the agent unless their
alias specifies an identity file. For a local OpenSSH config, those files are
staged into the vault; an uploaded config with a preceding-hop identity file
is refused rather than opening a path supplied by another device or silently
changing authentication. Configure that route manually or import a local
config instead. A single jump alias can itself name another single `ProxyJump`; chains are
expanded in order, with cycles, ambiguous aliases, nested comma lists and
jump-host proxy commands rejected. The importer also skips an invalid jump
alias or both `ProxyJump` and `ProxyCommand` (whose directive order is not
preserved). It does not fully resolve OpenSSH config semantics: wildcard and
`Match` settings are not applied. If a global,
wildcard, or `Match` block specifies a proxy route, import refuses all sites
rather than risk bypassing it. Review imported host, user, key, proxy and
tunnel settings before connecting.

### Additional preceding jumps

The tunnel settings accept an optional JSON array of preceding hops, ordered
from the first network connection to the hop just before the configured tunnel.
For example, `[{"host":"first.example","port":22,"username":"alice",
"hostkey":"SHA256:..."}]` (replace the example fingerprint with a real
SHA-256 fingerprint obtained independently). Each preceding hop requires its
own explicit fingerprint and can use the SSH agent. Optional JSON fields
`"auth_gssapi":true` and `"logical_host":"kerberos.example"` enable an
independent Kerberos attempt for that hop; if it fails, agent authentication
may still be attempted. `"gssapi_fwd_tgt":true` explicitly permits delegating
credentials to that hop, which can expose those credentials to its operator;
delegation defaults to false and requires `auth_gssapi`. An optional `keyfile`
field selects a private key for that hop instead of the agent. The Site Manager
stages saved keys into the vault like other session keys; legacy nontransactional
script saves may retain an external path, which a full backup refuses. Full
backups include vault references and their material. The session interchange format
cannot carry preceding-hop keys and refuses export rather than producing a
broken session. An encrypted preceding-hop key can explicitly reuse the saved
final tunnel key passphrase with `"use_tunnel_passphrase":true`; this requires a
keyfile and a configured tunnel passphrase. The same secret is used for each
hop that opts in, so use this only for keys that actually share it. Separate
per-hop passphrases and password authentication are not supported. The
configured final tunnel keeps its existing authentication settings and host-key
dialog.
Only the first hop uses the selected client proxy. Failed hops never fall back
to a direct connection. RDP/VNC/SPICE relays and built-in SSH transports
retain the chain while in use. Imported explicit chains require verified pins
before they can be used, as described above.
