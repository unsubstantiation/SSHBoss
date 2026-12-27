# Connections

## SSH jump hosts

SSH, SFTP, SCP, FTP/FTPS, WebDAV, S3 and RDP can go through an SSH jump host. Turn on **Use SSH
tunnel** in the Site Manager and enter the jump host's details.

- The jump and the destination have separate host keys. Verify both through a trusted source.
- If forwarding fails, the connection fails. It is never retried directly.
- The jump host resolves the destination's name. A configured proxy is used to reach the jump.
- FTP, WebDAV and S3 use a relay on `127.0.0.1` with a new password each time. TLS and S3 signing
  still use the real hostname. RDP uses an in-memory channel.

[Security](security.md) covers what this does and does not protect against.

### More than one jump

The tunnel settings accept a JSON list of earlier hops, in connection order:

```json
[{"host": "first.example", "port": 22, "username": "alice", "hostkey": "SHA256:..."}]
```

| Field | Meaning |
| --- | --- |
| `hostkey` | Required. The hop's SHA-256 fingerprint, obtained independently |
| `keyfile` | Private key for this hop. Without it, the SSH agent is used |
| `use_tunnel_passphrase` | Unlock `keyfile` with the final tunnel's key passphrase |

Earlier hops cannot use passwords or their own passphrases. Full backups include their vault
keys; the session interchange format cannot, so it refuses to export such a site.

## Importing OpenSSH configuration

The importer follows `ProxyJump` aliases, chains and included files. Review the host, user, key
and proxy settings before connecting.

- Imported hops have no host key. The site cannot connect until you enter a verified fingerprint
  for each hop.
- Global, wildcard `Host` and evaluable `Match` settings apply with OpenSSH's first-obtained-value
  rule (`Match host`, `originalhost`, `user` and `localuser`, including negations). A `Match` block
  that cannot be evaluated here (`exec`, `canonical`, …) contributes nothing. The exception: if such
  a block sets a proxy route, the whole import is refused rather than silently dropping or applying
  that route.
- Cycles, ambiguous aliases and proxy commands on a jump host are rejected.
- An uploaded configuration whose hops name key files is refused. Import it on the computer that
  has the keys.

## Alternate address

A saved site can have an **Alt Hostname** and **Alt Port** (the primary port if blank). **Alt
Connect** uses them immediately. **Use as fallback** also tries them, on Connect and on automatic
reconnect, after a direct TCP connection to the primary address fails.

- Fallback works for direct SSH, SFTP, SCP, FTP/FTPS, WebDAV and S3. WebDAV and S3 connect lazily, so
  SSHBoss first probes the primary address with a short TCP connection, and switches only when every
  address refuses it.
  For proxies and tunnels, use **Alt Connect**, since the destination is meant to be unreachable.
- It does not happen after a host-key, TLS, authentication or proxy error, or after an ambiguous
  timeout. For WebDAV and S3, a timeout or DNS failure is no proof the alternate will do better.
- The alternate has its own SSH host key, and TLS checks its own name. It receives the same
  credentials, so it must be trusted equally.

## Automatic reconnect

Off by default. Each saved site can turn it on with an interval of 1–3600 seconds (default 30).

- Open sites are restored at the next start, once the vault is unlocked. Closing a site's last
  tab, deleting the site, or locking the vault cancels the reconnect. So does changing the site's
  protocol, host, port or user name.
- An authentication or key error stops retries until you save the site or connect yourself. A new
  or changed host key still needs your decision.
- WebDAV and S3 hold no connection, so there is no loss to detect.
- It runs only while the application is running. A suspended Android WebView can delay it.
