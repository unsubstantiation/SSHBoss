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
| `password` | This hop's own password (write-only; see below) |
| `key_passphrase` | This hop's own passphrase for `keyfile` (write-only) |
| `use_tunnel_passphrase` | Unlock `keyfile` with the final tunnel's key passphrase |

Each earlier hop may authenticate with its own password or its own key passphrase instead of a
key or the agent. A hop cannot combine its own passphrase with `use_tunnel_passphrase`.

The stored list never contains a secret. Typing `password` or `key_passphrase` into the JSON
stores the value in a separate encrypted vault field for that hop and rewrites the list to
`has_password: true` / `has_key_passphrase: true`. The settings page never receives the
values back; an unchanged form keeps them. The credential is bound to the hop's host, port
and username: editing any of them makes the old secret unreachable, and connecting then
fails closed, asking you to re-enter it, rather than applying it to a different hop. A hop
that declares a stored credential the vault no longer holds (for example after restoring
into a different vault) likewise refuses to connect until it is re-entered.

Full encrypted backups include these credentials with their vault keys. The plaintext
session interchange format cannot carry them: importing a record that declares or contains
them is refused, and a plaintext export drops the declarations instead.

## Importing OpenSSH configuration

The importer follows `ProxyJump` aliases, chains and included files. Review the host, user, key
and proxy settings before connecting.

- Imported hops have no host key. The site cannot connect until you enter a verified fingerprint
  for each hop.
- Global, wildcard `Host` and evaluable `Match` settings apply with OpenSSH's first-obtained-value
  rule (`Match host`, `originalhost`, `user` and `localuser`, including negations). A `Match` block
  with criteria SSHBoss cannot evaluate (`exec`, `canonical`, …) never applies, and `exec` commands
  are never run at import time. When such a block could still match an alias — its evaluable
  criteria pass — and it sets a setting SSHBoss carries (host, user, port, identity file, proxy),
  that alias is skipped with a reason naming the setting, instead of importing possibly-wrong
  values. Aliases the block provably cannot match, and aliases whose settings an earlier block
  already fully supplied, import normally.
- Cycles, ambiguous aliases and proxy commands on a jump host are rejected.
- An uploaded configuration whose hops name key files is refused. Import it on the computer that
  has the keys.

## Alternate address

A saved site can have an **Alt Hostname** and **Alt Port** (the primary port if blank). **Alt
Connect** uses them immediately. **Use as fallback** also tries them, on Connect and on automatic
reconnect, after a direct TCP connection to the primary address fails.

- Fallback works for direct SSH, SFTP, SCP, FTP/FTPS, WebDAV, S3 and Telnet. WebDAV and S3 connect lazily, so
  SSHBoss first probes the primary address with a short TCP connection, and switches only when every
  address refuses it.
  For proxies and tunnels, use **Alt Connect**, since the destination is meant to be unreachable.
- It does not happen after a host-key, TLS, authentication or proxy error, or after an ambiguous
  timeout. For WebDAV and S3, a timeout or DNS failure is no proof the alternate will do better.
- The alternate has its own SSH host key, and TLS checks its own name. It receives the same
  credentials, so it must be trusted equally.

## Telnet

Telnet (`telnet://user@host:23`) is an interactive terminal only: there is no directory pane,
no transfer and no remote editing for such a tab. The terminal button opens the Telnet stream
in the embedded terminal, and the session reads as unencrypted (see [security](security.md)).
Credentials stored on the site are written to the server once when the stream opens.

The client follows the Telnet rules the server can rely on:

- **Option negotiation (RFC 1143).** Every option request is queued and answered once, so
  neither side can loop. The client asks for character-at-a-time mode and echo control
  (`WILL SGA`, `DO SGA`, `DO ECHO`), and for binary transmission in both directions
  (`WILL BINARY`, `DO BINARY`); a server that refuses an option leaves that direction in
  NVT ASCII. `WILL`/`DO` for an option SSHBoss does not implement is refused with
  `WONT`/`DONT`, and a negotiation that changes nothing is never answered.
- **NAWS (RFC 1073).** The client offers `WILL NAWS` and sends the window size after the
  server's `DO NAWS`, and again on every resize. Window sizes travel as a subnegotiation with
  `255` doubled, like any byte that is not a command.
- **Terminal type (RFC 1091).** The client offers `WILL TERMINAL-TYPE` and answers the
  server's `SB TERMINAL-TYPE SEND` with `SB TERMINAL-TYPE IS xterm-256color`. It never
  volunteers a terminal type unprompted.
- **Line endings.** In NVT mode a Carriage Return is sent as `CR NUL`, a line feed as `CR LF`,
  and an inbound `NUL` after a `CR` is dropped. In binary mode the bytes pass through as typed.
  An `IAC` (`0xFF`) in either direction is sent twice.
- **`AYT`** is answered with visible text (`[Yes]`) so a server that probes the client gets an
  answer it can read, and `DM` alone is a no-op.

The client offers these options when the stream opens; the server decides which of them are
used. There is no Telnet over TLS: TLS settings are refused for a Telnet site.

## Automatic reconnect

Off by default. Each saved site can turn it on with an interval of 1–3600 seconds (default 30).

- Open sites are restored at the next start, once the vault is unlocked. Closing a site's last
  tab, deleting the site, or locking the vault cancels the reconnect. So does changing the site's
  protocol, host, port or user name.
- An authentication or key error stops retries until you save the site or connect yourself. A new
  or changed host key still needs your decision.
- WebDAV and S3 hold no connection, so there is no loss to detect.
- It runs only while the application is running. A suspended Android WebView can delay it.
