# Connections

## SSH jump hosts

SSH, SFTP, SCP, FTP/FTPS, WebDAV, S3 and RDP can go through an SSH jump host. Turn on **Use SSH
tunnel** in the Site Manager and enter the jump host's details.

- The jump and the destination have separate host keys.
- A forwarding failure fails the connection.
- The jump host resolves the destination's name. A configured proxy is used to reach the jump.
- FTP, WebDAV and S3 use a relay on `127.0.0.1` with a new password each time. TLS and S3 signing
  still use the real hostname. RDP uses an in-memory channel.

### More than one jump

The tunnel settings accept a JSON list of earlier hops, in connection order:

```json
[{"host": "first.example", "port": 22, "username": "alice", "hostkey": "SHA256:..."}]
```

| Field | Meaning |
| --- | --- |
| `hostkey` | Required. The hop's SHA-256 fingerprint |
| `keyfile` | Private key for this hop. Without it, the SSH agent is used |
| `password` | This hop's own password (write-only; see below) |
| `key_passphrase` | This hop's own passphrase for `keyfile` (write-only) |
| `use_tunnel_passphrase` | Unlock `keyfile` with the final tunnel's key passphrase |

Each earlier hop may authenticate with its own password or its own key passphrase instead of a
key or the agent. A hop uses either its own passphrase or `use_tunnel_passphrase`.

The stored list contains no secret. Typing `password` or `key_passphrase` into the JSON
stores the value in a separate encrypted vault field for that hop and rewrites the list to
`has_password: true` / `has_key_passphrase: true`. The settings page receives no values
back; an unchanged form keeps them. The credential is bound to the hop's host, port and
username: editing any of them makes the old secret unreachable, and connecting then fails,
asking for it again, instead of applying it to a different hop. A hop that declares a stored
credential the vault does not hold (after a restore into a different vault) refuses to
connect until it is re-entered.

Full encrypted backups include these credentials with their vault keys. Plaintext session
interchange refuses a record that declares or contains them, and a plaintext export drops
the declarations.

## Importing OpenSSH configuration

The importer follows `ProxyJump` aliases, chains and included files.

- Imported hops have no host key. Connecting needs a fingerprint entered for each hop.
- Global, wildcard `Host` and evaluable `Match` settings apply with OpenSSH's first-obtained-value
  rule (`Match host`, `originalhost`, `user` and `localuser`, including negations). A `Match` block
  with criteria SSHBoss does not evaluate (`exec`, `canonical`, …) does not apply, and `exec`
  commands do not run at import time. When such a block can match an alias — its evaluable
  criteria pass — and it sets a setting SSHBoss carries (host, user, port, identity file, proxy),
  that alias is skipped with a reason naming the setting. Aliases the block cannot match, and
  aliases whose settings an earlier block already fully supplied, import normally.
- Cycles, ambiguous aliases and proxy commands on a jump host are rejected.
- An uploaded configuration whose hops name key files is refused; import it on the computer that
  has the keys.

## Alternate address

A saved site can have an **Alt Hostname** and **Alt Port** (the primary port if blank). **Alt
Connect** uses them immediately. **Use as fallback** also tries them, on Connect and on automatic
reconnect, after a direct TCP connection to the primary address fails.

- Fallback covers direct SSH, SFTP, SCP, FTP/FTPS, WebDAV, S3 and Telnet. WebDAV and S3 connect
  lazily, so SSHBoss first probes the primary address with a short TCP connection, and switches
  when every address refuses it. For proxies and tunnels, use **Alt Connect**: the destination is
  reached through the proxy or tunnel.
- Fallback does not follow a host-key, TLS, authentication or proxy error, or an ambiguous
  timeout. For WebDAV and S3, a timeout or DNS failure does not trigger it.
- The alternate has its own SSH host key, and TLS checks its own name. It receives the same
  credentials.

## Telnet

Telnet (`telnet://user@host:23`) is an interactive terminal in the embedded terminal. A Telnet
tab has the terminal and no directory pane, transfer or remote editing. Credentials stored on
the site are written to the server once when the stream opens.

- **Option negotiation (RFC 1143).** The client queues and answers each option request once.
  At open it offers `WILL SGA`, `WILL BINARY`, `WILL NAWS`, `WILL TERMINAL-TYPE`, `DO SGA`,
  `DO BINARY` and `DO ECHO`. A server refusal leaves that direction in NVT ASCII. `WILL`/`DO`
  for an option SSHBoss does not implement is answered with `WONT`/`DONT`; a message that
  changes no option state has no reply.
- **NAWS (RFC 1073).** The window size follows `DO NAWS` and every resize, as
  `IAC SB NAWS` with the width and height in big-endian 16-bit fields and `255` doubled.
- **Terminal type (RFC 1091).** The reply to the server's `SB TERMINAL-TYPE SEND` is
  `SB TERMINAL-TYPE IS xterm-256color`.
- **Line endings.** In NVT mode a Carriage Return is sent as `CR NUL`, a line feed as `CR LF`,
  and an inbound `NUL` after a `CR` is dropped. In binary mode the bytes pass through as typed.
  An `IAC` (`0xFF`) in either direction is sent twice.
- **`AYT`** prints `[Yes]` on this terminal. `NOP`, `GA`, `DM`, `BRK`, `IP`, `AO`, `EC` and
  `EL` are consumed as commands.

TLS settings are refused for a Telnet site.

## Automatic reconnect

Off by default. Each saved site can turn it on with an interval of 1–3600 seconds (default 30).

- Open sites are restored at the next start, once the vault is unlocked. Closing a site's last
  tab, deleting the site, or locking the vault cancels the reconnect, as does changing the site's
  protocol, host, port or user name.
- An authentication or key error stops retries until the site is saved or connected by hand. A new
  or changed host key asks for your decision.
- WebDAV and S3 hold no connection.
- Reconnect runs while the application is running; a suspended Android WebView delays it.
