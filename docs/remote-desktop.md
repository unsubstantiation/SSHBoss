# Remote desktop viewers

Both viewers run inside SSHBoss and are **experimental**.

## RDP

1. Create a site or open a session, choose **Remote desktop (RDP)** and enter the
   host and port. To go through SSH, turn on **Use SSH tunnel** for the site, or
   select a connected SSH tab in the dialog.
2. Open **RDP** and enter user name, password and optional domain. The viewer
   does not save them. The initial desktop size comes from the dialog or the
   saved site; afterwards the viewer requests a new size from the server when
   its window changes (dynamic resize, logged when the server cannot apply it).
3. The server's certificate must be trusted and match the host you entered, even
   over SSH. For a private authority, paste its certificate under **Additional
   CA certificate** after verifying it.
4. Network Level Authentication is the default (`auto`). Servers without it
   (ordinary xrdp, for example) need **Use TLS-only compatibility mode**. A
   site's saved **RDP security** setting applies to every open: `nla` forces NLA
   and `tls` forces TLS-only (a per-open TLS-only choice contradicting a saved
   named mode is refused), while `auto` follows the dialog checkbox. SSHBoss
   never switches modes automatically after a failed attempt. Sites saved with
   standard RDP security (`rdp`) or external security (`ext`) are refused: the
   connector's standard-security variant is unencrypted and this viewer's
   transport is TLS-bound, so neither is silently downgraded.

Close the viewer or its tab to disconnect. Clipboard synchronization, audio
playback/capture, drive redirection, the EGFX graphics pipeline and dynamic
resizing are attempted when the site settings ask for them; a server refusal is
logged and the session continues without that channel. Server redirections are
followed (at most two hops) through the same verified route and security mode.

**Session recovery:** server pointer shapes are drawn into the desktop image
(software rendering) and the local cursor hides while they are shown. A
malformed bitmap triggers a full-redraw request (Suppress Output or Refresh
Rectangle, whichever the server advertised) instead of dropping the session. A
server **Deactivate All** no longer ends the session: the viewer re-runs the
Deactivation–Reactivation Sequence on the same connection, possibly at a new
desktop size; a redirection mid-sequence closes the viewer so a fresh
connection can follow it.

**Saved site options** (Site Manager → Remote desktop options, or `-rawsettings`)
apply on open: domain, security (above), color depth (15/16/24/32-bit; a saved
8-bit value is refused), initial desktop size, fullscreen (requested when the
first frame arrives), drive redirection with explicit `label=path;…` mappings,
clipboard sharing, audio mode (this computer / server / disabled), microphone
redirection, and bulk compression (advertises RDP 6.1; the session is
decompressed). Per-open dialog choices for size, domain and TLS-only take
precedence over saved values.

**Limits:** the desktop is capped at 2,097,152 pixels (the framebuffer bound
shared by service pipe and viewer, so a server cannot force an oversized
allocation). Multitransport (UDP) sidebands are declined — the session stays on
the single verified TCP/TLS transport, including over an SSH tunnel. RemoteApp
windows are not rendered, 8-bit color is refused, standard RDP security is not
offered, and direct RDP through a proxy is refused (a proxy used to reach the
SSH jump works).

**Android:** drag for the left mouse button; **Touch scroll mode** and **Touch
right-click mode** change what a touch does; **Keyboard** appears if the server
accepts Unicode input.

**Covered by CI:** a live test against xrdp, directly and through SSH. **Not
covered:** Windows RDP servers, the complete viewer against a real Windows
server, physical Android devices, and — against a live server — the
reactivation sequence, bitmap-recovery redraws and software-rendered pointer
(those follow the protocol against the pinned client library and unit tests).

## X2Go

Two backends are offered; a session's backend is fixed when it starts (the
server embeds it in the session ID, so SSHBoss refuses to reopen a session with
the wrong backend):

- **KDrive** — SSHBoss's built-in viewer renders the frames itself.
- **NX (NX3)** — the classic nxagent backend, rendered by a local `nxproxy`
  process (below).

Sound and folder sharing work on neither backend.

**NX sessions.** SSHBoss starts an NX desktop session (`D` session type),
tunnels the agent's graphics port to a local port over the existing SSH
connection, and launches your local `nxproxy` in client mode against that
tunnel with the session cookie — the same arrangement x2goclient uses. nxproxy
draws the desktop as a window on this computer's X server, so the host needs:

- an `nxproxy` binary: from `PATH`, a standard X2GoClient/NoMachine install
  directory, or the `SSHBOSS_NXPROXY` environment variable;
- a reachable X server via `DISPLAY` (a Linux desktop session, XQuartz or
  VcXsrv). Without one, nxproxy exits immediately and SSHBoss logs its output
  and the reason.

Keyboard, mouse and clipboard for an NX session live inside the nxproxy window
and its NX connection; SSHBoss does not forward them for this backend. The `nx3`
host capability is reported only on desktop builds where an nxproxy binary was
found.

The server needs `x2goserver` and `x2goserver-xsession` (Debian/Ubuntu names)
for NX, plus `x2goserver-x2gokdrive` for KDrive, and a desktop such as XFCE.
SSHBoss can install the packages from existing repositories if you ask it to.

From a connected SSH tab you can start or resume a session, resize it, share the
text clipboard if you turn that on, and suspend or end it.

**Saved site options** apply to new and resumed sessions on both backends:
desktop session (XFCE/MATE/LXDE/KDE/GNOME), a custom desktop command (a single
program name or path such as `xfce4-session`, run through `x2goruncommand`
instead of the known desktop name; anything with arguments or shell
metacharacters is refused), link type (LAN/WAN/ADSL/ISDN/modem) and pack method
(documented tokens such as `16m-jpeg-9` or `16m-png`). Per-open
`desktop`/`link`/`pack`/`command` fields override saved values; the dialog flow
sends the probed desktop explicitly, so a saved session type mainly applies to
opens that omit it. Unknown saved link/pack values are refused with an error
naming the setting rather than silently falling back.

- **Closing the viewer ends the session.** Use **Suspend** to keep it.
- After an unexpected failure, a new session is ended and a resumed one
  suspended; if SSH is lost, the session's state on the server is unknown.

**Covered by CI** on Ubuntu 24.04: starting, frame arrival, input, suspend,
resume and ending. **Not covered:** other servers, a live browser run of the
decode-and-paint path (unit tests cover it), or the complete viewer against a
real one.

### For developers

| Part | File |
| --- | --- |
| Session start, resume and cleanup | `crates/sshboss-proto/src/x2go_control.rs` |
| SSH channel and handshake; NX tunnel and nxproxy options | `x2go_transport.rs` |
| Local nxproxy discovery and supervision | `crates/sshboss-platform/src/nx_backends.rs` |
| Message framing; server versions 7 and 8 only | `kdrive_wire.rs` |
| Images, cursors, cache and input | `kdrive_image.rs`, `desktop_frame_cache.rs`, `kdrive_input.rs` |
| Service bridge | `crates/sshboss-service/src/x2go_bridge.rs` |
| Drawing | `ui/src/platform/kdrive-viewer-session.ts`, `desktop-frame-renderer.ts` |

- Malformed or unknown messages close the viewer; sizes, counts and queues are
  bounded. An abandoned viewer is closed after 60 seconds.
- A one-pixel update marks input as processed. It has no identifier, so an
  unrelated update could be mistaken for it.

**Provenance:** the KDrive wire format was worked out from the public behavior
of the GPL-3.0 [Casement KDrive client](https://github.com/Inkbraid/casement-plugin-x2go);
this is an independent implementation and no code or captured data was copied —
keep it that way. NX sessions carry X11 drawing commands rather than images, so
SSHBoss does not implement the NX wire protocol: it launches the user's own
installed `nxproxy` (GPL-2.0-only [`nxcomp`](https://github.com/ArcticaProject/nx-libs),
kept entirely outside this codebase as an external process) and tunnels its
connection over SSH, mirroring x2goclient's setup.
