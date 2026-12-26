# Remote desktop viewers

Both viewers run inside SSHBoss and are **experimental**.

## RDP

1. Create a site or open a session, choose **Remote desktop (RDP)** and enter
   the host and port. To go through SSH, turn on **Use SSH tunnel** for the site,
   or select a connected SSH tab in the dialog.
2. Open **RDP** and enter the user name, password and optional domain. The
   viewer does not save them. The initial desktop size comes from the dialog
   or the saved site size; afterwards the viewer asks the server for a new
   size when its window changes (dynamic resize, logged when the server
   cannot apply it).
3. The server's certificate must be trusted and match the host you entered, even
   over SSH. For a private authority, paste its certificate under **Additional
   CA certificate** after verifying it.
4. Network Level Authentication is the default (`auto`). If the server does not
   support it, as with ordinary xrdp, select **Use TLS-only compatibility mode**.
   A site's saved **RDP security** setting applies to every open: `nla` forces
   NLA and `tls` forces TLS-only (a per-open TLS-only choice that contradicts a
   saved named mode is refused), while `auto` follows the dialog checkbox.
   SSHBoss never switches modes automatically after a failed attempt. Sites
   saved with standard RDP security (`rdp`) or external security (`ext`) are
   refused with an explicit error: the connector's standard-security variant
   is unencrypted and this viewer's transport is TLS-bound, so neither is
   silently downgraded to NLA or TLS.

Close the viewer or its tab to disconnect.

**Channels:** clipboard synchronization, audio playback/capture, drive
redirection, the EGFX graphics pipeline and dynamic resizing are attempted
when the site settings ask for them; a server refusal is logged and the
session continues without that channel. Server redirections are followed
(at most two hops) through the same verified route and security mode.

**Session recovery:** the server's pointer shapes are drawn into the
desktop image (software rendering) and the local cursor hides while they
are shown. If the server discards a malformed bitmap, the viewer requests
a full redraw with whichever mechanism the server advertised (Suppress
Output toggle or Refresh Rectangle) instead of dropping the session. A
server **Deactivate All** no longer ends the session: the viewer runs the
Deactivation-Reactivation Sequence on the same connection — capabilities
exchange and connection finalization again, possibly at a new desktop
size — and continues; a redirection received mid-sequence closes the
viewer so a fresh connection can follow it.

**Saved site options** (Site Manager → Remote desktop options, or
`-rawsettings`) are applied on open: domain, security (above), color depth
(15/16/24/32-bit; a saved 8-bit value is refused), initial desktop size,
fullscreen (the viewer requests fullscreen when the first frame arrives),
drive redirection plus explicit `label=path;…` drive mappings, clipboard
sharing, audio mode (on this computer / on server / disabled), microphone
redirection, and bulk compression (advertises RDP 6.1; the session
decompresses). Per-open dialog choices for size, domain and TLS-only take
precedence over the saved values.

**Limits:** the desktop is limited to 2,097,152 pixels (the framebuffer
bound shared by the service pipe and the viewer, so a server cannot force
an oversized allocation). Multitransport (UDP) sidebands are explicitly
declined — the session continues over the single verified TCP/TLS
transport, including over an SSH tunnel where a UDP sideband could not
reach the server the same way. RemoteApp windows are not rendered (the
connector does not enter RemoteApp mode), 8-bit color depth is refused,
and standard RDP security is not offered. Direct RDP through a proxy is
refused; a proxy used to reach the SSH jump works.

**Android:** drag to use the left mouse button. **Touch scroll mode** and **Touch
right-click mode** change what a touch does. **Keyboard** appears if the server
accepts Unicode input.

**Tested:** xrdp in CI, directly and through SSH. **Not tested:** Windows RDP
servers, the complete viewer against a real Windows server, and physical
Android devices. The reactivation sequence, bitmap-recovery redraws and
software-rendered pointer follow the protocol against the pinned client
library, but no CI fixture exercises them against a live server yet, which
is why the viewer stays labelled experimental.

## X2Go

Two backends are offered, and a session's backend is fixed when it starts
(the server embeds it in the session ID, so SSHBoss refuses to reopen a
session with the wrong backend instead of failing obscurely):

- **KDrive** — SSHBoss's built-in viewer renders the frames itself.
- **NX (NX3)** — the classic nxagent backend, rendered by a local `nxproxy`
  process (below). Sound and folder sharing do not work on either backend.

**NX sessions.** SSHBoss starts an NX desktop session (`D` session type),
tunnels the agent's graphics port to a local port over the existing SSH
connection, and launches your local `nxproxy` in client mode against that
tunnel with the session cookie — the same arrangement x2goclient uses.
nxproxy draws the desktop as a window on this computer's X server, so this
host needs:

- an `nxproxy` binary: from `PATH`, a standard X2GoClient/NoMachine install
  directory, or the `SSHBOSS_NXPROXY` environment variable pointing at one;
- a reachable X server via `DISPLAY` (a Linux desktop session, XQuartz, or
  VcXsrv). Without one nxproxy exits immediately and SSHBoss logs its output
  and the reason.

Keyboard, mouse and clipboard for an NX session live inside the nxproxy
window and its NX connection; SSHBoss does not forward input or clipboard
for this backend. The `nx3` host capability is reported only on desktop
builds where an nxproxy binary was found.

The server needs `x2goserver` and `x2goserver-xsession` (Debian and Ubuntu
names) for NX, plus `x2goserver-x2gokdrive` for KDrive, and a desktop such
as XFCE. SSHBoss can install the packages from existing repositories if you
ask it to.

From a connected SSH tab you can start or resume a session, resize it, share text
clipboard if you turn that on, and suspend or end it.

**Saved site options** are applied to new and resumed sessions on both
backends: desktop session (XFCE/MATE/LXDE/KDE/GNOME), a custom desktop
command (a single program name or path such as `xfce4-session`, run through
`x2goruncommand` instead of the known desktop name; anything with arguments
or shell metacharacters is refused), link type (LAN/WAN/ADSL/ISDN/modem) and
pack method (documented tokens such as `16m-jpeg-9` or `16m-png`). Per-open
`desktop`/`link`/`pack`/`command` fields override the saved values; the
dialog flow sends the probed desktop explicitly, so a saved session type
mainly applies to opens that omit it. Unknown saved link/pack values are
refused with an error naming the setting rather than silently falling back.

- **Closing the viewer ends the session.** Use **Suspend** to keep it.
- After an unexpected failure, a new session is ended and a resumed one is
  suspended. If SSH is lost, the session's state on the server is unknown.

**Tested:** starting, frame arrival, input, suspend, resume and ending
against Ubuntu 24.04 in CI. **Not tested:** other servers, a live browser
run of the decode-and-paint path (covered by unit tests), or the complete
viewer against a real one. Sound playback and folder sharing are not
implemented on either backend; NX sessions additionally need a local
`nxproxy` and X server as described above.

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

- Malformed or unknown messages close the viewer. Sizes, counts and queues are
  bounded.
- An abandoned viewer is closed after 60 seconds.
- A one-pixel update marks that input was processed. It has no identifier, so an
  unrelated update could be mistaken for it.

**Provenance:** the KDrive wire format was worked out from the public behavior
of the GPL-3.0 [Casement KDrive client](https://github.com/Inkbraid/casement-plugin-x2go).
This is an independent implementation, and no code or captured data was copied.
Keep it that way. NX sessions carry X11 drawing commands rather than images,
so SSHBoss does not implement the NX wire protocol: it launches the user's
own installed `nxproxy` (GPL-2.0-only [`nxcomp`](https://github.com/ArcticaProject/nx-libs),
kept entirely outside this codebase as an external process) and tunnels its
connection over SSH, mirroring x2goclient's setup.
