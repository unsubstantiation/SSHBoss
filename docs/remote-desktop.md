# Remote desktop viewers

Both viewers run inside SSHBoss and are **experimental**.

## RDP

1. Create a site or open a session, choose **Remote desktop (RDP)**, and enter the host and port.
   To go through SSH, turn on **Use SSH tunnel** for the site, or select a connected SSH tab in the dialog.
2. Open **RDP** and enter the user name, password and optional domain. The viewer does not save
   them. The initial size comes from the dialog or the saved site. Later window changes request a
   new size from the server, and a refusal is logged.
3. The server's certificate must be trusted and match the host you entered, even over SSH. For a
   private authority, paste its certificate under **Additional CA certificate** after verifying it.
4. Network Level Authentication (NLA) is the default (`auto`). Servers without NLA, such as ordinary
   xrdp, need **Use TLS-only compatibility mode**. A site's saved **RDP security** applies to every open:
   - `nla` forces NLA; `tls` forces TLS-only. A per-open TLS-only choice that contradicts a saved named mode is refused.
   - `auto` follows the dialog checkbox.
   - SSHBoss never switches modes automatically after a failed attempt.
   - Sites saved with standard (`rdp`) or external (`ext`) security are refused. The standard variant
     is unencrypted, and this viewer's transport is TLS-bound, so neither is silently downgraded.

Closing the viewer or its tab disconnects. Clipboard sharing, audio, drive redirection, the EGFX
graphics pipeline and dynamic resizing are requested when the site asks for them. If the server
refuses a channel, the session continues without it and the refusal is logged. Redirections are
followed (at most two hops) on the same verified route and security mode.

**Session recovery:** server pointer shapes are drawn into the desktop image, and the local cursor
hides while they show. A malformed bitmap triggers a full-redraw request (Suppress Output or Refresh
Rectangle, whichever the server advertised) instead of ending the session. A server **Deactivate All**
re-runs the Deactivation–Reactivation Sequence on the same connection, possibly at a new size. A
redirection during that sequence closes the viewer so a fresh connection can follow.

**Saved site options** (Site Manager → Remote desktop options, or `-rawsettings`) apply on open:
domain, security, color depth (15, 16, 24 or 32-bit; a saved 8-bit value is refused), initial size,
fullscreen (requested at the first frame), drive redirection with explicit `label=path;…` mappings,
clipboard, audio (this computer, server or disabled), microphone, and bulk compression (advertises
RDP 6.1; the session is decompressed). Per-open dialog choices for size, domain and TLS-only override
saved values.

**Limits:** the desktop is capped at 2,097,152 pixels, a bound shared by the service pipe and the
viewer, so a server cannot force a huge allocation. Multitransport (UDP) sidebands are declined, so the
session stays on the verified TCP/TLS transport, including over an SSH tunnel. RemoteApp windows are not
rendered, and 8-bit color is refused. Standard RDP security is not offered. Direct RDP through a proxy is
refused; a proxy used to reach the SSH jump works.

**Android:** drag for the left mouse button. **Touch scroll mode** and **Touch right-click mode** change
what a touch does. **Keyboard** appears if the server accepts Unicode input.

**Covered by CI:** a live test against xrdp, directly and through SSH. **Not covered:** Windows RDP
servers; the complete viewer against a real Windows server; physical Android devices; and, against a
live server, the reactivation sequence, bitmap-recovery redraws and software pointers. Those follow the
protocol against the pinned client library and unit tests.

## X2Go

Two backends exist. A session's backend is fixed when it starts, because the server embeds it in the
session ID, and SSHBoss refuses to reopen a session with the other backend.

- **KDrive:** the built-in viewer renders the frames.
- **NX (NX3):** the classic nxagent backend, rendered by a local `nxproxy` process.

Neither backend shares sound or folders.

**NX sessions.** SSHBoss starts an NX desktop session (`D` session type), tunnels the agent's graphics
port to a local port over the existing SSH connection, and launches your local `nxproxy` in client mode
against that tunnel with the session cookie, as x2goclient does. nxproxy draws on this computer's X
server, so the host needs:

- an `nxproxy` binary, from `PATH`, a standard X2GoClient or NoMachine install directory, or
  `SSHBOSS_NXPROXY`;
- a reachable X server via `DISPLAY` (a Linux desktop session, XQuartz or VcXsrv). Without one, nxproxy
  exits at once, and SSHBoss logs its output and the reason.

Keyboard, mouse and clipboard for NX live inside the nxproxy window and its NX connection, so SSHBoss
does not forward them. The `nx3` capability is reported only on desktop builds where nxproxy was found.

The server needs `x2goserver` and `x2goserver-xsession` (Debian and Ubuntu names) for NX,
`x2goserver-x2gokdrive` for KDrive, and a desktop such as XFCE. SSHBoss can install the packages from
existing repositories if you ask it to. From a connected SSH tab you can start or resume a session,
resize it, share the text clipboard (if enabled), and suspend or end it.

**Saved site options** apply to new and resumed sessions on both backends: desktop (XFCE, MATE, LXDE, KDE
or GNOME); a custom command (a single program name or path such as `xfce4-session`, run through
`x2goruncommand`; anything with arguments or shell metacharacters is refused); link type (LAN, WAN, ADSL,
ISDN or modem); and pack method (such as `16m-jpeg-9` or `16m-png`). Per-open `desktop`, `link`, `pack` and
`command` fields override saved values. Unknown saved link or pack values are refused with an error that
names the setting; they never fall back silently.

- **Closing the viewer ends the session.** Use **Suspend** to keep it.
- After an unexpected failure, a new session is ended and a resumed one suspended. If SSH is lost, the
  session's state on the server is unknown.

**Covered by CI** on Ubuntu 24.04: start, frame arrival, input, suspend, resume and end. **Not covered:**
other servers; a live browser run of the decode-and-paint path (unit tests cover it); the complete viewer
against a real server.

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

- Malformed or unknown messages close the viewer. Sizes, counts and queues are bounded. An
  abandoned viewer closes after 60 seconds.
- A one-pixel update marks input as processed. It has no identifier, so an unrelated update could be
  mistaken for it.

**Provenance:** the KDrive wire format was worked out from the public behavior of the GPL-3.0
[Casement KDrive client](https://github.com/Inkbraid/casement-plugin-x2go). This is an independent
implementation; no code or captured data was copied, and it must stay that way. NX sessions carry X11
drawing commands, which SSHBoss does not implement. Instead it launches the user's own installed
`nxproxy` (GPL-2.0-only [`nxcomp`](https://github.com/ArcticaProject/nx-libs), kept outside this
codebase as an external process) and tunnels its connection over SSH, as x2goclient does.
