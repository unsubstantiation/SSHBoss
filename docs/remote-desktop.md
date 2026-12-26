# Remote desktop viewers

Both viewers run inside SSHBoss and are **experimental**.

## RDP

1. Create a site or open a session, choose **Remote desktop (RDP)** and enter
   the host and port. To go through SSH, turn on **Use SSH tunnel** for the site,
   or select a connected SSH tab in the dialog.
2. Open **RDP** and enter the user name, password and optional domain. The
   viewer does not save them. Set the desktop size now: it does not change later.
3. The server's certificate must be trusted and match the host you entered, even
   over SSH. For a private authority, paste its certificate under **Additional
   CA certificate** after verifying it.
4. Network Level Authentication is the default. If the server does not support
   it, as with ordinary xrdp, select **Use TLS-only compatibility mode**. A site
   saved with TLS security pre-selects it here; SSHBoss never switches to it
   automatically after a failed NLA attempt. Standard RDP security is not
   supported by the built-in viewer.

Close the viewer or its tab to disconnect.

**Channels:** clipboard synchronization, audio playback/capture, drive
redirection, the EGFX graphics pipeline and dynamic resizing are attempted
when the site settings ask for them; a server refusal is logged and the
session continues without that channel. Server redirections are followed
(at most two hops) through the same verified route and security mode.
**Limits:** the desktop is limited to 2,097,152 pixels, multitransport (UDP)
sidebands and RemoteApp windows are not rendered, and standard RDP security
is not offered. Direct RDP through a proxy is refused; a proxy used to reach
the SSH jump works.

**Android:** drag to use the left mouse button. **Touch scroll mode** and **Touch
right-click mode** change what a touch does. **Keyboard** appears if the server
accepts Unicode input.

**Tested:** xrdp in CI, directly and through SSH. **Not tested:** Windows RDP
servers, the complete viewer against a real server, and physical Android
devices.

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

- **Closing the viewer ends the session.** Use **Suspend** to keep it.
- After an unexpected failure, a new session is ended and a resumed one is
  suspended. If SSH is lost, the session's state on the server is unknown.

**Tested:** starting, input, suspend, resume and ending against Ubuntu 24.04 in
CI, without drawing the frames. **Not tested:** other servers, or the complete
viewer against a real one.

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
