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

The viewer supports the **KDrive** backend only. NX3 sessions, sound and folder
sharing do not work.

**NX sessions.** SSHBoss attempts the KDrive handshake against whatever
session is selected and logs the outcome; against an NX (nxagent) session the
handshake cannot complete, and the error says so. Rendering NX natively here
would need a client for the NX wire protocol (the protocol `nxproxy` speaks
to nxagent, from nx-libs) plus an X11 rendering surface in the viewer — a
separate project from the KDrive transport. Until that exists, use NX
sessions through a local X server with `nxproxy`/`x2goclient`, or start the
session as a KDrive (`K`) session, which is what SSHBoss starts by default.

The server needs `x2goserver`, `x2goserver-xsession` and
`x2goserver-x2gokdrive` (Debian and Ubuntu names) and a desktop such as XFCE.
SSHBoss can install the packages from existing repositories if you ask it to.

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
| SSH channel and handshake | `x2go_transport.rs` |
| Message framing; server versions 7 and 8 only | `kdrive_wire.rs` |
| Images, cursors, cache and input | `kdrive_image.rs`, `desktop_frame_cache.rs`, `kdrive_input.rs` |
| Service bridge | `crates/sshboss-service/src/x2go_bridge.rs` |
| Drawing | `ui/src/platform/kdrive-viewer-session.ts`, `desktop-frame-renderer.ts` |

- Malformed or unknown messages close the viewer. Sizes, counts and queues are
  bounded.
- An abandoned viewer is closed after 60 seconds.
- A one-pixel update marks that input was processed. It has no identifier, so an
  unrelated update could be mistaken for it.

**Provenance:** the wire format was worked out from the public behavior of the
GPL-3.0 [Casement KDrive client](https://github.com/Inkbraid/casement-plugin-x2go).
This is an independent implementation, and no code or captured data was copied.
Keep it that way. NX3 was not implemented because it carries X11 drawing commands
rather than images, and its [`nxcomp` library](https://github.com/ArcticaProject/nx-libs)
is GPL-2.0-only, which needs a licence review before use here.
