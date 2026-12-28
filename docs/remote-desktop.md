# Remote desktop viewers

Both viewers run inside SSHBoss.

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
   - `nla` forces NLA; `tls` forces TLS-only; `ext` forces RDSTLS (external); `rdp` selects standard
     RDP security. A per-open TLS-only choice that contradicts a saved named mode is refused.
   - `auto` follows the dialog checkbox.
   - SSHBoss never switches modes automatically after a failed attempt.
   - Standard RDP security (`rdp`) is **unencrypted**: no TLS and no CredSSP, so credentials and the
     session travel in cleartext. The client library supports only the no-encryption variant. It exists
     for servers that offer nothing else on trusted networks; SSHBoss logs a warning for every such
     connection and returns it in the open response. `ext` selects external (RDSTLS) security: after
     the verified TLS handshake, the RDSTLS password-credentials exchange runs with a zero redirection
     GUID — the same exchange the client library performs for redirected connections, minus the
     redirection. If the server answers with plain TLS instead of RDSTLS, the attempt is refused; there
     is no silent downgrade to another mode. RDSTLS is a Windows RDS feature; servers such as xrdp do
     not offer it.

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
domain, security, color depth (8, 15, 16, 24 or 32-bit; 8-bit sessions decode through the session palette), initial size,
fullscreen (requested at the first frame), drive redirection with explicit `label=path;…` mappings,
clipboard, audio (this computer, server or disabled), microphone, and bulk compression (advertises
RDP 6.1; the session is decompressed). Per-open dialog choices for size, domain and TLS-only override
saved values.

Setting a **RemoteApp program** (for example `C:\Apps\Example.exe`) starts a RemoteApp session instead
of a desktop session: the server's windows are composited into the viewer surface at their server-sent
positions and stacking order, with the usual keyboard and mouse input. Windows have no client-drawn
title bars; showing, hiding and ordering are driven by the server.

**Limits:** the desktop is capped at 16,777,216 pixels (the same bound KDrive and the viewer use;
16.7 megapixels of RGBA is a 64 MiB frame), shared by the service pipe and the viewer, so a server
cannot force an unbounded allocation. At most two RDP viewers may be open at once. The reliable-UDP multitransport sideband
(RDPEUDP2 + TLS over MS-RDPEMT, with Soft-Sync) is advertised only on direct routes with a
TLS-protected primary connection and an attached dynamic-channel container: the sideband dials
the primary connection's exact TCP peer, is bound to the session by the server's security
cookie, and verifies its TLS certificate strictly (falling back to accepting only the exact
certificate the primary connection was verified with). It is never offered over an SSH channel
or under standard RDP security, so tunneled sessions stay on the verified TCP/TLS transport.
Bootstrap is fail-soft: any failure is reported to the server as E_ABORT and the session
continues over TCP, and a tunnel that closes before Soft-Sync is dropped the same way.
Outbound-initiated dynamic-channel traffic that arrives without a channel batch (microphone
capture packets) still travels over TCP; if the server soft-syncs that channel, such packets
are dropped rather than misrouted. A direct connection or
desktop probe bypasses a saved SSH jump host or proxy only with a warning (logged and shown in the
viewer); the configured route is used whenever the SSH route is selected.

**Android:** drag for the left mouse button. **Touch scroll mode** and **Touch right-click mode** change
what a touch does. **Keyboard** appears if the server accepts Unicode input.

**Covered by CI:** live tests against xrdp, directly and through SSH — frames, keyboard input
and pointer moves, and a display-control resize that makes the server deactivate and reactivate the session at the
new size. The complete viewer is also driven through the service routes against the same fixture.
Bitmap-recovery redraws are implemented in the session actor (a malformed bitmap asks the server for a
full redraw). A well-behaved server never sends a malformed bitmap, so there is no live-server trigger;
instead a stage-level test feeds truncated and out-of-bounds Fast-Path bitmap updates and asserts the
session survives, flags recovery, and encodes the preferred redraw.
RDSTLS (`ext`) initiation is covered by unit tests for the advertised protocol set and configuration
validation, plus a live assertion that initiating it against xrdp is refused instead of downgraded; no
fixture server offers RDSTLS itself. The Windows job (`windows-rdp-integration.yml`, weekly on
Mondays at 06:00 UTC and on demand) additionally verifies verified-TLS frames against the runner's
own Microsoft RDP server, provisioned by the `live-windows-rdp-provision` xtask fixture. Physical Android devices
remain outside the fixture set — the emulator smoke covers app startup, but on-device audio/touch
behavior needs a real device.

## X2Go

Two backends exist. A session's backend is fixed when it starts, because the server embeds it in the
session ID, and SSHBoss refuses to reopen a session with the other backend.

- **KDrive:** the built-in viewer renders the frames.
- **NX (NX3):** the classic nxagent backend, rendered by a local `nxproxy` process — in the page when
  the host has the X capture tools, otherwise in an nxproxy window.

Both backends share sound and folders over the existing SSH connection, as the reverse forwards
the X2Go server expects from its clients:

**Sound.** When the agent reports a sound port, SSHBoss registers a `tcpip-forward` for it and
answers as an ESD (EsounD) server: the server's PulseAudio esound sink streams PCM to this
computer, played through the local audio device. Sound is on by default; untick **Sound** in the
X2Go options to disable it. On Android, playback uses the platform audio output through the same CPAL
sink (AAudio); microphone capture remains unavailable there. Record/monitor streams are answered with
silence.

**Folder sharing.** Enter absolute local folder paths (separated by ';') in the X2Go dialog to
mount them into the session, the way x2goclient does with `x2gomountdirs`. SSHBoss generates a
per-session key, runs a small embedded SSH/SFTP server on loopback confined to exactly those
folders, and reverse-forwards it, so the server-side `sshfs` mount only ever sees the folders you
listed. Up to 8 folders per session. Paths containing ':' cannot be shared (the mount protocol
cannot represent them), and non-directory or missing paths are skipped with a log note; the
desktop still opens. Closing or suspending the viewer unmounts them again. Sound and folder
choices are per-open dialog options, not saved site options.

**NX sessions.** SSHBoss starts an NX desktop session (`D` session type), tunnels the agent's graphics
port to a local port over the existing SSH connection, and launches your local `nxproxy` in client mode
against that tunnel with the session cookie, as x2goclient does. nxproxy then draws either in the page
or in its own window, depending on what the host offers:

- **Browser viewer** (preferred when available): nxproxy draws into a private per-session Xvfb display
  that only SSHBoss can reach, and the page renders it — frames are captured with `xwd`, input is
  injected with `xdotool`, and the text clipboard is bridged with `xclip` (only when clipboard sharing
  is enabled for the session, like KDrive). No `DISPLAY` on the host is needed. This needs all four
  tools — `Xvfb`, `xwd`, `xdotool` and `xclip` — from `PATH` or the `SSHBOSS_NX_XVFB`, `SSHBOSS_NX_XWD`,
  `SSHBOSS_NX_XDOTOOL` and `SSHBOSS_NX_XCLIP` overrides. The display is fixed-size (the size chosen when
  the session opens) and refreshes by whole-frame capture, so it suits productivity desktops rather
  than video. The `nxViewer` capability is reported only when every tool was found.
- **Native window** (fallback): nxproxy draws on this computer's X server, so the host needs a
  reachable X server via `DISPLAY` (a Linux desktop session, XQuartz or VcXsrv). Without one, nxproxy
  exits at once, and SSHBoss logs its output and the reason. Keyboard, mouse and clipboard then live
  inside the nxproxy window and its NX connection, so SSHBoss does not forward them.

Either way the host needs an `nxproxy` binary, from `PATH`, a standard X2GoClient or NoMachine install
directory, or `SSHBOSS_NXPROXY`. The `nx3` capability is reported only on desktop builds where nxproxy
was found.

The server needs `x2goserver` and `x2goserver-xsession` (Debian and Ubuntu names) for NX,
`x2goserver-x2gokdrive` for KDrive, and a desktop such as XFCE. SSHBoss can install the packages from
existing repositories if you ask it to. From a connected SSH tab you can start or resume a session,
resize it, share the text clipboard (if enabled), play its sound and share folders (if enabled),
and suspend or end it.

**Saved site options** apply to new and resumed sessions on both backends: desktop (XFCE, MATE, LXDE, KDE
or GNOME); a custom command (a single program name or path such as `xfce4-session`, run through
`x2goruncommand`; anything with arguments or shell metacharacters is refused); link type (LAN, WAN, ADSL,
ISDN or modem); and pack method (such as `16m-jpeg-9` or `16m-png`). Per-open `desktop`, `link`, `pack` and
`command` fields override saved values. Unknown saved link or pack values are refused with an error that
names the setting; they never fall back silently.

- **Closing the viewer ends the session.** Use **Suspend** to keep it.
- At most two X2Go viewers — KDrive and NX combined — may be open or starting at once; each holds an
  SSH graphics channel or a local `nxproxy` process.
- After an unexpected failure, a new session is ended and a resumed one suspended. If SSH is lost, the
  session's state on the server is unknown.

**Covered by CI** on Ubuntu 24.04: at the protocol level, start, frame arrival, input, suspend, resume
and end; and at the service level, the same flow driven through the viewer's HTTP routes. Sound and
folder sharing are covered by unit tests for the embedded server's path confinement and the ESD
stream handling; a live sound/folder round trip still needs runtime verification on a real X2Go
server. The
decode-and-paint pipeline is covered by UI tests running the built page, with the platform image
decoder stubbed there (in the application, the WebView decodes). Other server versions are outside the
fixture set.

### For developers

| Part | File |
| --- | --- |
| Session start, resume and cleanup | `crates/sshboss-proto/src/x2go_control.rs` |
| SSH channel and handshake; NX tunnel and nxproxy options | `x2go_transport.rs` |
| Local nxproxy discovery and supervision | `crates/sshboss-platform/src/nx_backends.rs` |
| NX browser viewer: private Xvfb display, `xwd` capture, `xdotool` input, `xclip` clipboard | `crates/sshboss-platform/src/nx_viewer_backends.rs`, `crates/sshboss-proto/src/nx_input.rs`, `ui/src/platform/nx-viewer-session.ts` |
| Message framing; server feature version 7 or newer (older refused) | `kdrive_wire.rs` |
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
aunches the user's own installed
`nxproxy` (GPL-2.0-only [`nxcomp`](https://github.com/ArcticaProject/nx-libs), kept outside this
codebase as an external process) and tunnels its connection over SSH, as x2goclient does.
