# RDP viewer

SSHBoss includes an in-app RDP viewer for Linux, Windows and Android; it does
not launch a separate RDP program. X2Go is a separate viewer. The RDP viewer is
still experimental: CI has exercised xrdp directly and through SSH, but Windows
RDP, an end-to-end native WebView against a real server, and physical Android
have not yet been verified.

## Connecting

1. Open or select a session, choose **Remote desktop (RDP)**, and enter the
   RDP destination host and port. To use a saved SSH jump, configure **Use SSH
   tunnel** for the RDP site, verify its SSH host key, and connect the site.
   Alternatively select an already connected SSH tab and enable the tunnel in
   the remote-desktop dialog. A configured RDP jump cannot be bypassed.
2. Open **RDP**, enter the remote desktop username and password, and optionally
   a domain. Set the initial desktop size before connecting. Passwords entered
   here are used for this connection and are not saved by the viewer.
3. The server must present a certificate trusted by the system roots and valid
   for the RDP host you entered, even over SSH. If the server uses a private
   CA, paste its PEM certificate under **Additional CA certificate** only after
   verifying it through a trusted channel. Trusting an additional CA lets it
   authenticate servers; it does not disable hostname verification. Connect by
   a name or IP address that appears in the certificate's subject alternative
   names.
4. NLA is the default. If a trusted server such as ordinary xrdp does not
   support NLA, explicitly select **Use TLS-only compatibility mode**. It still
   verifies TLS before sending credentials, but does not provide NLA's
   pre-session authentication. SSHBoss never falls back to this mode
   automatically.

To end the connection, close the viewer or its owning tab. A saved RDP site's
username, domain and valid initial dimensions prefill only for its original
host and port. Other saved RDP options do not yet apply. Direct RDP through a
configured proxy is not implemented; it is refused rather than silently bypassed.
A proxy used to reach a configured SSH jump continues to apply to that jump.

## Input and limitations

On a desktop, focus the remote surface for keyboard and mouse input. On Android,
tap and drag to use the left mouse button. **Touch scroll mode** makes swipes
send wheel events instead; **Touch right-click mode** sends right-button taps
and drags. The modes are mutually exclusive and remain active until turned off.
The **Keyboard** button is offered after a frame arrives when the server
advertises Unicode input. Touch controls and the software keyboard still need
verification on a physical device.

The initial desktop is bounded to 2,097,152 pixels; resizing the viewer does not
resize the remote desktop. Clipboard, audio, drive sharing, dynamic resize,
server redirection and auxiliary network authentication are not supported.
The command-line client cannot launch a desktop; use the graphical viewer.
For technical details and test scope, see the [integration plan](integrated-rdp-plan.md).
