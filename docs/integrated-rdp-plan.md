# Integrated RDP viewer: implementation plan

## Goal and current state

Provide an in-app RDP viewer on Linux, Windows and Android. RDP now opens the
in-app viewer directly; the external launcher route has been removed. X2Go is
a separate feature. Direct and SSH-routed xrdp, including service frames and
keyboard input, have passed CI. Windows RDP, the WebView connected to a real
server, and physical Android devices remain unverified.

The progress notes below describe the prototype as it evolved; earlier notes
about the external launcher and components not yet being connected are
historical and do not describe the current UI.

## Design requirements

- Use a maintained RDP implementation rather than implementing the protocol
  from scratch. Assess its release versions, license, transitive dependencies,
  security policy and compatibility with all three targets before adopting it.
- Support direct connections and the existing SSH jump-tunnel configuration.
  If an SSH tunnel is requested, failure must not fall back to a direct
  connection. Keep the RDP destination hostname separate from the network
  endpoint so certificate and CredSSP identity checks do not accidentally use
  the loopback address.
- Verify TLS certificates and hostnames by default. If user-authorized trust of
  a self-signed certificate is added, show the identity and fingerprint, store
  decisions safely and reject unexpected changes. Never silently disable
  certificate verification. Credentials must not appear in arguments, logs,
  crash reports or unencrypted files.
- Support password-based authentication and NLA/CredSSP, as well as a clear
  error for unsupported security modes. Handle cancellation and timeouts across
  DNS, connection, authentication and shutdown.
- Render the remote framebuffer inside the application, with bounded frame and
  input queues, keyboard and pointer input, Android touch controls, focus
  isolation, resize behavior and explicit session cleanup. Avoid exposing a
  general-purpose local network proxy to the WebView or other local processes.
- Treat clipboard, audio and drive redirection as separate, explicit opt-ins;
  preserve the user's existing preferences only when their behavior can be
  provided safely. Clearly report unsupported capabilities.
- Integrate the existing vault, saved sessions, host-key challenges and session
  lifecycle without storing new secrets outside the protected store. Closing the
  viewer or session must end its connection and release any tunnel.

## Candidate and integration questions

IronRDP is a potential protocol implementation (MIT OR Apache-2.0). Its native
client exposes input and framebuffer output to an embedding application. Its
published WebAssembly frontend uses an RDCleanPath WebSocket proxy, so it is
not a drop-in fit for the current in-process IPC-only application: introducing
such a proxy would require an authenticated, destination-bound transport and a
review of certificate handling and WebView policy. The published `ironrdp-client` 0.1.0 uses an upstream TLS path that accepts
certificates without verification and exposes no strict-validation setting. It
must not be integrated unchanged. A later upstream revision offers a strict
policy, but its published availability and Android compatibility still need
verification. Another option is a lower-level connector with an SSHBoss-owned,
strictly verified TLS handshake. No dependency has been selected yet.

## Verification before replacing the existing launcher

1. Exercise connector behavior, certificate acceptance and rejection, NLA,
   bounded frame/input processing and cleanup with product-level tests.
2. Build and run the native and UI suites for Linux, Windows and Android in CI.
3. Verify interactive use against real Windows RDP and xrdp servers, directly
   and through SSH, including certificate errors, resize and disconnection.
4. Verify Android rendering, keyboard and touch input on a physical device as
   well as the emulator. Record client/server versions and limitations.
5. Only switch the RDP entry points once the integrated viewer works; do not
   remove the existing launcher to conceal an incomplete replacement.

The decoded-frame WebView surface and ordered input queue have been added as
building blocks. They are not connected to a protocol backend or exposed as a
working RDP viewer.

A strict TLS upgrade helper now verifies the original server name and chain and
extracts the verified certificate public key for CredSSP. It is not connected to
an RDP connector yet.

A destination-bound direct or authenticated SSH stream primitive retains the
original certificate identity, keeps the SSH connection alive and never falls
back to direct TCP. It still needs to be wired into RDP negotiation.

## Historical dependency resolution finding

The published lower-level IronRDP releases cannot currently be added to this
workspace unchanged. CI dependency resolution found that connector 0.10.0
requires `picky` 7.0.0-rc.25, which pins a prerelease `ecdsa` incompatible
with the workspace's stable elliptic-curve dependencies. Connector 0.12.0
requires `picky` 7.0.0-rc.26, which pins prerelease `pkcs1` 0.8.0-rc.4,
conflicting with the stable `pkcs1` 0.8 used by `russh`. Both constraints also
come through their respective `sspi` releases. `picky` 7.0.0-rc.31 uses the
stable RSA dependency, but those connector and SSPI releases pin older
versions exactly. Do not downgrade the existing SSH cryptography to force a
resolution. Evaluate a compatible upstream release or a narrowly maintained,
reviewed patch of the affected upstream crates, then regenerate the lockfile
and run the full platform/security checks before integrating the connector.

As of the dependency investigation, IronRDP upstream commit
`0db28d5d2925fc6c4b2fbdb81d6d067d5f5a164f` specifies `picky` rc.31 and
`sspi` 0.24; that published SSPI version also specifies rc.31. A Git-pinned
upstream revision or a later published connector may therefore resolve this
particular conflict, but neither has yet been resolved, audited, built or
tested in SSHBoss. Its licensing, transitive dependencies, API, Android
support and strict TLS integration still need verification.

The pinned upstream revision was subsequently resolved on CI and a prototype
NLA connector was added. It negotiates over the destination-bound stream,
upgrades with verified TLS before CredSSP, rejects unencrypted and graphical
login modes, server redirection and auxiliary KDC traffic, and bounds setup
with a deadline. This is not exposed as a viewer. Its NTLM interoperability,
SSH routing, graphics, input, authentication lifecycle and security of the
new transitive dependencies still require review and real-server testing.

The prototype now also includes an in-process active-stage adapter for decoded
RGBA frames and typed fast-path input. It has no application bridge yet;
slow-path input, reactivation, resize, browser input translation and real-server
verification remain unimplemented. Its caller must provide bounded queues and
lifecycle handling before it can be exposed.

A per-viewer input translator now maps physical browser keys, mouse buttons
and wheel events to bounded RDP fast-path input, and can release held input on
focus loss. This remains disconnected from the application and has not been
verified against a real server or mobile keyboard.

A bounded, in-process RDP bridge prototype now serializes packet processing
and input, limits queued frames and events, and closes an abandoned viewer. It
is not registered with the service, exposed over IPC, or wired to tab lifecycle.

Experimental service routes now bind the bridge to a tab and generation,
cancel pending connection attempts on tab closure, and deliver full frames in
bounded ordered chunks. They are not yet called by the GUI; real-server and
security review are still required before replacing the external viewer.

The experimental WebView service adapter assembles bounded ordered chunks,
forwards input, and closes a late successful connection if its surface was
closed during startup. It is deliberately not exposed by the launcher yet.
Resize is explicitly unsupported; authentication UI, tab ownership wiring,
reliable error presentation, and real RDP server verification remain blockers.

The active-stage adapter now encodes standard slow-path input for servers that
do not advertise fast-path input. It uses the negotiated MCS channels and share
ID and continues to close on interrupted writes. Interoperability with a real
slow-path server is not yet verified.

An experimental viewer can now cancel its own in-flight connection without
closing the tab. Attempts carry per-open random correlation IDs so delayed
cancellation cannot stop a newer attempt. The client briefly retries a cancel
that overtakes open; if IPC remains unavailable, the setup deadline and late
successful-open cleanup remain the fallback. The launcher is still unchanged.

Historical prototype milestone (superseded by the current behavior below):

The remote desktop dialog offers a separate **Try built-in RDP (experimental)**
action. It prompts for per-connection credentials and an optional trusted CA,
retains certificate and hostname verification, and leaves the original launch
action unchanged. The viewer uses fixed 1024×768 geometry; resizing, clipboard,
audio, drive redirection and Android software keyboard input are not supported.
It must not replace the external viewer until the verification above is done.

The Remote Desktop action now opens RDP directly on all supported platforms;
the service's external launch and download-ticket endpoints have been removed,
along with obsolete GUI recommendations and Android RDP viewer intents. The
legacy command-line launcher and ticket generation have also been removed;
CLI desktop URLs report that the graphical viewer is required. X2Go remains
available in the graphical viewer. The RDP login form uses a saved domain and
initial size for the matching target; other saved RDP options are not yet
applied. Initial dimensions default to 1024×768 and are limited to 2,097,152
pixels. Changing the window size does not resize an existing session. Saved RDP
sites with an SSH jump now use that authenticated jump as the viewer's
in-memory carrier; the service rejects attempts to bypass it. The server name
remains the original RDP destination for TLS verification. The CI service
fixture exercises a real xrdp server over SSH. Direct RDP over a
configured proxy is not implemented: the viewer and desktop availability check
refuse a direct connection rather than bypass the proxy. Creating an RDP tab
does not make a separate direct network probe. NLA remains the default. An explicit,
per-connection TLS-only mode is available for servers such as ordinary xrdp
that do not support NLA. It verifies the server certificate and hostname before
sending credentials, but authenticates after session setup begins and therefore
does not provide NLA's pre-session authentication. It is never an automatic
fallback. A PR CI job provisions a disposable xrdp server with a dedicated CA
and checks certificate and hostname rejection, no NLA downgrade, desktop frames,
and keyboard input in TLS-only mode. The direct-server check passed (PR CI run
49202640921). The same fixture also passed verified TLS and frames through a
host-key-pinned OpenSSH jump (PR CI run 49205292336). A service-level check of
frame chunks and keyboard input also passed directly against xrdp (PR CI run
49207225450) and through a saved SSH jump (PR CI run 49208454498).
Windows RDP and physical Android still need verification.

Android can now request an on-screen keyboard after the first frame when the
server advertises Unicode input. Committed IME text is sent as bounded Unicode
key events, while editing keys use scancodes. Composition and keyboard behavior
still require verification on physical Android devices and real RDP servers;
unsupported servers do not expose the keyboard button. Touching the remote
surface preserves keyboard focus so users can select a field before typing;
the keyboard can be dismissed using Android's system controls. An explicit
touch-scroll mode sends wheel input without clicking or dragging, and a separate
right-click mode supports context menus. These modes and keyboard behavior still
require verification on a physical Android device.
