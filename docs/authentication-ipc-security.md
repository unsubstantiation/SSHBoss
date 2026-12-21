# Authentication and local IPC security

## Network connections

- SSH destination and jump-host keys are verified independently. A configured jump or proxy failure is not silently retried as a direct connection.
- FTP, WebDAV, and S3 jump routing uses a loopback SOCKS5 relay with a fresh per-relay credential. It is not an isolation boundary against privileged or same-user processes that can inspect application memory; local denial of service remains possible.
- The in-app RDP viewer uses a destination-bound SSH channel, verifies the destination TLS certificate and hostname, and does not fall back to direct TCP when a jump is required.
- SSH SOCKS proxies configured with a username must negotiate username/password authentication. SSH local proxy and exclusion rules can intentionally allow direct connections; review them before use.
- Linux GSSAPI and Windows SSPI require mutual authentication before producing the SSH MIC. Credential delegation is disabled by default and exposes credentials to the remote peer when enabled. Destination GSSAPI settings do not configure GSSAPI to a jump host. Android system GSSAPI and GSSAPI key exchange are unsupported.

See [SSH tunnels](ssh-tunnels.md) and [threat models and lifecycle policies](threat-model-and-lifecycle-policies.md) for configuration and residual risks.

## WebView and local IPC

Tauri IPC is an in-process application bridge, not a general-purpose network API. The packaged navigation policy permits the app's own document and rejects remote or unsafe schemes. Capabilities and CSP constrain the packaged page, but CSP is not an XSS boundary: the UI permits inline code, so server-provided text must remain inert and be rendered safely.

Desktop instance activation and local automation use authenticated loopback IPC. The Android app uses the in-process bridge and does not expose that desktop activation listener. A same-user process able to read the local IPC token is within the automation trust boundary; see [local automation](automation-channel.md).

## Verification and limits

Rust tests cover proxy and jump behavior, SSH authentication, navigation policy, and IPC guards. Linux and Windows CI run packaged desktop checks. Android CI compiles the Android target and verifies the signed APK's package and signature, but does not install it on an emulator or physical device; Android runtime and provider-specific behavior need separate testing. See [capabilities and verification](capabilities.md) for current workflow coverage.

These checks do not prove resistance to a compromised same-user process, malicious WebView content, every third-party server, or every production Kerberos environment. Windows AD, cross-realm Kerberos, production KDCs, and physical-device runtime behavior require independent validation.
