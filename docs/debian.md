# SSHBoss on Debian

**The native application is experimental and not ready for production transfers.**
See [transfer safety](transfer-safety.md).

The supported desktop distribution is the portable `sshboss-gui` executable.
Install its WebKitGTK and other runtime dependencies, copy it to a writable,
trusted directory, make it executable if necessary, and open it directly. The
vault `sshboss.dat` is created next to that executable on setup. Move the vault
with the executable and keep a separate backup; the directory must not be
writable by untrusted users. No installer or root privileges are required.
See the [README](../readme.md#build-the-desktop-application).

Make and CMake offer optional per-user installation under `~/.local` by default.
Their executable directory must remain writable and trusted. The existing Debian
packaging recipe is retained for build and lifecycle testing, but its system-wide
`/usr/bin` installation cannot create the adjacent vault as an ordinary user.
**It is not a supported runnable installation and is not published as a release
artifact.** Do not run it as root or change system-directory permissions; use a
portable copy instead. CI uploads the portable Linux executable separately.

The file-manager actions are optional per-user integration and do not transfer
files without confirmation. The CI headless Weston smoke observes a configured
and committed toplevel, not interactive rendering; package upgrade testing uses
a synthetic same-payload version, not a historical release.

The current CI workflow builds and smoke-tests a portable executable on Debian
12 (Bookworm) against its glibc 2.36 runtime. This guarantee applies to that
workflow's successfully built artifact, not automatically to older published
releases: the v2026-12-6 Linux release predates the Debian 12 build and was
built on Ubuntu 24.04. It may require a newer glibc than Debian 12 provides;
that is a possible startup failure, not a confirmed diagnosis for every machine.
The executable also requires system WebKitGTK 4.1, GTK 3 and other shared
libraries; it is not a statically linked or self-contained package. The CI
smoke creates and reopens a vault as an unprivileged user.
A downloaded single-file artifact may lose its executable permission; run
`chmod u+x sshboss-gui` before opening it. The executable and its vault belong
in a user-writable, trusted directory, not a system-owned installation path.

On Debian 12, install the WebKitGTK and desktop runtime libraries through the
package manager (package names may differ on other distributions):

```sh
sudo apt install libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg2-2
```

If launching from the file manager appears to do nothing, run the executable
from a terminal in its directory to see loader and WebKit errors. Check the
executable permission, available libraries and CPU architecture before changing
vault permissions. For a trusted executable, `ldd ./sshboss-gui.bin` reports
missing shared libraries or an incompatible glibc; `uname -m` and
`file ./sshboss-gui.bin` help identify architecture mismatches. The current published
v2026-12-6 executable should not be assumed to be the newer Debian-built CI
artifact. Keep the existing vault and lock together; do not replace
an existing vault with an empty file or start the app as root.
