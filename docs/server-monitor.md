# Multi-server monitor

SSHBoss's **Monitor** toolbar button and Commands menu open the same shared
TypeScript display in the native Tauri window and the Android app. Both
hosts call the same Rust service routes:

- `GET /api/monitor/hosts` lists connected SSH/SFTP/SCP tabs and saved SSH
  sites. It returns names, hosts, ports and protocols only; it never returns
  passwords, keys or passphrases.
- `POST /api/monitor/sample` accepts `{ "tabs": [1, 2], "timeout": 10 }` and
  samples up to 32 distinct open tabs concurrently. Timeout is 0.1–30 seconds.
- `POST /api/monitor/test-custom` runs a single explicitly approved draft
  command once on an existing connected SSH tab, without saving it.
- `GET/POST /api/monitor/settings` reads and validates the device-local
  `monitor.json` document: global interval/timeouts/outage settings and
  per-server enabled metrics, custom metrics and paused state.

## Using it

1. Open SSH, SFTP or SCP sessions normally, or choose **Monitor → Choose
   servers** and tick open sessions and saved sites. Saved sites connect one
   at a time through SSHBoss's normal connection flow. Unknown or changed host
   keys still open the existing verification dialog; cancelling abandons that
   connection. Monitor never accepts a wildcard host key. Open sessions take
   precedence over saved sites with the same host and port, and only one entry
   per matching endpoint is shown. A connection opened while the picker is
   displayed is reused. Hostname comparisons ignore case; DNS aliases are not
   resolved, and the same endpoint reached through different tunnels is still
   treated as one entry.
2. Select **Monitor selected servers**. The overview shows CPU, RAM, swap,
   the fullest mounted filesystem, 1-minute load, network in/out rates, GPU
   usage and reported GPU power per server, with recent sparklines. Click a
   server name for per-core/thread topology, all parsed mounts, GPU memory,
   temperature, power, driver and current PCIe link details. Search, filter and
   sort the overview without changing the monitored selection; fleet counts
   distinguish live, paused, waiting, stale and offline hosts. The disk tile
   names the fullest mounts. Server detail breaks network rates down by
   interface; an interface that is new, reset or missing has an unknown rate.
3. Open **Monitor settings** to set **Refresh every** (0.1–60 seconds,
   default 5), **Sample timeout** (0.1–30 seconds, default 10), **Connection
   timeout** (1–60 seconds, default 10, applied when the monitor opens a saved
   site), **Outage threshold** (1–100 consecutive failed polls, default 3),
   outage/recovery notices, and an optional outage beep with a 0–600 second
   cooldown. Settings are validated by the service and saved on the device
   running the backend, in the credential container or legacy `monitor.json`.
4. Use **Pause** to stop all polling without disconnecting SSH. Each card also
   has **Pause/Resume**, **Configure** and **Remove**. Configure toggles
   built-in metrics and edits up to eight custom metrics for that server. It
   also configures optional CPU, RAM, fullest-disk and maximum GPU temperature
   thresholds, a sustained duration and cooldown. Leave a threshold blank to
   disable it. Alerts and recovery notices are evaluated by the current app page
   only while it polls; they are not an OS background service. Missing readings,
   failed samples, pauses and long gaps reset the sustained period. Cooldowns
   and active alert state are in memory and reset when the page reloads.
   **SSH shell** opens the existing embedded terminal on the current server and
   pauses the monitor; closing that terminal resumes the same selection.
   Closing the monitor normally stops polling but leaves sessions and transfers alone.
   To continue polling while the display is closed, toggle **Continue monitoring
   when closed**. This opt-in lasts only for the current page session and is off
   after a reload. Approved custom metric commands also continue running; pause
   monitoring first to stop them. The app must remain running and timers may be
   suspended by the operating system.

Shortcuts while the monitor has focus: `t` overview/detail, `n` next server,
`m` compact GPU cards, `c` choose servers, `s` shell, `q` or Escape close.
Shortcuts do not run while typing in a field or while the terminal, editor or
host-key dialog is open. Selection persists while the display is closed during
the page lifetime. Settings, per-server metric choices, custom commands and
paused state persist in `monitor.json`; sparkline history is an in-memory ring
of the last 60 successful samples per metric (about five minutes at the default
interval) and is not written to disk. Detail view also keeps timestamped
CPU, RAM and disk readings for the current page session, bounded to 15 minutes
and 900 samples per selected server. Select 1, 5 or 15 minutes; missing samples
and long polling gaps break the lines. This history is not saved to disk and
is removed when the server is removed from the selection or the page closes.

## Telemetry and safety

The service runs one fixed, read-only Linux probe over the tab's already
authenticated SSH connection. It reads `/proc/stat`, `/proc/meminfo` (including
swap), `/proc/net/dev`, uptime, load average, `lscpu` topology, POSIX `df -Pk`,
hostname/IP and optional vendor tools. No user-supplied text is interpolated
into the built-in probe. Combined exec output is capped at 2 MiB and the channel
has a total deadline; expired channels are closed best-effort while the SSH
session remains usable. A server must still stop its child process when its exec
channel closes.

Custom metrics are the explicit exception to the read-only built-in probe: they
are user-approved remote shell commands saved per server and run every poll.
The UI requires an approval checkbox before applying them. The editor also
has a separately approved **Test command once** action: it executes only that
unsaved draft custom command (alongside the fixed read-only probe) on the
existing selected SSH session; it does not save or schedule it. A command may
change the remote system even when tested, so review it first. Each command runs in
its own subshell with stderr discarded; stdout is capped at 64 KiB with `dd`.
Per-poll nonce markers delimit each custom block, and built-in sections are
parsed only before the first custom block, so custom output cannot spoof a
built-in reading. Number mode extracts the first finite numeric token; regex
mode captures the first group (or whole match) as a finite number; text mode
shows trimmed stdout. Invalid definitions are refused by the service.

CPU percentages and network rates are deltas between successful samples on the
same SSH connection. The first sample, a reconnect, or a counter reset reports
unknown rather than a fabricated zero. Network totals skip loopback and are
shown as bits/s. RAM used is total minus available (with the older
free+buffers+cached fallback); swap without a configured swap area reports 0%.
Disk parsing handles wrapped `df -P` lines and escaped spaces, filters common
pseudo filesystems, and caps parsed devices. CPU topology, disks and GPUs are
capped to bound memory use.

Outage state is tracked per tab. The first failed poll starts an outage streak;
crossing the configured threshold marks the server offline, logs an error, and
can show a notice and beep. The next successful sample clears the streak, logs
recovery and can show a recovery notice. Pausing a server suppresses its display
as an outage; closing the monitor stops polling unless the session-only continuation is enabled.

GPU support:

- NVIDIA: `nvidia-smi` CSV, including the newer thermal-limit field with an
  older-driver fallback; CUDA version comes from the normal `nvidia-smi`
  header.
- AMD modern: `amd-smi static --json` and
  `amd-smi metric --usage --power --temperature --mem-usage --pcie --json`.
  Records are joined by GPU ID, not array position. Power and thermal limits
  come from reported limit fields; VRAM values are converted from the CLI's
  MiB-sized values. PCIe generation is derived only from recognized current
  GT/s rates.
- AMD legacy: `rocm-smi` JSON for product, VRAM bytes, usage, temperature,
  average/current package power, maximum package power and driver version.

Missing optional tools or sensors remain unknown and produce a warning; they
do not fail the Linux sample or invent a zero. A failed host keeps its last
successful values visibly marked stale while healthy hosts continue updating.
The thermal bar uses a non-linear risk scale (the last quarter of the reported
limit fills quickly); without a reported limit it uses a 100 °C visual ceiling,
not a claimed device limit. PCIe color is a current-link heuristic because the
probe does not know the device's maximum link.

## Scope and limitations

This is Linux server telemetry. Non-SSH protocols and disconnected tabs are
reported as unsupported/disconnected. GPU coverage depends on the vendor CLI
being installed and permitted for the logged-in user; permissions failures are
shown as missing telemetry. The monitor reuses SSHBoss's existing saved-site
proxy/tunnel support; OpenSSH import still does not resolve `ProxyJump` chains.
Optional polling after the display is closed runs only in the existing app page,
not as an operating-system background service. There is no separate credential store.

## Submarine parity

The shared monitor now covers the monitoring features that prompted comparison
with [SinaXhpm/Submarine](https://github.com/SinaXhpm/Submarine): network in/out
sparklines, swap and load history, per-server metric selection, custom
number/regex/text metrics, persisted monitor settings, per-server pause, and
outage/recovery notices with optional beep cooldown. SSHBoss deliberately keeps
its own safety model: it reuses already authenticated SSHBoss tabs and the normal
host-key dialog instead of opening a second known-hosts-only SSH client, and it
uses an opt-in, session-only continuation rather than persistent background
per-node services.

## Validation

Frontend: `npm --prefix ui test` includes shared component tests and the real
page's monitor/terminal lifecycle in jsdom. Rust: `cargo test -p sshboss-service
monitor` covers parsers, validation and route secrecy; `cargo test -p
sshboss-proto bounded_exec` covers deadline/output-cap cleanup over the loopback
SSH fixture. Locale and architecture checks: `python3
tools/compile_translations.py --check`, `python3
tools/build_unified_locales.py --check`, `python3 tools/check_repo_hygiene.py`,
`python3 tools/check_shared_frontend.py`.
