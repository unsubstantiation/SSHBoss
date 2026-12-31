# Server monitor

The monitor polls Linux servers over SSH sessions that are already open. It reads metrics, and runs
[custom metrics](#custom-metrics) where you add them.

## Use

Open a server over SSH, open **Monitor**, then select the servers to watch.

| Setting | Range | Default |
| --- | --- | --- |
| Refresh every | 0.1–60 s | 5 s |
| Sample timeout | 0.1–30 s | 10 s |
| Connection timeout, for saved sites it opens | 1–60 s | 10 s |
| Outage threshold, in failed polls | 1–100 | 3 |
| Outage beep cooldown | 0–600 s | 10 s |

- **Configure** on a card chooses its metrics and sets alert thresholds for CPU, memory, disk and
  GPU temperature. A blank threshold is off.
- **Pause** stops polling without disconnecting. **SSH shell** opens a terminal and pauses the
  monitor until you close it.
- Closing the monitor stops polling. **Continue monitoring when closed** keeps it running until the
  page reloads.
- Polling and alerts run in the application.

Shortcuts: `t` detail, `n` next server, `m` compact GPU cards, `c` choose servers, `s` shell,
`q` or Escape close.

Settings, custom metrics and history are saved in the same protected store. The backend keeps the last
hour of timestamped samples per server and persists the last 15 minutes, so the detail charts survive restarts.

## Reading the values

- **Unknown** marks a missing reading. CPU and network rates need two samples on one connection.
- A failed server keeps its last values, marked stale.
- Memory used is total minus available. Network totals leave out loopback.
- Without a reported limit, the GPU temperature bar tops out at 100 °C.

GPU readings need the vendor's tool on the server: `nvidia-smi`, `amd-smi` or `rocm-smi`. A missing
or unpermitted tool gives a warning, and the other metrics are unaffected.

## Custom metrics

**A custom metric is a shell command that runs on the server at every poll.** Even **Test command once**
runs it, so review the command first. Saving and testing each need your approval.

Each server has up to eight. The output (up to 64 KiB) is read as the first number, a
regular-expression match, or plain text. Custom commands report their own readings. To stop custom
commands, pause the monitor.
