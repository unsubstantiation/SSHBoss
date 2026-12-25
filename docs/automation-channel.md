# Automation

Scripts can drive the **running** SSHBoss window on Linux and Windows. They use
the same requests as the window, so the same rules apply: vault lock, overwrite
confirmation and hidden secrets. A script cannot run a shell or reach anything
outside `/api/`.

## From a shell

```sh
sshboss-gui --automation-run "status"
sshboss-gui --automation-request GET /api/status
sshboss-gui --automation-request POST /api/vault/unlock '{"password":"..."}'
```

The last form puts the password on the command line, where other programs may
see it. Unlock the vault in the window when you can.

From Rust, call
`sshboss_platform::automation_send_raw(config_dir, "GET", "/api/status", None)`.

## Scripts

One action per line, then `key=value` arguments. Send a script with
`--automation-run`, or to `POST /api/automation/run` as `{"script": "..."}` or
`{"lines": [...]}`:

```
open-tab session='{"protocol":"dav","host":"127.0.0.1","port":8080}'
list-remote tab=7 path=/photos
transfers
```

- Put quotes around a value that contains spaces or JSON.
- `true`, `false`, `null` and integers keep their type. A value that starts with
  `{` or `[` is JSON. Anything else is text, including `007`.
- Blank lines and `#` comments are skipped. The limit is 512 lines, and one
  run may execute at most 4096 actions, loop iterations included.
- The whole script is checked before anything runs. It then stops at the first
  refused request and reports that line in `stopped_at`.

### Variables, conditions and loops

Four directives (not actions; they make no request of their own except
`capture`):

```
capture before vault-status
set tab=7
if $before.success == true
  repeat 2
    list-remote tab=$tab path=/photos
  end
  foreach item in $result.items
    delete-remote tab=$tab path=$item.name
  end
else
  status
end
```

- `set name=value` stores a typed value (same typing as arguments).
  `capture name <action> …` runs the action and stores its whole answer.
  Every action also stores `$result` (its answer) and `$status` (its HTTP
  status).
- `$name`, `$name.field…` and `${name.field}` expand in argument values,
  `set` values and conditions. A dotted step is taken only while the value
  is an object or array, so `$name.txt` on a string keeps the literal
  `.txt`. Objects and arrays expand to JSON text; `$$` is a literal dollar
  sign. An unset variable or missing field stops the script at that line.
- `if <value>` or `if <value> <op> <value>` with `==`, `!=`, `<`, `<=`,
  `>`, `>=` (numbers compare numerically; text lexically), an optional
  `else`, and a closing `end`. A bare value is true unless it is `false`,
  `null`, `0`, or empty text, array or object.
- `repeat <count>` (`end` to close) runs its body a fixed number of times
  (at most 1000). `foreach <name> in <list>` (`end` to close) sets
  `<name>` to each element of an array in turn. Blocks nest up to 16 deep.
  Variables set inside a block remain set after it.

## Actions

| Action | Method | Route | Purpose |
| --- | --- | --- | --- |
| `status` | `GET` | `/api/status` | the window's own health answer, with no session required |
| `sessions` | `GET` | `/api/sessions` | the stored sessions the site manager lists |
| `hostkeys` | `GET` | `/api/hostkeys` | the cached host keys and their fingerprints |
| `list-local` | `GET` | `/api/local/list` | one local directory, as a panel draws it |
| `list-remote` | `GET` | `/api/remote/list` | one remote directory through an open tab |
| `open-tab` | `POST` | `/api/tabs/open` | Open, with the site or URL the tab is for |
| `close-tab` | `POST` | `/api/tabs/close` | closing a tab, which also cancels a dial it is still making |
| `mkdir-local` | `POST` | `/api/local/mkdir` | creating a folder in the local pane |
| `delete-local` | `POST` | `/api/local/delete` | deleting selected entries in the local pane |
| `rename-local` | `POST` | `/api/local/rename` | renaming one entry in the local pane |
| `mkdir-remote` | `POST` | `/api/remote/mkdir` | creating a folder on the remote server |
| `delete-remote` | `POST` | `/api/remote/delete` | deleting selected entries on the remote server |
| `rename-remote` | `POST` | `/api/remote/rename` | renaming one entry on the remote server |
| `upload` | `POST` | `/api/transfer/upload` | queueing an upload from the local pane to the remote directory |
| `download` | `POST` | `/api/transfer/download` | queueing a download from the remote directory to the local pane |
| `sync-preview` | `POST` | `/api/sync/preview` | previewing a directory synchronization plan without writing |
| `sync-run` | `POST` | `/api/sync/run` | queueing a directory synchronization task |
| `transfers` | `GET` | `/api/transfers` | the transfer queue the bottom panel polls |
| `queue-pause` | `POST` | `/api/queue/pause` | Pause on the queue |
| `queue-resume` | `POST` | `/api/queue/resume` | Continue on the queue |
| `queue-cancel` | `POST` | `/api/queue/cancel` | cancelling a queued or active transfer by task ID |
| `queue-clear` | `POST` | `/api/queue/clear` | clearing finished transfers |
| `logs` | `GET` | `/api/logs` | the Logs panel |
| `vault-status` | `GET` | `/api/vault/status` | whether the vault is `setup_required`, `locked` or `unlocked` |
| `vault-unlock` | `POST` | `/api/vault/unlock` | the password prompt, which also sets the vault up when there is none |
| `vault-lock` | `POST` | `/api/vault/lock` | Lock now |
| `pending-shares` | `GET` | `/api/shell/pending` | the hand-off a file manager or an Android share staged |

`crates/sshboss-xtask/tests/automation_actions.rs` checks that this table matches
the application.

## Protocol

While it runs, the window writes `<config dir>/.instance-ipc`, readable only by
you: `<loopback address> <64-hex token>`. Connect to that address and send one
request per connection:

```
REQUEST <token> <base64 of {"method": "GET", "path": "/api/status", "body": null}>\n
```

| Reply | Meaning |
| --- | --- |
| `OK <status> <base64 payload>\n` | The request ran. The status is like an HTTP status |
| `ERR bad-envelope\n` | The request could not be decoded |
| `ERR unsupported\n` | This build has no automation |
| Connection closed | Wrong token |

Only `GET` and `POST` are accepted, up to 1 MiB. Any process running as you can
read the token, so this is a convenience, not a security boundary.
