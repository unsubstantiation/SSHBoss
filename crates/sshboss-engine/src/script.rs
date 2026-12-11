//! Full SSHBoss script interpreter, interactive REPL, `-server` automation loop
//! (`SSHBOSS-SERVER 1 ready` / `SSHBOSS-RESULT 0|1`), and interactive SSH PTY `-shell`
//! runner (`xterm-256color`, `SIGWINCH`, strict `EOF` + `exit-status` check).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;
use sshboss_i18n::{CatalogDomain, translate, translate_with};
use sshboss_platform::SecretVault;
use sshboss_platform::terminal::{expand_tilde, stdin_is_terminal};
use sshboss_proto::RemoteSession;
use sshboss_types::{ProtocolScheme, TransferMode};
use crate::filemask::{FileMask, resolve_remote_path};
use crate::presets::{ResumeSupportMode, TransferPresetStore};
use crate::script_params::{PrefixMatch, expand_script_parameters, resolve_prefixed_name, tokenize_script_line};
use crate::url_and_raw::{DefaultOsVault, ParsedSiteSpec, apply_env_credential_fallbacks, apply_raw_settings, connect_site_spec_with_vault, is_desktop_scheme, is_ssh_scheme, prompt_yes_no_tty};
use crate::xml_log::SessionLogger;

mod commands_remote;
mod commands_session;
mod commands_transfer;
mod switches_and_format;

pub use switches_and_format::{
    apply_open_switches, normalize_switch_prefix, parse_open_switch_bool,
    run_mosh_shell_session, run_pty_shell_session, split_semicolon_commands,
};
use switches_and_format::{canonical_alias, slot_display_name_from_spec, xml_session_name};

/// Resolves the active CLI locale from environment variables following
/// `SSHBOSS_LANGUAGE` > `LC_ALL` > `LC_MESSAGES` > `LANG` (empty values fall
/// through; `C`/`POSIX` keep English).
pub fn select_cli_locale_from_env() -> String {
    for var in ["SSHBOSS_LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            if !val.is_empty() {
                if val == "C" || val == "POSIX" {
                    return "en".to_string();
                }
                return val;
            }
        }
    }
    "en".to_string()
}

pub const COMMAND_NAMES: &[&str] = &[
    "!",
    "ascii",
    "attr",
    "binary",
    "bye",
    "call",
    "cd",
    "checksum",
    "chmod",
    "close",
    "copyid",
    "cp",
    "del",
    "delsession",
    "dir",
    "echo",
    "edit",
    "end",
    "etag",
    "exit",
    "find",
    "get",
    "help",
    "keepuptodate",
    "lcd",
    "lls",
    "lmkdir",
    "ln",
    "lock",
    "lpwd",
    "ls",
    "man",
    "md",
    "mkdir",
    "mget",
    "mput",
    "mv",
    "open",
    "option",
    "presets",
    "property",
    "pwd",
    "put",
    "quit",
    "recv",
    "rename",
    "rm",
    "rmdir",
    "rmsession",
    "rmspreset",
    "send",
    "session",
    "sessions",
    "stat",
    "savepreset",
    "savesession",
    "show",
    "symlink",
    "sync",
    "synchronize",
    "terminal",
    "backup",
    "unlock",
    "versions",
    "?",
];

/// Exact English help keys matching `locales/*.json` (`cli` catalog).
const SCRIPT_COMMAND_HELPS: &[(&str, &str)] = &[
    (
        "ascii",
        "ascii\n  Transfers files in ASCII mode: line endings are converted\n  (CRLF to LF when downloading, LF to CRLF when uploading).",
    ),
    (
        "attr",
        "attr <file>\n  Prints path, size, permissions, modification time and owner\n  of a remote file, one key/value line each.",
    ),
    (
        "binary",
        "binary\n  Transfers files in binary mode (no conversion).",
    ),
    ("bye", "bye\n  Ends the session and exits."),
    (
        "call",
        "call <command>\n  Executes a command on the server through the SSH 'exec'\n  channel and prints its output. '! <command>' is the same.",
    ),
    (
        "cd",
        "cd [ <directory> ]\n  Changes the remote working directory; without an argument\n  it goes to the home directory.",
    ),
    (
        "checksum",
        "checksum <algorithm> <file>\n  Calculates a checksum (sha-256, sha-1, md5 or crc32) of a\n  remote file, on the server when it can, locally otherwise.",
    ),
    (
        "chmod",
        "chmod <mode> <file> [ <file>... ] [ -recursive ]\n  Changes permissions of remote files. <mode> is octal\n  (644, 0700) or symbolic (u+x, go-w, a=r,go-w, u+s); with\n  -recursive everything below a directory is changed too,\n  symbolic links excepted.",
    ),
    (
        "close",
        "close [ <index> ]\n  Closes the open session, or the session at the 1-based\n  <index> (only one connection is open at a time).",
    ),
    (
        "copyid",
        "copyid [ <keyfile> ]\n  Installs the public key of the private key in use (or of\n  <keyfile>) into ~/.ssh/authorized_keys on the server, so\n  that later connections need no password. Requires a SFTP\n  or SCP session and a key this build can read.",
    ),
    (
        "cp",
        "cp <source> [ <source>... ] <target>\n  Copies files on the server, server-side when it can,\n  streamed through this client otherwise.",
    ),
    ("echo", "echo <message>\n  Prints the message."),
    (
        "edit",
        "edit <file>\n  Downloads the file, opens it in the configured editor and\n  uploads it back when it changed. Saving an existing file over\n  SFTP needs 'option sftpriskypublish on' and over FTP 'option\n  ftpriskypublish on', as a 'put' does.",
    ),
    ("exit", "exit\n  Ends the session and exits."),
    (
        "find",
        "find [ -local ] [ <directory> ] [ <mask> ]\n  Recursively searches for files matching <mask> (default *)\n  under <directory>, on the server or locally with -local.",
    ),
    (
        "get",
        "get [ <switches> ] <file> [ <file>... ] [ <target> ]\n  Downloads files. Switches: -delete, -resume, -append,\n  -resumesupport=on|off|<KB>, -speed=<KB/s>, -neweronly,\n  -noneweronly, -latest, -preservetime, -preservetime=all,\n  -nopreservetime, -r, -transfer=binary|ascii|automatic,\n  -permissions[=<mode>], -nopermissions, -versionid=<ID>,\n  -rawtransfersettings[=<count>], -filemask=<mask>.\n  -latest transfers only the newest file the command named,\n  by the source's modification time.\n  For S3, -versionid downloads that exact object version; it\n  stages separately per version so resumes never mix versions.\n  Without a value, -permissions gives the downloaded file\n  the permissions of the remote one.",
    ),
    (
        "help",
        "help [ <command> ]\n  Prints the list of commands, or the help of one command.",
    ),
    (
        "keepuptodate",
        "keepuptodate [ <localdir> [ <remotedir> ] ]\n  Reflects local changes on the remote side, watching the local\n  tree with inotify. -interval=<seconds>, -count=<passes>,\n  -delete, -continue, -filemask=, -transfer=.",
    ),
    (
        "lcd",
        "lcd <directory>\n  Changes the local working directory.",
    ),
    (
        "lls",
        "lls [ <directory>[/<mask>] ]\n  Lists the local working directory.",
    ),
    (
        "lmkdir",
        "lmkdir [ -parents ] <directory> [ <directory>... ]\n  Creates local directories; with -parents (or -p) missing\n  parent directories are created as well.",
    ),
    (
        "ln",
        "ln <target> <link>\n  Creates a symbolic link on the server.",
    ),
    ("lpwd", "lpwd\n  Prints the local working directory."),
    (
        "ls",
        "ls [ <directory>[/<mask>] ]\n  Lists the remote directory (switches: -l, -a, -1).",
    ),
    ("man", "man [ <command> ]\n  Same as 'help'."),
    (
        "mkdir",
        "mkdir [-parents] <directory>\n  Creates a remote directory. -parents creates missing parents\n  and accepts an existing directory (a SSHBoss extension).",
    ),
    (
        "mv",
        "mv <source> [ <source>... ] <target>\n  Moves or renames remote files; with several sources the\n  target must be an existing directory.",
    ),
    (
        "open",
        "open <site> [-hostkey=KEY] [-password=PWD] [-username=NAME]\n        [-privatekey=FILE] [-passphrase=PHR] [-clientcert=FILE]\n        [-timeout=SEC] [-implicit[=on|off]] [-explicit[=on|off]]\n        [-passive[=on|off]] [-sessionname=NAME]\n        [-rawsettings NAME=VALUE...]\n  Connects to a site given as a URL or a stored session name;\n  the switches apply to a stored site as well as to a URL.\n  -timeout is the server response timeout in seconds.\n  -implicit and -explicit choose the TLS mode of an FTP\n  session (implicit TLS uses port 990 when the URL names no\n  port); -passive turns the FTP data connection policy on or\n  off; -clientcert is the TLS client certificate file;\n  -sessionname is the name this connection is logged under.\n  -rawsettings sets session settings by upstream's names. This\n  build applies the proxy ones (ProxyMethod=None|SOCKS4|SOCKS5|\n  HTTP|Telnet|Cmd, ProxyHost, ProxyPort, ProxyUsername,\n  ProxyPassword, ProxyTelnetCommand, ProxyLocalCommand,\n  ProxyDNS=0|1|2, ProxyLocalhost=0|1, ProxyExcludeList), the FTP\n  engine's policy (FtpPasvMode=0|1, FtpForcePasvIp=0|1|2,\n  FtpUseMlsd=0|1|2, FtpAccount) and the TLS policy (Ftps=0|1|2|3,\n  MinTlsVersion, MaxTlsVersion, TlsCertificateFile,\n  TlsCertificateKeyFile, CaCertificateFile, CaCertificateDir,\n  PinnedPublicKey); any other setting is refused rather than\n  dropped.",
    ),
    (
        "option",
        "option [ <name> [ <value> ] ]\n  Shows or changes a setting: echo, batch, confirm, resume,\n  transfer, include, exclude, failonnomatch, synchdelete,\n  sftpriskypublish, ftpriskypublish, reconnecttime, editor, editmaxsize, preset. Without a name it\n  prints every setting; a name or a value may be abbreviated\n  as long as the abbreviation is unambiguous.",
    ),
    (
        "presets",
        "presets\n  Lists the transfer presets from the user configuration.\n  A preset is stored with 'savepreset <name> <setting>...'\n  (transfer=binary|ascii|automatic, preservetime=on|off|all,\n  neweronly, speed=<KB/s>, resumesupport=on|off|<KB>,\n  permissions=<octal>|off|fromfile, host=, user=, remotedir=,\n  localdir=, mask=); 'rmspreset <name>' removes one.\n  'option preset <name>' makes a preset the default for the\n  following transfer commands, 'option preset off' disables\n  presets for this session (even matching rules); a stored\n  site loads its own when it is opened.",
    ),
    (
        "put",
        "put [ <switches> ] <file> [ <file>... ] [ <target> ]\n  Uploads files; the switches of 'get' (on uploads,\n  -permissions without a value keeps the local file's own\n  mode on the server); -append adds to the remote file\n  instead of replacing it (native SFTP only, and not\n  together with -resume); -latest uploads only the newest\n  local file the command named.",
    ),
    ("pwd", "pwd\n  Prints the remote working directory."),
    (
        "rm",
        "rm [ -onlyfile ] [ -versionid=ID ] <file> [ <file>... ]\n  Deletes remote files (masks allowed); -onlyfile skips\n  directories. On S3, -versionid deletes just that version\n  (including a delete marker) instead of the current object.",
    ),
    (
        "rmdir",
        "rmdir <directory> [ <directory>... ]\n  Deletes empty remote directories.",
    ),
    (
        "rmsession",
        "rmsession <name>\n  Removes the stored session <name>.",
    ),
    (
        "rmspreset",
        "rmspreset <name>\n  Removes the transfer preset <name>; if it was active,\n  transfers go back to their own settings.",
    ),
    (
        "savepreset",
        "savepreset <name> <setting>[=<value>]...\n  Stores or updates a transfer preset; settings without a\n  value (neweronly) are switches. See 'help presets'.",
    ),
    (
        "savesession",
        "savesession <name> [ options ]\n  Stores the current session, or the one the options\n  describe, under <name>; -preset=NAME also stores the\n  transfer preset the site should load (-preset= clears it),\n  and -rawsettings NAME=VALUE... stores session settings with\n  it (the ones 'open -rawsettings' applies: proxy, FTP engine\n  and TLS policy; a proxy password is encrypted like a session\n  password).",
    ),
    (
        "show",
        "show\n  Not available in this build: the connection runs the SFTP\n  subsystem, so remote shell commands cannot be shown.",
    ),
    (
        "session",
        "session [ <index> ]\n  Lists the open sessions and prints which one is active;\n  with a 1-based <index> it switches to that session.",
    ),
    (
        "sessions",
        "sessions [ NAME | list | export <file> | import <file> ]\n  Lists the stored sites, opens one by name, or exports and\n  imports the whole list.",
    ),
    (
        "backup",
        "backup export <file> | import <file>\n  Encrypts portable backups with the independent password in\n  SSHBOSS_BACKUP_PASSWORD (6 or more bytes). Keep the password safe.\n  Existing plaintext backup files are not imported by this command.",
    ),
    (
        "etag",
        "etag <file> -match=ETAG | -nomatch=ETAG | -get | -clear\n  Records an ETag precondition for one WebDAV path with this\n  session: an upload, a delete or a move of that path then\n  sends it in the If header next to any lock token, so the\n  server refuses (412) a write over a version this client has\n  not seen instead of accepting it. '-get' prints the ETag the\n  server reports now and says so when the path is not there,\n  '-clear' forgets the precondition. Give exactly one of the\n  four. A protocol with no ETags is refused rather than left\n  believing a write is conditional.",
    ),
    (
        "lock",
        "lock <file> [-timeout=SECONDS]\n  Takes an exclusive WebDAV write lock on one file and\n  remembers its token: uploads, deletes and moves of that\n  path then carry it, so the server refuses a write the lock\n  should prevent instead of accepting it.",
    ),
    (
        "property",
        "property <file> -get=NAME | property <file> -set=NAME=VALUE\n  Reads or writes one WebDAV dead property of a file, in this\n  client's own namespace. '-get' prints 'NAME is not set' when\n  the server says the property does not exist.",
    ),
    (
        "stat",
        "stat <file>\n  Prints the listing line of a remote path, as ls -l shows\n  it. The key/value breakdown of attr stays available there.",
    ),
    (
        "synchronize",
        "synchronize local|remote|both [ <localdir> [ <remotedir> ] ]\n  [ -delete ] [-nodelete] [-mirror] [-preview]\n  [-criteria=time|size|checksum|either|both|none] [-filemask=<mask>]\n  [-transfer=binary|ascii|automatic] [-nonrecursive]\n  The criteria say what counts as a change: 'time' (the\n  default) copies a file the source has newer, 'size' one of\n  a different size, 'checksum' one whose contents differ and\n  'none' every file. 'either' and its synonym 'both' compare\n  the time and the size, and the three comparisons may also\n  be listed, as in -criteria=time,checksum. In the 'both'\n  direction the record of the previous synchronization\n  decides, so 'checksum' and 'none' are refused there.",
    ),
    (
        "symlink",
        "symlink <target> <link>\n  Same as 'ln'.",
    ),
    (
        "terminal",
        "terminal\n  Opens an interactive shell terminal on the server.",
    ),
    (
        "unlock",
        "unlock <file>\n  Releases the lock 'lock <file>' took in this session.",
    ),
    (
        "versions",
        "versions [ <object-or-prefix> ]\n  Lists S3 object versions and delete markers. An object path\n  lists that exact key; a bucket or trailing-slash prefix\n  lists every matching key. Results are paginated.",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchMode {
    Off,
    On,
    Abort,
    Continue,
}

impl BatchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Abort => "abort",
            Self::Continue => "continue",
        }
    }

    pub fn aborts_script(self) -> bool {
        matches!(self, Self::On | Self::Abort)
    }

    pub fn is_non_interactive(self) -> bool {
        !matches!(self, Self::Off)
    }
}

struct ConnectedSlot {
    spec: ParsedSiteSpec,
    /// Shared so a slot can hold the very session a tab is already using: the
    /// GUI's console panel runs a command on the connection the user picked,
    /// instead of opening a second one to the same server.
    session: Arc<dyn RemoteSession>,
    remote_cwd: String,
}

/// Session defaults passed on the top-level CLI (`-hostkey=`, `-privatekey=`,
/// `-timeout=`, `-rawsettings`, etc.) that apply to every `open` in `-script` /
/// `-command` / `-server` unless overridden by `open`'s own arguments.
#[derive(Debug, Clone, Default)]
pub struct CliSessionDefaults {
    pub hostkey: Option<String>,
    pub password: Option<String>,
    pub privatekey: Option<String>,
    pub passphrase: Option<String>,
    pub username: Option<String>,
    pub port: Option<u16>,
    pub timeout_secs: Option<u64>,
    pub clientcert: Option<String>,
    pub sessionname: Option<String>,
    pub ftps_mode: Option<u8>,
    pub ftp_pasv_mode: Option<bool>,
    pub raw_pairs: Vec<String>,
}

pub struct ScriptRunConfig {
    pub config_dir: PathBuf,
    pub locale: String,
    pub batch_mode: BatchMode,
    pub confirm: bool,
    pub echo: bool,
    pub log_level: i32,
    pub server_mode: bool,
    pub parameters: Vec<String>,
    pub cli_defaults: CliSessionDefaults,
}

impl Default for ScriptRunConfig {
    pub(super) fn default() -> Self {
        Self {
            config_dir: sshboss_platform::default_config_dir(),
            locale: select_cli_locale_from_env(),
            batch_mode: BatchMode::Off,
            confirm: true,
            echo: false,
            log_level: 0,
            server_mode: false,
            parameters: Vec::new(),
            cli_defaults: CliSessionDefaults::default(),
        }
    }
}

/// Where an embedded interpreter's messages go. The console client prints to
/// the process's own streams; the GUI shows what a command wrote in its output
/// panel, so it installs a sink instead of reading the terminal's stdout.
pub type ScriptConsoleSink = Arc<dyn Fn(&str, bool) + Send + Sync>;

pub struct ScriptInterpreter {
    cfg: ScriptRunConfig,
    logger: SessionLogger,
    secret_vault: Option<Arc<dyn SecretVault>>,
    /// The backup password an embedder set with `set_backup_password`;
    /// `backup` falls back to `SSHBOSS_BACKUP_PASSWORD` when it is None.
    backup_password: Option<Zeroizing<String>>,
    console: Option<ScriptConsoleSink>,
    /// The slot this interpreter adopted from a tab the user already opened,
    /// so `ls` on the active tab lists that tab's directory, not the
    /// interpreter's own (empty) working directory.
    adopted_slot: Option<usize>,
    local_cwd: PathBuf,
    slots: Vec<ConnectedSlot>,
    active_slot: usize,

    transfer_mode: TransferMode,
    resume_support: ResumeSupportMode,
    option_mask: FileMask,
    option_mask_used: bool,
    fail_on_nomatch: bool,
    synch_delete: bool,
    sftp_risky_publish: bool,
    /// The acknowledgement an FTP(S) publish of an existing file needs,
    /// `option ftpriskypublish`, as `put`, `edit` and `keepuptodate` ask for it.
    ftp_risky_publish: bool,
    reconnect_time_secs: u64,
    editor_cmd: String,
    edit_max_size: u64,
    active_preset_name: Option<String>,
    presets_disabled: bool,

    errors: usize,
    should_exit: bool,
}

impl ScriptInterpreter {
    pub fn new(cfg: ScriptRunConfig, logger: SessionLogger) -> Self {
        let local_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self {
            cfg,
            logger,
            secret_vault: None,
            backup_password: None,
            console: None,
            adopted_slot: None,
            local_cwd,
            slots: Vec::new(),
            active_slot: 0,
            transfer_mode: TransferMode::Binary,
            resume_support: ResumeSupportMode::Smart(100 * 1024),
            option_mask: FileMask::default(),
            option_mask_used: false,
            fail_on_nomatch: false,
            synch_delete: false,
            sftp_risky_publish: false,
            ftp_risky_publish: false,
            reconnect_time_secs: 120,
            editor_cmd: String::new(),
            edit_max_size: 16 * 1024 * 1024,
            active_preset_name: None,
            presets_disabled: false,
            errors: 0,
            should_exit: false,
        }
    }

    /// Uses the Commander process's already-unlocked vault for saved-session
    /// commands instead of attempting to read the password-wrapped key with
    /// the standalone OS vault implementation.
    pub fn set_secret_vault(&mut self, vault: Arc<dyn SecretVault>) {
        self.secret_vault = Some(vault);
    }

    /// Sets the independent backup password `backup export`/`import` uses
    /// instead of `SSHBOSS_BACKUP_PASSWORD`. An embedder that already holds
    /// the password in memory - a GUI that asked for it, or a case that would
    /// otherwise race every other test in the binary through the process
    /// environment - passes it here.
    pub fn set_backup_password(&mut self, password: Zeroizing<String>) {
        self.backup_password = Some(password);
    }

    pub fn set_console(&mut self, sink: ScriptConsoleSink) {
        self.console = Some(sink);
    }

    /// Keeps the output the sink is given, so a caller can read what a command
    /// printed instead of only streaming it. The GUI's command panel needs
    /// both: the stream while it runs, the collected text to answer with.
    /// Runs a line and hands back what it printed on each channel.
    ///
    /// A GUI command panel cannot read a terminal and cannot answer a prompt,
    /// so the line runs with a collector attached and the caller gets the text
    /// as well as the output. Returns whether the line succeeded.
    pub async fn run_captured(&mut self, raw_line: &str) -> (bool, String, String) {
        let output = self.capture_console();
        let ok = Box::pin(self.execute_line(raw_line)).await;
        let (stdout, stderr) = Self::collected_console(&output);
        (ok, stdout, stderr)
    }

    pub fn capture_console(&mut self) -> Arc<Mutex<Vec<(String, bool)>>> {
        let seen: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_seen = Arc::clone(&seen);
        self.set_console(Arc::new(move |text: &str, is_error: bool| {
            sink_seen
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push((text.to_string(), is_error));
        }));
        seen
    }

    /// The lines the console has been given so far, joined into one string
    /// per channel: what a command printed and what it reported as errors.
    pub fn collected_console(output: &Arc<Mutex<Vec<(String, bool)>>>) -> (String, String) {
        let seen = output.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut stdout = String::new();
        let mut stderr = String::new();
        for (text, is_error) in seen.iter() {
            if *is_error { stderr.push_str(text); } else { stdout.push_str(text); }
        }
        (stdout, stderr)
    }

    /// Adds the active tab's live session and working directories as the
    /// interpreter's first slot, so a GUI command acts on the connection the
    /// user is looking at.
    pub fn adopt_session(&mut self, spec: ParsedSiteSpec, session: Arc<dyn RemoteSession>, remote_cwd: String, local_cwd: PathBuf) {
        self.local_cwd = local_cwd;
        self.slots = vec![ConnectedSlot { spec, session, remote_cwd }];
        self.active_slot = 0;
        self.adopted_slot = Some(0);
    }

    /// Sets the local working directory without opening a session, so `lpwd`
    /// and `lcd` start in the panel the user is looking at.
    pub fn set_local_dir(&mut self, local_cwd: PathBuf) {
        self.local_cwd = local_cwd;
    }

    /// Returns the interpreter's current local working directory, even when no
    /// remote session slot is open.
    pub fn local_dir(&self) -> &Path {
        &self.local_cwd
    }

    /// The working directories after a command ran, so the panes follow `cd`
    /// and `lcd` exactly as they do in the console client.
    pub fn working_directories(&self) -> Option<(PathBuf, String)> {
        let slot = self.slots.get(self.active_slot)?;
        Some((self.local_cwd.clone(), slot.remote_cwd.clone()))
    }

    pub fn error_count(&self) -> usize {
        self.errors
    }

    pub fn should_exit(&self) -> bool {
        self.should_exit
    }

    pub(super) fn tr<'a>(&self, msg: &'a str) -> &'a str {
        translate(CatalogDomain::Cli, &self.cfg.locale, msg)
    }

    pub(super) fn trp(&self, msg: &str, values: &[(&str, &str)]) -> String {
        translate_with(CatalogDomain::Cli, &self.cfg.locale, msg, values)
    }

    pub(super) fn wrong_args(&self, cmd: &str, hint: &str) -> String {
        self.trp(
            "Wrong arguments of '{command}' command. {hint}",
            &[("command", cmd), ("hint", hint)],
        )
    }

    pub(super) fn remote_error(&self, operation: &str, path: &str, reason: &str) -> String {
        let op_tr = self.tr(operation);
        self.trp(
            "Cannot {operation} '{path}'. {reason}",
            &[("operation", op_tr), ("path", path), ("reason", reason)],
        )
    }

    pub(super) fn transfer_failed(&self, name: &str, reason: &str) -> String {
        self.trp(
            "Transfer of '{name}' failed. {reason}",
            &[("name", name), ("reason", reason)],
        )
    }

    pub async fn shutdown(&mut self) {
        // An adopted session belongs to the caller (a GUI tab), which keeps
        // using it after this interpreter is done; it must not be closed here.
        let adopted = self.adopted_slot;
        for (index, slot) in self.slots.drain(..).enumerate() {
            if Some(index) == adopted {
                continue;
            }
            let _ = slot.session.close().await;
        }
        self.logger.finish();
        // The interpreter is finished, so this is the last moment a reason for a
        // dropped log record can reach anyone; after it the logger is only
        // dropped. Not `emit_error`, because the commands succeeded or failed on
        // their own merits and `self.errors` counts those. Not `emit_status`
        // either: a user who asked for a log with `-log=` and did not get it has
        // to be told whatever the log level says.
        if let Some(reason) = self.logger.write_failure() {
            let warning = format!("Warning: {reason}\n");
            if let Some(console) = self.console.clone() {
                console(&warning, true);
            } else {
                eprint!("{warning}");
            }
        }
    }

    pub(super) fn emit_error(&mut self, msg: &str) {
        if let Some(console) = self.console.clone() {
            console(&format!("{msg}\n"), true);
            self.logger.record_group_failure(msg);
            self.errors += 1;
            return;
        }
        let _ = writeln!(std::io::stderr(), "{msg}");
        let _ = std::io::stderr().flush();
        self.logger.record_group_failure(msg);
        self.errors += 1;
    }

    pub(super) fn emit_status(&self, msg: &str) {
        if let Some(console) = self.console.as_ref() {
            if self.cfg.log_level >= 0 {
                console(&format!("{msg}\n"), false);
            }
            return;
        }
        if self.cfg.log_level >= 0 {
            println!("{msg}");
            let _ = std::io::stdout().flush();
        }
    }

    /// Writes a command's normal output to whoever consumes it: the GUI's
    /// output panel when one is attached, otherwise stdout as before.
    pub(super) fn out(&self, message: &str) {
        match self.console.as_ref() {
            Some(console) => console(&format!("{message}\n"), false),
            None => println!("{message}"),
        }
    }

    /// Writes an error line the same way, keeping it on the error channel.
    pub(super) fn err(&self, message: &str) {
        match self.console.as_ref() {
            Some(console) => console(&format!("{message}\n"), true),
            None => eprintln!("{message}"),
        }
    }

    /// A status line from a callback that runs while the interpreter's logger
    /// is borrowed: the same routing as `out`, without needing `&self`.
    pub(super) fn status_to(console: Option<&ScriptConsoleSink>, message: &str) {
        match console {
            Some(console) => console(&format!("{message}\n"), false),
            None => {
                println!("{message}");
                let _ = std::io::stdout().flush();
            }
        }
    }

    /// Progress output for a transfer: the panel when one is attached, and
    /// the terminal's own progress meter when not. A free function because
    /// the progress callback runs inside a `move` closure that must not hold
    /// the whole interpreter.
    pub(super) fn progress_to(console: Option<&ScriptConsoleSink>, message: &str) {
        match console {
            Some(console) => console(message, false),
            None => {
                print!("{message}");
                let _ = std::io::stdout().flush();
            }
        }
    }

    /// Writes part of a line (progress bars, prompts) with no trailing newline.
    pub(super) fn out_raw(&self, message: &str) {
        match self.console.as_ref() {
            Some(console) => console(message, false),
            None => {
                print!("{message}");
                let _ = std::io::stdout().flush();
            }
        }
    }

    /// Writes part of a line to the error channel.
    pub(super) fn err_raw(&self, message: &str) {
        match self.console.as_ref() {
            Some(console) => console(message, true),
            None => {
                eprint!("{message}");
                let _ = std::io::stderr().flush();
            }
        }
    }

    pub(super) fn is_interactive_confirm(&self) -> bool {
        !self.cfg.server_mode
            && !self.cfg.batch_mode.is_non_interactive()
            && self.cfg.confirm
            && stdin_is_terminal()
    }

    pub(super) fn is_interactive_auth(&self) -> bool {
        !self.cfg.server_mode
            && !self.cfg.batch_mode.is_non_interactive()
            && stdin_is_terminal()
    }

    pub(super) fn apply_cli_defaults(&self, spec: &mut ParsedSiteSpec) -> Result<(), String> {
        let d = &self.cfg.cli_defaults;
        if let Some(hk) = d.hostkey.as_deref().filter(|s| !s.is_empty()) {
            if spec.session.hostkey.is_empty() {
                spec.session.hostkey = hk.to_string();
            }
        }
        if let Some(ref pw) = d.password {
            if spec.session.password.is_none() {
                spec.session.password = Some(pw.clone());
            }
        }
        if let Some(ref pk) = d.privatekey {
            if spec.session.keyfile.is_none() {
                spec.session.keyfile = Some(expand_tilde(pk));
            }
        }
        if let Some(ref pp) = d.passphrase {
            if spec.passphrase.is_none() {
                spec.passphrase = Some(pp.clone());
            }
        }
        if let Some(ref u) = d.username {
            if spec.session.username.is_empty() {
                spec.session.username = u.clone();
            }
        }
        if let Some(p) = d.port {
            if !spec.explicit_port {
                spec.session.port = p;
                spec.explicit_port = true;
            }
        }
        if let Some(t) = d.timeout_secs {
            spec.timeout_secs = t;
        }
        if let Some(ref cc) = d.clientcert {
            spec.raw_fields
                .entry("tls_certificate_file".to_string())
                .or_insert_with(|| expand_tilde(cc));
        }
        if let Some(ftps) = d.ftps_mode {
            spec.raw_fields
                .entry("ftps".to_string())
                .or_insert_with(|| ftps.to_string());
        }
        if let Some(pasv) = d.ftp_pasv_mode {
            spec.raw_fields
                .entry("ftp_pasv_mode".to_string())
                .or_insert_with(|| (if pasv { "1" } else { "0" }).to_string());
        }
        if let Some(ref sn) = d.sessionname {
            if !sn.is_empty() && spec.explicit_session_name.is_none() {
                spec.session_label = sn.clone();
                spec.explicit_session_name = Some(sn.clone());
            }
        }
        if !d.raw_pairs.is_empty() {
            apply_raw_settings(spec, &d.raw_pairs)?;
        }
        Ok(())
    }

    pub async fn connect_initial_site(&mut self, mut spec: ParsedSiteSpec) -> Result<(), String> {
        apply_env_credential_fallbacks(&mut spec);
        let log_res = self.open_slot_from_spec(spec).await;
        if let Err(ref e) = log_res {
            self.emit_error(e);
        }
        log_res
    }

    pub(super) async fn open_slot_from_spec(&mut self, mut spec: ParsedSiteSpec) -> Result<(), String> {
        if !spec.session.local_dir.is_empty() {
            let expanded = PathBuf::from(expand_tilde(&spec.session.local_dir));
            if expanded.is_dir() {
                self.local_cwd = expanded;
            }
        }
        if !spec.preset_name.is_empty() {
            if spec.preset_name.eq_ignore_ascii_case("off") {
                self.active_preset_name = None;
                self.presets_disabled = true;
            } else {
                let preset_store = TransferPresetStore::load_with_vault(
                    &self.cfg.config_dir,
                    self.secret_vault.as_deref().unwrap_or(&DefaultOsVault),
                )?;
                let Some(found) = preset_store.find(&spec.preset_name) else {
                    let p = TransferPresetStore::presets_path(&self.cfg.config_dir);
                    let p_str = p.display().to_string();
                    return Err(self.trp(
                        "There is no transfer preset named '{name}' in '{path}'.",
                        &[("name", &spec.preset_name), ("path", &p_str)],
                    ));
                };
                self.active_preset_name = Some(found.name.clone());
                self.presets_disabled = false;
            }
        }

        // Remote desktop schemes do not open a file tree — they produce a viewer
        // ticket (xfreerdp / vncviewer / remote-viewer / waypipe)
        // or a .rdp/.vv file when no viewer is installed / in headless mode.
        if is_desktop_scheme(spec.session.protocol) {
            return self.open_desktop_slot_from_spec(spec).await;
        }

        let collected_events: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink_events = Arc::clone(&collected_events);
        let ssh_sink: sshboss_proto::ssh::SshEventLogger = Arc::new(move |msg: &str| {
            sink_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(msg.to_string());
        });

        // Keep the stored spec unchanged; temporary plaintext paths exist only
        // until the connection attempt completes, including on error.
        let mut dial_spec = spec.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = self.secret_vault.as_deref().unwrap_or(&default_vault);
        let _temporary_keys = crate::vault_material::materialize_vault_key_paths(&mut dial_spec, &self.cfg.config_dir, vault)?;
        let connect_res = connect_site_spec_with_vault(
            &dial_spec,
            &self.cfg.config_dir,
            self.is_interactive_confirm(),
            self.is_interactive_auth(),
            &self.cfg.locale,
            self.cfg.log_level,
            Some(ssh_sink),
            self.secret_vault.clone(),
        )
        .await;

        for ev in collected_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            self.logger.log_event(&ev);
        }

        let session = connect_res.map_err(|err| {
            self.trp(
                "Cannot open session to {host}: {reason}",
                &[("host", &spec.session.host), ("reason", &err)],
            )
        })?;

        let remote_cwd = if !spec.session.initial_dir.is_empty() {
            let want = resolve_remote_path("/", &spec.session.initial_dir);
            if is_ssh_scheme(session.scheme()) {
                if want != "/" {
                    match session.stat(&want).await {
                        Ok(Some(info)) if !info.is_dir && !info.is_symlink => {
                            let _ = session.close().await;
                            let reason = format!("'{want}' is not a directory.");
                            return Err(self.trp(
                                "Cannot open session to {host}: {reason}",
                                &[("host", &spec.session.host), ("reason", &reason)],
                            ));
                        }
                        Ok(None) => {
                            let _ = session.close().await;
                            let reason = format!(
                                "Initial remote directory '{want}' does not exist: {}",
                                self.tr("There is no such file or directory.")
                            );
                            return Err(self.trp(
                                "Cannot open session to {host}: {reason}",
                                &[("host", &spec.session.host), ("reason", &reason)],
                            ));
                        }
                        Err(e) => {
                            let _ = session.close().await;
                            let reason = e.to_string();
                            return Err(self.trp(
                                "Cannot open session to {host}: {reason}",
                                &[("host", &spec.session.host), ("reason", &reason)],
                            ));
                        }
                        Ok(Some(_)) => {}
                    }
                }
                session.realpath(&want).await.unwrap_or(want)
            } else {
                want
            }
        } else {
            session.pwd().await.unwrap_or_else(|_| "/".to_string())
        };
        let display_name = slot_display_name_from_spec(&spec);
        let xml_name = xml_session_name(&spec);
        self.logger.set_session_name(&xml_name);
        spec.timeout_secs = self.reconnect_time_secs.max(spec.timeout_secs);
        self.slots.push(ConnectedSlot {
            spec,
            session: Arc::from(session),
            remote_cwd: remote_cwd.clone(),
        });
        self.active_slot = self.slots.len() - 1;
        self.emit_status(&self.trp("Session '{host}' opened.", &[("host", &display_name)]));
        self.emit_status(&self.trp(
            "Connected, the remote directory is {path}",
            &[("path", &remote_cwd)],
        ));
        Ok(())
    }

    pub(super) async fn open_desktop_slot_from_spec(&mut self, spec: ParsedSiteSpec) -> Result<(), String> {
        use sshboss_platform::desktop::{launch_remote_desktop, DesktopTicket};
        use sshboss_proto::remote_desktop::{DesktopOptions, RemoteDesktopConnectConfig, RemoteDesktopKind, ticket_from_config};

        let collected_events: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink_events = Arc::clone(&collected_events);
        let ssh_sink: sshboss_proto::ssh::SshEventLogger = Arc::new(move |msg: &str| {
            sink_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(msg.to_string());
        });

        // Keep the stored spec unchanged; temporary plaintext paths exist only
        // until the connection attempt completes, including on error.
        let mut dial_spec = spec.clone();
        let default_vault = DefaultOsVault;
        let vault: &dyn SecretVault = self.secret_vault.as_deref().unwrap_or(&default_vault);
        let _temporary_keys = crate::vault_material::materialize_vault_key_paths(&mut dial_spec, &self.cfg.config_dir, vault)?;
        let connect_res = connect_site_spec_with_vault(
            &dial_spec,
            &self.cfg.config_dir,
            self.is_interactive_confirm(),
            self.is_interactive_auth(),
            &self.cfg.locale,
            self.cfg.log_level,
            Some(ssh_sink),
            self.secret_vault.clone(),
        )
        .await;

        for ev in collected_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            self.logger.log_event(&ev);
        }

        let session = connect_res.map_err(|err| {
            self.trp(
                "Cannot open session to {host}: {reason}",
                &[("host", &spec.session.host), ("reason", &err)],
            )
        })?;

        let kind = RemoteDesktopKind::from_scheme(spec.session.protocol)
            .unwrap_or(RemoteDesktopKind::Rdp);
        let port = if spec.session.port == 0 {
            spec.session.protocol.default_port()
        } else {
            spec.session.port
        };
        let target = format!("{}:{}", spec.session.host, port);
        let desktop_opts = DesktopOptions::from_raw_fields(&spec.raw_fields);
        let tunneled = spec
            .session
            .tunnel
            .as_ref()
            .map(|t| t.enabled && !t.host.trim().is_empty())
            .unwrap_or(false);
        // Timeout and proxy/tls are already validated by connect_site_spec; reuse defaults for ticket.
        let cfg = RemoteDesktopConnectConfig {
            scheme: spec.session.protocol,
            kind,
            host: spec.session.host.clone(),
            port,
            username: if spec.session.username.is_empty() {
                None
            } else {
                Some(spec.session.username.clone())
            },
            password: spec.session.password.clone().map(zeroize::Zeroizing::new),
            domain: desktop_opts.domain.clone(),
            desktop_opts: desktop_opts.clone(),
            tls: sshboss_proto::tls::TlsSettings::default(),
            proxy: None,
            timeout: std::time::Duration::from_secs(spec.timeout_secs.max(1)),
        };

        // If we are already SSH-connected to the same host, probe whether the
        // requested desktop server is actually installed there. When it is not
        // available we prompt (interactive) to cancel or install via a
        // compatible distro-detecting script executed over that SSH session.
        // This satisfies: "if we are connected by ssh to a server and we press
        // the button to connect by remote desktop, if the appropriate remote
        // desktop connection is not available on the server we should be
        // prompted that it is not available and given the option of cancelling
        // or installing via a script that will be compatible."
        let ssh_probe_idx = self.slots.iter().position(|s| {
            s.spec.session.host.eq_ignore_ascii_case(&spec.session.host)
                && matches!(
                    s.spec.session.protocol,
                    ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh
                )
                && !s.session.scheme().is_remote_desktop()
        });
        if let Some(ssh_idx) = ssh_probe_idx {
            let probe = sshboss_proto::remote_desktop::probe_command_for_kind(kind);
            let probe_available = {
                let sess = &self.slots[ssh_idx].session;
                match sess.exec_command(probe).await {
                    Ok(out) => out.exit_code == Some(0),
                    Err(_) => false,
                }
            };
            let available = probe_available;
            if !available {
                let pkg = sshboss_proto::remote_desktop::server_package_name(kind);
                let descr = sshboss_proto::remote_desktop::server_description(kind);
                let prefs = crate::PreferencesStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
                let install_script = crate::resolve_install_script(&prefs, kind.as_str())
                    .map(|(eff, _, _)| eff)
                    .unwrap_or_else(|| sshboss_proto::remote_desktop::install_script_for_kind(kind));
                let msg = self.trp(
                    "Remote desktop ({kind}) is not available on server '{host}': {descr} ({pkg}) not found. Install it now?",
                    &[
                        ("kind", kind.as_str()),
                        ("host", &spec.session.host),
                        ("descr", descr),
                        ("pkg", pkg),
                    ],
                );
                // In batch / non-interactive mode we must not block, but we
                // still surface the script so the user can run it manually.
                if !self.is_interactive_confirm() {
                    // Emit a machine-readable hint plus the install script to stderr/log
                    let hint = format!(
                        "{msg} Run this script on the server via SSH:\n{install_script}\nOr press cancel and install manually."
                    );
                    self.emit_error(&hint);
                    self.logger.log_event(&hint);
                    let reason = format!(
                        "{} not available on {} — install script: see log or run via SSH",
                        kind.as_str(),
                        spec.session.host
                    );
                    let _ = session.close().await;
                    return Err(self.trp(
                        "Cannot open session to {host}: {reason}",
                        &[("host", &spec.session.host), ("reason", &reason)],
                    ));
                }
                // Interactive prompt: cancel or install via compatible script.
                eprintln!("\n{msg}");
                eprintln!(
                    "The following compatible installer will be run on the server over SSH:\n---\n{install_script}\n---"
                );
                let prompt = self.trp("Install {pkg} on {host} now?", &[("pkg", pkg), ("host", &spec.session.host)]);
                let do_install = prompt_yes_no_tty(&format!("{prompt} [y/N]: "), &self.cfg.locale);
                if do_install {
                    self.emit_status(&self.trp(
                        "Installing {pkg} on {host} via SSH...",
                        &[("pkg", pkg), ("host", &spec.session.host)],
                    ));
                    self.logger.log_event(&format!("Installing {} on {} via SSH", pkg, spec.session.host));
                    // Execute the installer via the same SSH session. The script is
                    // idempotent and detects the remote OS (apt/dnf/yum/pacman/zypper).
                    let install_res = {
                        let sess = &self.slots[ssh_idx].session;
                        sess.exec_command(&install_script).await
                    };
                    match install_res {
                        Ok(out) => {
                            let stdout = String::from_utf8_lossy(&out.stdout);
                            let stderr = String::from_utf8_lossy(&out.stderr);
                            if !stdout.is_empty() {
                                self.emit_status(&stdout.to_string());
                            }
                            if !stderr.is_empty() {
                                eprintln!("{stderr}");
                            }
                            self.logger.log_event(&format!(
                                "Install exit={:?} stdout={} stderr={}",
                                out.exit_code,
                                stdout.chars().take(400).collect::<String>(),
                                stderr.chars().take(400).collect::<String>()
                            ));
                            if out.exit_code != Some(0) {
                                let reason = format!(
                                    "Installer for {pkg} failed (exit {:?}): {}",
                                    out.exit_code,
                                    if stderr.is_empty() { stdout.to_string() } else { stderr.to_string() }
                                );
                                let _ = session.close().await;
                                return Err(self.trp(
                                    "Cannot open session to {host}: {reason}",
                                    &[("host", &spec.session.host), ("reason", &reason)],
                                ));
                            }
                            // Re-probe after install
                            let reprobe = {
                                let sess = &self.slots[ssh_idx].session;
                                sess.exec_command(probe).await
                            };
                            let now_available = reprobe.map(|o| o.exit_code == Some(0)).unwrap_or(false);
                            if !now_available {
                                let reason = format!("{pkg} still not available after install — check log");
                                let _ = session.close().await;
                                return Err(self.trp(
                                    "Cannot open session to {host}: {reason}",
                                    &[("host", &spec.session.host), ("reason", &reason)],
                                ));
                            }
                            self.emit_status(&self.trp(
                                "{pkg} installed successfully on {host}.",
                                &[("pkg", pkg), ("host", &spec.session.host)],
                            ));
                        }
                        Err(e) => {
                            let reason = format!("SSH install failed: {e}");
                            let _ = session.close().await;
                            return Err(self.trp(
                                "Cannot open session to {host}: {reason}",
                                &[("host", &spec.session.host), ("reason", &reason)],
                            ));
                        }
                    }
                } else {
                    let reason = format!(
                        "{} not available on {} — cancelled (run installer manually to enable {})",
                        kind.as_str(),
                        spec.session.host,
                        descr
                    );
                    let _ = session.close().await;
                    return Err(self.trp(
                        "Cannot open session to {host}: {reason}",
                        &[("host", &spec.session.host), ("reason", &reason)],
                    ));
                }
            }
        } else {
            // No SSH session to probe — fall back to lightweight TCP probe when direct
            // (non-tunneled) RDP/VNC/SPICE. If the port is not listening we treat it as
            // "not available" and surface the installer script for manual use.
            if !tunneled
                && matches!(
                    kind,
                    sshboss_proto::remote_desktop::RemoteDesktopKind::Rdp
                        | sshboss_proto::remote_desktop::RemoteDesktopKind::Vnc
                        | sshboss_proto::remote_desktop::RemoteDesktopKind::Spice
                )
            {
                let tcp_available = sshboss_proto::remote_desktop::check_tcp_availability(&spec.session.host, port).await;
                if !tcp_available {
                    let pkg = sshboss_proto::remote_desktop::server_package_name(kind);
                    let descr = sshboss_proto::remote_desktop::server_description(kind);
                    let prefs =
                        crate::PreferencesStore::load_with_vault(&self.cfg.config_dir, self.secret_vault.as_deref().unwrap_or(&DefaultOsVault))?;
                    let install_script = crate::resolve_install_script(&prefs, kind.as_str())
                        .map(|(eff, _, _)| eff)
                        .unwrap_or_else(|| {
                            sshboss_proto::remote_desktop::install_script_for_kind(kind)
                        });
                    // Only prompt if interactive; otherwise just log and continue to ticket
                    // (the viewer will fail with connection refused, but we have already warned).
                    if self.is_interactive_confirm() {
                        let msg = self.trp(
                            "Remote desktop ({kind}) does not appear to be listening on {host}:{port} ({descr}, {pkg}). Install it on the server?",
                            &[
                                ("kind", kind.as_str()),
                                ("host", &spec.session.host),
                                ("port", &port.to_string()),
                                ("descr", descr),
                                ("pkg", pkg),
                            ],
                        );
                        eprintln!("\n{msg}");
                        eprintln!("If you have SSH access, run this compatible installer on the server:\n---\n{install_script}\n---");
                        let prompt = self.trp("Continue to launch viewer anyway?", &[("pkg", pkg)]);
                        let cont = prompt_yes_no_tty(&format!("{prompt} [y/N]: "), &self.cfg.locale);
                        if !cont {
                            let reason = format!("{} not listening on {}:{} — cancelled", kind.as_str(), spec.session.host, port);
                            let _ = session.close().await;
                            return Err(self.trp(
                                "Cannot open session to {host}: {reason}",
                                &[("host", &spec.session.host), ("reason", &reason)],
                            ));
                        }
                    } else {
                        let hint = format!(
                            "Note: {} not listening on {}:{} ({}) — server package {} not detected. Installer:\n{}",
                            kind.as_str(),
                            spec.session.host,
                            port,
                            descr,
                            pkg,
                            install_script
                        );
                        self.logger.log_event(&hint);
                        // In batch mode we do not block, just continue to produce a ticket/gateway
                        // so headless HTTP can still download the .rdp file.
                    }
                }
            }
        }

        let proto_ticket = ticket_from_config(&cfg, kind, &target, tunneled, None, None);

        let ticket = DesktopTicket {
            kind: proto_ticket.kind.clone(),
            target: proto_ticket.target.clone(),
            viewer: proto_ticket.viewer.clone(),
            argv: proto_ticket.argv.clone(),
            file_content: proto_ticket.file_content.clone(),
            file_extension: proto_ticket.file_extension.clone(),
            tunneled: proto_ticket.tunneled,
            local_endpoint: proto_ticket.local_endpoint.clone(),
            // The script engine opens no tunnel relay, so it never has a
            // second forwarded port to name.
            local_tls_endpoint: proto_ticket.local_tls_endpoint.clone(),
        };

        // A server-mode run has no client to show a viewer, so it asks for a file
        // ticket and keeps working when no viewer exists. Interactive runs let the
        // platform decide: it is the only layer that knows whether *this* host can
        // start a GUI process. Guessing here from `DISPLAY`/`WAYLAND_DISPLAY` is
        // what made every Windows `open rdp://…` write a file instead of starting
        // `mstsc.exe`.
        let force_file_ticket = self.cfg.server_mode;
        let launch = launch_remote_desktop(&ticket, &self.cfg.config_dir, force_file_ticket)
            .map_err(|e| {
                self.trp(
                    "Cannot open session to {host}: {reason}",
                    &[("host", &spec.session.host), ("reason", &e)],
                )
            })?;

        // Close the probe session — the viewer (or file) is the artifact.
        let _ = session.close().await;

        let display_name = slot_display_name_from_spec(&spec);
        match launch {
            sshboss_platform::desktop::DesktopLaunchResult::Spawned { pid, viewer, .. } => {
                self.emit_status(&self.trp(
                    "Desktop '{host}' opened via {viewer} (pid {pid}).",
                    &[
                        ("host", &display_name),
                        ("viewer", &viewer.display().to_string()),
                        ("pid", &pid.to_string()),
                    ],
                ));
            }
            sshboss_platform::desktop::DesktopLaunchResult::FileTicket { path, viewer_hint } => {
                self.emit_status(&self.trp(
                    "Desktop '{host}' ticket written to {path} (viewer hint: {viewer}).",
                    &[
                        ("host", &display_name),
                        ("path", &path.display().to_string()),
                        ("viewer", &viewer_hint),
                    ],
                ));
                // Also emit a machine-readable line for the HTTP bridge.
                println!("DESKTOP_TICKET {} {}", proto_ticket.kind, path.display());
            }
            sshboss_platform::desktop::DesktopLaunchResult::BrowserGateway { url_hint } => {
                self.emit_status(&self.trp(
                    "Desktop '{host}' ready: {hint}.",
                    &[("host", &display_name), ("hint", &url_hint)],
                ));
                println!("DESKTOP_GATEWAY {} {}", proto_ticket.kind, url_hint);
            }
        }
        Ok(())
    }

    pub(super) fn active_slot(&self) -> Result<&ConnectedSlot, String> {
        self.slots.get(self.active_slot).ok_or_else(|| {
            self.tr("Not connected. Use 'open' to connect to a site first.")
                .to_string()
        })
    }

    /// Executes `-command=...` splitting unquoted `;` into individual commands.
    pub async fn run_command_string(&mut self, command_text: &str, literal: bool) -> i32 {
        let parts = split_semicolon_commands(command_text);
        for part in parts {
            let trimmed = part.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let ok = self.execute_line_with_mode(trimmed, literal).await;
            if self.should_exit {
                break;
            }
            if !ok && self.cfg.batch_mode.aborts_script() {
                break;
            }
        }
        if self.errors == 0 { 0 } else { 1 }
    }

    /// Streams and executes a script line-by-line from any `BufRead` (`-script=FILE`
    /// including `/dev/stdin` / `-`).
    pub async fn run_reader<R: BufRead>(&mut self, mut reader: R) -> i32 {
        let mut raw = String::new();
        loop {
            raw.clear();
            let n = match reader.read_line(&mut raw) {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            let trimmed = raw.trim_end_matches(['\r', '\n']).trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let ok = self.execute_line_with_mode(trimmed, false).await;
            if self.should_exit {
                return if self.errors == 0 { 0 } else { 1 };
            }
            if !ok && self.cfg.batch_mode.aborts_script() {
                return if self.errors == 0 { 0 } else { 1 };
            }
        }
        if self.errors == 0 { 0 } else { 1 }
    }

    /// Executes a script file's lines (`-script=...`).
    pub async fn run_lines(&mut self, lines: &[String]) -> i32 {
        for raw in lines {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let ok = self.execute_line_with_mode(trimmed, false).await;
            if self.should_exit {
                return if self.errors == 0 { 0 } else { 1 };
            }
            if !ok && self.cfg.batch_mode.aborts_script() {
                return if self.errors == 0 { 0 } else { 1 };
            }
        }
        if self.errors == 0 { 0 } else { 1 }
    }

    /// Runs the interactive `sftp> ` prompt loop on stdin.
    pub async fn run_interactive_repl(&mut self) -> i32 {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut line = String::new();
        loop {
            if stdin_is_terminal() {
                print!("sftp> ");
                let _ = std::io::stdout().flush();
            }
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let ok = self.execute_line_with_mode(trimmed, false).await;
            if self.should_exit {
                break;
            }
            if !ok && self.cfg.batch_mode.aborts_script() {
                break;
            }
        }
        if self.errors == 0 { 0 } else { 1 }
    }

    /// Runs the `-server` automation protocol (`SSHBOSS-SERVER 1 ready` -> `SSHBOSS-RESULT 0|1`).
    pub async fn run_server_loop(&mut self) -> i32 {
        println!("SSHBOSS-SERVER 1 ready");
        let _ = std::io::stdout().flush();

        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut line = String::new();
        let mut any_failed = self.errors > 0;

        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
            }
            let trimmed = line.trim_end_matches(['\r', '\n']).trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                println!("SSHBOSS-RESULT 0");
                let _ = std::io::stdout().flush();
                continue;
            }
            let errs_before = self.errors;
            let ok = self.execute_line_with_mode(trimmed, true).await;
            let cmd_failed = !ok || self.errors > errs_before;
            if cmd_failed {
                any_failed = true;
            }
            let _ = std::io::stderr().flush();
            println!("SSHBOSS-RESULT {}", if cmd_failed { 1 } else { 0 });
            let _ = std::io::stdout().flush();
            if self.should_exit {
                break;
            }
        }
        if any_failed { 1 } else { 0 }
    }

    pub async fn execute_line(&mut self, raw_line: &str) -> bool {
        let literal = self.cfg.server_mode;
        self.execute_line_with_mode(raw_line, literal).await
    }

    pub(super) async fn execute_line_with_mode(&mut self, raw_line: &str, literal: bool) -> bool {
        let effective_line = if literal || self.cfg.server_mode {
            raw_line.to_string()
        } else {
            match expand_script_parameters(raw_line, &self.cfg.parameters) {
                Ok(s) => s,
                Err(err) => {
                    self.logger.begin_command_group(raw_line);
                    self.emit_error(&err);
                    self.logger.end_command_group();
                    return false;
                }
            }
        };

        if self.cfg.echo && !self.cfg.server_mode {
            self.out(&crate::script_params::censored_for_log(&effective_line));
            let _ = std::io::stdout().flush();
        }

        let tokens = if let Some(rest) = effective_line.trim_start().strip_prefix('!') {
            let cmd_body = rest.trim();
            if cmd_body.is_empty() {
                vec!["!".to_string()]
            } else {
                vec!["!".to_string(), cmd_body.to_string()]
            }
        } else {
            match tokenize_script_line(&effective_line) {
                Ok(t) => t,
                Err(err) => {
                    self.logger.begin_command_group(&effective_line);
                    self.emit_error(&err);
                    self.logger.end_command_group();
                    return false;
                }
            }
        };

        if tokens.is_empty() {
            return true;
        }

        self.logger.begin_command_group(&effective_line);
        let cmd_raw = &tokens[0];
        let args = &tokens[1..];

        let canonical = match resolve_prefixed_name(COMMAND_NAMES, cmd_raw) {
            PrefixMatch::ExactOrUnique(name) => canonical_alias(name),
            PrefixMatch::Ambiguous(candidates) => {
                let msg = format!("Command '{cmd_raw}' is ambiguous (matches: {candidates}).");
                self.emit_error(&msg);
                self.logger.end_command_group();
                return false;
            }
            PrefixMatch::None => {
                let msg = self.trp(
                    "Unknown command '{command}'. Type 'help' for a list of commands.",
                    &[("command", cmd_raw)],
                );
                self.emit_error(&msg);
                self.logger.end_command_group();
                return false;
            }
        };

        let res = match canonical {
            "exit" => {
                self.should_exit = true;
                Ok(())
            }
            "help" => self.cmd_help(args),
            "echo" => {
                self.out(&args.join(" "));
                let _ = std::io::stdout().flush();
                Ok(())
            }
            "ascii" => {
                self.transfer_mode = TransferMode::Ascii;
                self.out(&self.trp("{name} = {value}", &[("name", "transfer"), ("value", "ascii")]));
                Ok(())
            }
            "binary" => {
                self.transfer_mode = TransferMode::Binary;
                self.out(&self.trp("{name} = {value}", &[("name", "transfer"), ("value", "binary")]));
                Ok(())
            }
            "option" => self.cmd_option(args),
            "lpwd" => {
                self.out(&self.local_cwd.display().to_string());
                Ok(())
            }
            "lcd" => self.cmd_lcd(args),
            "lls" => self.cmd_lls(args),
            "lmkdir" => self.cmd_lmkdir(args),
            "find" => self.cmd_find(args).await,
            "presets" => self.cmd_presets(args),
            "savepreset" => self.cmd_savepreset(args),
            "rmspreset" => self.cmd_rmspreset(args),
            "sessions" => self.cmd_sessions(args).await,
            "backup" => self.cmd_backup(args).await,
            "savesession" => self.cmd_savesession(args),
            "rmsession" => self.cmd_rmsession(args),
            "session" => self.cmd_session(args),
            "open" => self.cmd_open(args).await,
            "close" => self.cmd_close(args).await,
            "pwd" => self.cmd_pwd(args),
            "cd" => self.cmd_cd(args).await,
            "ls" => self.cmd_ls(args).await,
            "stat" => self.cmd_stat(args).await,
            "attr" => self.cmd_attr(args).await,
            "mkdir" => self.cmd_mkdir(args).await,
            "rmdir" => self.cmd_rmdir(args).await,
            "rm" => self.cmd_rm(args).await,
            "mv" => self.cmd_mv_or_cp(args, false).await,
            "cp" => self.cmd_mv_or_cp(args, true).await,
            "chmod" => self.cmd_chmod(args).await,
            "ln" => self.cmd_ln(args).await,
            "checksum" => self.cmd_checksum(args).await,
            "call" => self.cmd_call(&effective_line, args).await,
            "copyid" => self.cmd_copyid(args).await,
            "get" => self.cmd_get(args).await,
            "put" => self.cmd_put(args).await,
            "synchronize" => self.cmd_synchronize(args).await,
            "keepuptodate" => self.cmd_keepuptodate(args).await,
            "edit" => self.cmd_edit(args).await,
            "etag" => self.cmd_etag(args).await,
            "lock" => self.cmd_lock(args).await,
            "unlock" => self.cmd_unlock(args).await,
            "property" => self.cmd_property(args).await,
            "versions" => self.cmd_versions(args).await,
            "terminal" => self.cmd_terminal(args).await,
            "show" => Err(self
                .tr("Not available in this build: the connection runs the SFTP subsystem, so remote shell commands cannot be shown.")
                .to_string()),
            _ => Err(format!("Unsupported command '{canonical}'.")),
        };

        let ok = match res {
            Ok(()) => true,
            Err(err) => {
                self.emit_error(&err);
                false
            }
        };
        self.logger.end_command_group();
        ok
    }
}

#[cfg(test)]
mod console_sink_tests {
    use super::*;
    use crate::session_store::SessionStore;

    #[test]
    fn container_script_savesession_imports_key_atomically() {
        use crate::container_credentials::{ContainerSessionVault, CredentialContainer};
        let dir = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();
        let key = source.path().join("id_test");
        std::fs::write(&key, b"script private key").unwrap();
        let path = dir.path().join("vault.dat");
        let file = CredentialContainer::acquire(&path).unwrap();
        file.create("test password").unwrap();
        let vault = Arc::new(ContainerSessionVault::new(dir.path(), file.unlock("test password").ok().unwrap()).unwrap());
        let cfg = ScriptRunConfig { config_dir: dir.path().to_path_buf(), ..ScriptRunConfig::default() };
        let logger = SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
        let mut interpreter = ScriptInterpreter::new(cfg, logger);
        interpreter.set_secret_vault(vault.clone());
        interpreter.cmd_savesession(&["site".into(), "sftp://alice@example.test".into(), format!("-privatekey={}", key.display())]).unwrap();
        let store = SessionStore::load_from_dir(dir.path(), vault.as_ref()).unwrap();
        let reference = store.find("site").unwrap().private_key.as_deref().unwrap();
        let id = reference.strip_prefix("vaultkey://").unwrap();
        assert_eq!(vault.read_ssh_key(id).unwrap().as_slice(), b"script private key");
        assert!(!dir.path().join("sessions.ini").exists());
        assert!(!dir.path().join("keys").exists());
        let before = std::fs::read(&path).unwrap();
        assert!(interpreter.cmd_savesession(&["bad".into(), "sftp://example.test".into(), format!("-privatekey={}", source.path().join("missing").display())]).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    fn interpreter() -> ScriptInterpreter {
        let cfg = ScriptRunConfig {
            batch_mode: BatchMode::Abort,
            echo: false,
            log_level: 0,
            ..ScriptRunConfig::default()
        };
        let logger = SessionLogger::open(None, 0, false, None, None, false, "")
            .expect("an in-memory logger opens");
        ScriptInterpreter::new(cfg, logger)
    }

    fn collector() -> (Arc<Mutex<Vec<(String, bool)>>>, ScriptInterpreter) {
        let mut slot = interpreter();
        let seen = slot.capture_console();
        (seen, slot)
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sshboss-console-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.canonicalize().expect("canonical temp dir")
    }

    /// Everything a command prints has to reach the console that is attached,
    /// not the process's own terminal: the GUI's command panel reads the sink.
    #[tokio::test]
    async fn a_commands_output_reaches_the_attached_console() {
        let dir = temp_dir("out");
        let (seen, mut slot) = collector();
        slot.set_local_dir(dir.clone());
        assert!(slot.execute_line("lpwd").await, "lpwd needs no session");
        let text: String = seen
            .lock()
            .expect("collector mutex")
            .iter()
            .map(|(line, _)| line.clone())
            .collect();
        assert!(
            text.contains(&dir.display().to_string()),
            "the panel shows the local directory, got {text:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A command failure is reported to the error side of the same console.
    #[tokio::test]
    async fn a_command_failure_is_written_to_the_error_side() {
        let (seen, mut slot) = collector();
        assert!(!slot.execute_line("lcd /nonexistent-sshboss-console-test").await);
        let seen = seen.lock().expect("collector mutex");
        assert!(
            seen.iter()
                .any(|(line, is_error)| *is_error && line.contains("nonexistent")),
            "the failure is on the error side, got {seen:?}"
        );
        assert!(
            seen.iter().all(|(_, is_error)| *is_error),
            "and no line of a failed command claims success"
        );
    }

    /// `run_captured` is the whole contract a command panel needs: the line
    /// runs, and both channels come back without the caller managing a sink.
    #[tokio::test]
    async fn run_captured_returns_both_channels() {
        let mut slot = interpreter();
        let (ok, stdout, stderr) = slot.run_captured("lpwd").await;
        assert!(ok, "lpwd succeeds");
        assert!(!stdout.trim().is_empty(), "the directory is reported");
        assert!(stderr.is_empty(), "and nothing is reported as an error: {stderr:?}");
        let (ok, stdout, stderr) = slot.run_captured("lcd /nonexistent-sshboss-console-test").await;
        assert!(!ok);
        assert!(stderr.contains("nonexistent"), "the failure is reported: {stderr:?}");
        assert!(!stdout.contains("nonexistent"), "and not as output: {stdout:?}");
    }

    /// The two channels stay separate: what a command printed is not mixed
    /// into what it reported as an error, which is what lets a caller answer
    /// with both without guessing.
    #[tokio::test]
    async fn the_two_channels_are_collected_separately() {
        let (seen, mut slot) = collector();
        assert!(slot.execute_line("lpwd").await);
        assert!(!slot.execute_line("lcd /nonexistent-sshboss-console-test").await);
        let (stdout, stderr) = ScriptInterpreter::collected_console(&seen);
        assert!(!stdout.trim().is_empty(), "the directory was reported: {stdout:?}");
        assert!(stderr.contains("nonexistent"), "the failure is on the error side: {stderr:?}");
        assert!(!stdout.contains("nonexistent"), "and not on the output side: {stdout:?}");
    }

    /// Without a console the interpreter still works the way the console
    /// client always did; the sink is an addition, not a replacement.
    #[tokio::test]
    async fn without_a_console_the_interpreter_still_runs() {
        let dir = temp_dir("plain");
        let mut slot = interpreter();
        slot.set_local_dir(dir.clone());
        assert!(slot.execute_line("lpwd").await);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `lmkdir`, `find -local`, and `local_dir()` work without an open remote
    /// session slot so the GUI's CLI panel can manage and search local folders.
    #[tokio::test]
    async fn lmkdir_find_local_and_local_dir_work_without_a_session() {
        let dir = temp_dir("lmkdir_find");
        let mut slot = interpreter();
        slot.set_local_dir(dir.clone());
        let (ok, stdout, stderr) = slot.run_captured("lmkdir -parents nested/sub").await;
        assert!(ok, "lmkdir -parents succeeds: {stderr:?}");
        assert!(dir.join("nested").join("sub").is_dir(), "{stdout:?}");

        std::fs::write(dir.join("nested").join("sub").join("report.log"), b"ok").unwrap();
        let (ok, stdout, stderr) = slot.run_captured("find -local *.log").await;
        assert!(ok, "find -local succeeds: {stderr:?}");
        assert!(stdout.contains("report.log"), "find reports matched path: {stdout:?}");

        let (ok, _, stderr) = slot.run_captured("lcd nested").await;
        assert!(ok, "lcd nested succeeds: {stderr:?}");
        assert!(
            slot.local_dir().ends_with("nested"),
            "local_dir() reflects lcd without a remote slot: {:?}",
            slot.local_dir()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `option ftpriskypublish` is the FTP twin of `option sftpriskypublish`
    /// (audit 376d5f5, O7): it takes `on`/`off`, reads back like the other
    /// options, leaves the SFTP switch alone, and a value that is neither
    /// keeps the previous setting.
    #[test]
    fn option_ftpriskypublish_takes_on_and_off_and_reads_back() {
        let (seen, mut slot) = collector();
        assert!(!slot.ftp_risky_publish, "off by default");
        assert!(slot.cmd_option(&["ftpriskypublish".to_string(), "on".to_string()]).is_ok());
        assert!(slot.ftp_risky_publish, "on sets it");
        assert!(!slot.sftp_risky_publish, "the SFTP switch is untouched");
        assert!(slot.cmd_option(&["ftpriskypublish".to_string()]).is_ok());
        let text: String = seen
            .lock()
            .expect("collector mutex")
            .iter()
            .map(|(line, _)| line.clone())
            .collect();
        assert!(text.contains("ftpriskypublish = on"), "reads back, got {text:?}");
        let refused = slot
            .cmd_option(&["ftpriskypublish".to_string(), "maybe".to_string()])
            .expect_err("only on or off");
        assert!(refused.contains("must be 'on' or 'off'"), "{refused}");
        assert!(slot.ftp_risky_publish, "a refused value keeps the setting");
        assert!(slot.cmd_option(&["ftpriskypublish".to_string(), "off".to_string()]).is_ok());
        assert!(!slot.ftp_risky_publish, "off clears it");
    }
}
