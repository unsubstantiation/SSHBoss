#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! `sshboss-gui` — the native window, plus one-shot CLI actions.
//!
//! The window is the default. `--install-shell-integration` /
//! `--uninstall-shell-integration` manage the per-user "Upload with SSHBoss"
//! actions, and `--shell-upload FILES…` records a selection and exits.
//! Parsing lives in `sshboss_platform::cli_args`; the work lives in
//! `sshboss_service::cli_actions`.

use std::io::Write;
use std::path::PathBuf;

use sshboss_platform::cli_args::{self, Action};
use sshboss_service::cli_actions::ActionOutcome;

fn main() {
    let action = cli_args::parse(&std::env::args().skip(1).collect::<Vec<_>>());
    match action {
        Action::OpenWindow => sshboss_tauri::run_native_app(tauri::generate_context!()),
        Action::OpenSessionUrl(url) => sshboss_tauri::run_native_app_with_url(tauri::generate_context!(), Some(url)),
        Action::Help => {
            // `Help` is printed, not run: it must never depend on a running window.
            let mut out = Output::open();
            out.write_stdout(cli_args::USAGE);
        }
        action => {
            let outcome = run_action(action);
            let mut out = Output::open();
            out.write_outcome(&outcome);
            std::process::exit(outcome.exit_code);
        }
    }
}

/// Where an action's words go: stdout/stderr, except on Windows, where the
/// GUI-subsystem binary has no console, so attach to the parent's console.
struct Output {
    #[cfg(windows)]
    console: Option<std::fs::File>,
}

impl Output {
    fn open() -> Self {
        Self {
            #[cfg(windows)]
            console: sshboss_platform::windows::attach_parent_console(),
        }
    }

    fn write_stdout(&mut self, text: &str) {
        #[cfg(windows)]
        if let Some(console) = self.console.as_mut() {
            // `\r\n`, because the console translates nothing for a File.
            //
            // Written and flushed in sequence rather than chained: both borrow the
            // console mutably, and `and_then` would hold the first borrow across the
            // second.
            let written = match console.write_all(text.replace('\n', "\r\n").as_bytes()) {
                Ok(()) => console.flush(),
                Err(error) => Err(error),
            };
            if written.is_ok() {
                return;
            }
            // The console this process attached to has gone away or refused the
            // write. A one-shot action's outcome is the only answer its caller ever
            // gets - it is what says the definitions were installed, or that one of
            // them could not be made executable - so it goes to stderr rather than
            // nowhere. `writeln!` and not `eprintln!`, because a panic here would
            // replace the action's own exit code with 101 and lose the outcome too;
            // if stderr is gone as well there is no channel left to say that with.
            let _ = writeln!(std::io::stderr(), "{text}");
            return;
        }
        let _ = std::io::stdout()
            .write_all(text.as_bytes())
            .and_then(|()| std::io::stdout().flush());
    }

    fn write_stderr(&mut self, text: &str) {
        #[cfg(windows)]
        {
            let err_raw = std::os::windows::io::AsRawHandle::as_raw_handle(&std::io::stderr());
            if !err_raw.is_null() && (err_raw as isize) != -1 {
                let _ = std::io::stderr()
                    .write_all(text.as_bytes())
                    .and_then(|()| std::io::stderr().flush());
                return;
            }
            if let Some(console) = self.console.as_mut() {
                let _ = match console.write_all(text.replace('\n', "\r\n").as_bytes()) {
                    Ok(()) => console.flush(),
                    Err(error) => Err(error),
                };
                return;
            }
        }
        let _ = std::io::stderr()
            .write_all(text.as_bytes())
            .and_then(|()| std::io::stderr().flush());
    }

    fn write_outcome(&mut self, outcome: &ActionOutcome) {
        for line in &outcome.stdout {
            self.write_stdout(&format!("{line}\n"));
        }
        for line in &outcome.stderr {
            self.write_stderr(&format!("{line}\n"));
        }
    }
}

/// Performs the action. `main` has already established that this is not a window.
fn run_action(action: Action) -> ActionOutcome {
    match action {
        Action::InstallShellIntegration => {
            // The definitions must run *this* executable, wherever it was installed:
            // a package upgrade or a moved AppImage would otherwise leave them
            // pointing at a path that no longer exists.
            let launcher = std::env::current_exe().unwrap_or_else(|_| "sshboss-gui".into());
            sshboss_service::cli_actions::install_shell_integration(&launcher)
        }
        Action::UninstallShellIntegration => sshboss_service::cli_actions::uninstall_shell_integration(),
        Action::InstallUrlHandlers => {
            let result = match std::env::current_exe() {
                Ok(launcher) => sshboss_platform::url_registration::install(&launcher),
                Err(error) => Err(format!("Cannot find the application executable: {error}")),
            };
            url_registration_outcome(result)
        }
        Action::UninstallUrlHandlers => url_registration_outcome(sshboss_platform::url_registration::uninstall()),
        Action::ShellUpload(files) => {
            // A file manager passes absolute paths; a script may not, and this
            // process's working directory is not necessarily where the user was.
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            sshboss_service::cli_actions::shell_upload_from(
                &sshboss_platform::default_config_dir(),
                &files,
                &cwd,
            )
        }
        Action::AutomationRequest(args) => sshboss_service::cli_actions::automation_request(
            &sshboss_platform::default_config_dir(),
            &args,
        ),
        Action::AutomationRun(args) => sshboss_service::cli_actions::automation_run(
            &sshboss_platform::default_config_dir(),
            &args,
        ),
        // Already handled above; kept so this function cannot silently do nothing
        // if a future action is added without a branch here.
        Action::OpenWindow | Action::OpenSessionUrl(_) | Action::Help => ActionOutcome {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        },
    }
}

fn url_registration_outcome(result: Result<String, String>) -> ActionOutcome {
    match result {
        Ok(message) => ActionOutcome { exit_code: 0, stdout: vec![message], stderr: Vec::new() },
        Err(message) => ActionOutcome { exit_code: 1, stdout: Vec::new(), stderr: vec![message] },
    }
}
