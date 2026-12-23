//! The script interpreter as the suites drive it.
use std::path::Path;

use sshboss_engine::script::{BatchMode, ScriptInterpreter, ScriptRunConfig};
use sshboss_engine::xml_log::SessionLogger;

/// A configuration rooted at `config_dir`, so the stored-session and preset
/// files a case writes land in a temporary directory.
pub fn test_config(config_dir: &Path) -> ScriptRunConfig {
    ScriptRunConfig {
        config_dir: config_dir.to_path_buf(),
        batch_mode: BatchMode::Abort,
        confirm: false,
        ..ScriptRunConfig::default()
    }
}

/// A logger without an XML action log, for cases that assert on the console.
pub fn in_memory_logger() -> SessionLogger {
    SessionLogger::open(None, 0, false, None, None, false, "sshboss-test")
        .expect("an in-memory logger opens")
}

/// Runs commands separated by newlines or `;`, stopping at the first failure,
/// and returns (nothing failed, the text of both console channels). No case
/// needs a quoted `;`.
pub async fn run_line(interp: &mut ScriptInterpreter, script: &str) -> (bool, String) {
    let seen = interp.capture_console();
    let before = interp.error_count();
    let mut ok = true;
    for command in script.split(['\n', ';']).map(str::trim).filter(|command| !command.is_empty()) {
        ok = interp.execute_line(command).await;
        if !ok || interp.should_exit() {
            break;
        }
    }
    let (stdout, stderr) = ScriptInterpreter::collected_console(&seen);
    (ok && interp.error_count() == before, format!("{stdout}{stderr}"))
}
