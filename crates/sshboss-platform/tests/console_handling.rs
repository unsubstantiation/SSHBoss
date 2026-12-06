//! The Windows half of the watch loops' interrupt handling.
//!
//! `install_cli_signal_handlers` returns one sentence per handler it could not
//! install, and the row that cites this case said the Windows console half -
//! whether the handler is granted or refused in a watch loop, and what the user
//! is told either way - had never run on any runner: the hosted Windows runner
//! is the only Windows host, and the Linux hosts have no console to refuse.
//! This file is empty elsewhere, as `signal_handling.rs` is empty on Windows.
#![cfg(windows)]

use sshboss_platform::terminal::install_cli_signal_handlers;

/// Every handler granted means an empty vector. A refusal is the product's own
/// sentence, which this case then fails with - so the first run answers the
/// question either way, and nothing here is claimed for an account or a
/// desktop this runner cannot be (audit b09a993, H5).
#[test]
fn windows_console_control_handler_is_granted_for_watch_loops() {
    let problems = install_cli_signal_handlers();
    assert!(
        problems.is_empty(),
        "the console control handler was refused on this runner: {problems:?}"
    );
}
