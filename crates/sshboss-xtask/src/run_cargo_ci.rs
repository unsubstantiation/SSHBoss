//! CI command wrapper (`run-cargo-ci`) and Android emulator CI retry runner
//! (`android-emulator-ci`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use regex::Regex;

const LOCKED_EXEMPT_SUBCOMMANDS: &[&str] = &[
    "generate-lockfile",
    "clean",
    "init",
    "new",
    "version",
    "help",
    // `.cargo/config.toml` aliases `xtask = "run --locked -p sshboss-xtask --"`,
    // so inserting `--locked` after `xtask` would pass `--locked` to `sshboss-xtask`.
    "xtask",
];
const LOCKED_FLAGS: &[&str] = &["--locked", "--frozen", "--offline"];

/// Insert `--locked` into a `cargo` command that would otherwise re-resolve.
pub fn pin_lockfile(cmd: &[String]) -> Vec<String> {
    if cmd.len() < 2
        || !matches!(cmd[0].as_str(), "cargo" | "cargo.exe")
        || cmd[1].starts_with('-')
    {
        return cmd.to_vec();
    }
    if LOCKED_EXEMPT_SUBCOMMANDS.contains(&cmd[1].as_str())
        || cmd
            .iter()
            .any(|arg| LOCKED_FLAGS.contains(&arg.as_str()))
    {
        return cmd.to_vec();
    }
    let mut out = Vec::with_capacity(cmd.len() + 1);
    out.push(cmd[0].clone());
    out.push(cmd[1].clone());
    out.push("--locked".to_string());
    out.extend_from_slice(&cmd[2..]);
    out
}

#[derive(Debug, Clone)]
pub struct ChildOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn strip_ansi(text: &str) -> String {
    let re = Regex::new(r"\x1b\[[0-9;]*m").expect("valid ANSI regex");
    re.replace_all(text, "").into_owned()
}

pub fn run_cargo_ci_with<F, W1, W2>(
    args: &[String],
    out: &mut W1,
    err: &mut W2,
    mut runner: F,
) -> i32
where
    F: FnMut(&[String]) -> Result<ChildOutput, String>,
    W1: Write,
    W2: Write,
{
    let (require_one_test, cmd) = match args.first().map(String::as_str) {
        Some("--require-one-test") => (true, &args[1..]),
        _ => (false, args),
    };
    if cmd.is_empty() {
        let _ = writeln!(
            err,
            "Usage: sshboss-xtask run-cargo-ci [--require-one-test] <command> [args...]"
        );
        return 2;
    }
    if require_one_test {
        let sep = cmd
            .iter()
            .position(|a| a == "--")
            .unwrap_or(cmd.len());
        let cargo_args = &cmd[..sep];
        let harness_args = if sep < cmd.len() {
            &cmd[sep + 1..]
        } else {
            &[][..]
        };
        let has_lib = cargo_args.iter().any(|a| a == "--lib");
        let test_count = cargo_args.iter().filter(|a| a.as_str() == "--test").count();
        let lib_target = has_lib && test_count == 0;
        let integration_target = if test_count == 1 && !has_lib {
            cargo_args
                .iter()
                .position(|a| a == "--test")
                .and_then(|idx| cargo_args.get(idx + 1))
                .is_some_and(|target| !target.starts_with('-'))
        } else {
            false
        };
        let is_cargo_test = cmd.len() >= 2 && cmd[0] == "cargo" && cmd[1] == "test";
        let has_exact = harness_args.iter().any(|a| a == "--exact");
        if !(is_cargo_test && has_exact && (lib_target || integration_target)) {
            let _ = writeln!(
                err,
                "--require-one-test needs cargo test --lib or --test TARGET with an exact test filter"
            );
            return 2;
        }
    }

    let pinned = pin_lockfile(cmd);
    let child = match runner(&pinned) {
        Ok(c) => c,
        Err(msg) => {
            let _ = writeln!(err, "{msg}");
            let label = pinned
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            let escaped = msg
                .replace('%', "%25")
                .replace('\r', "%0D")
                .replace('\n', "%0A");
            let _ = writeln!(out, "::error title={label} (1/1)::{escaped}");
            return 1;
        }
    };

    if !child.stdout.is_empty() {
        let _ = out.write_all(child.stdout.as_bytes());
        let _ = out.flush();
    }
    if !child.stderr.is_empty() {
        let _ = err.write_all(child.stderr.as_bytes());
        let _ = err.flush();
    }

    let mut result = child.code;
    if require_one_test && result == 0 {
        let summary_re = Regex::new(
            r"(?m)^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;",
        )
        .expect("valid summary regex");
        let clean = strip_ansi(&child.stdout);
        let summaries: Vec<(String, String, String)> = summary_re
            .captures_iter(&clean)
            .map(|c| (c[1].to_string(), c[2].to_string(), c[3].to_string()))
            .collect();
        if summaries != vec![("1".to_string(), "0".to_string(), "0".to_string())] {
            let _ = writeln!(
                out,
                "::error title=Focused Rust test::Expected exactly one passed test and no ignored tests"
            );
            result = 1;
        }
    }

    if result != 0 {
        // stdout contains test failures while stderr often contains a much larger
        // compiler log. Keep a bounded tail of each so neither hides the other.
        let label = pinned
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        for (stream, text) in [("stdout", &child.stdout), ("stderr", &child.stderr)] {
            let clean = strip_ansi(text.trim());
            let chars: Vec<char> = clean.chars().collect();
            let tail = &chars[chars.len().saturating_sub(3800 * 4)..];
            let chunks: Vec<String> = tail.chunks(3800)
                .map(|slice| slice.iter().collect())
                .collect();
            let total = chunks.len();
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let escaped = chunk
                    .replace('%', "%25")
                    .replace('\r', "%0D")
                    .replace('\n', "%0A");
                let _ = writeln!(out, "::error title={label} {stream} ({}/{total})::{escaped}", idx + 1);
            }
        }
    }

    result
}

pub fn run_cargo_ci(args: &[String]) -> i32 {
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    run_cargo_ci_with(args, &mut stdout, &mut stderr, |cmd| {
        let direct_xtask = if cmd.len() >= 2
            && matches!(cmd[0].as_str(), "cargo" | "cargo.exe")
            && cmd[1] == "xtask"
        {
            std::env::current_exe().ok().filter(|exe| {
                exe.file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("sshboss-xtask"))
            })
        } else {
            None
        };
        let (resolved, child_args) = if let Some(exe) = direct_xtask {
            (exe, &cmd[2..])
        } else {
            (
                sshboss_platform::gui_os::resolve_command_program(&cmd[0]),
                &cmd[1..],
            )
        };
        let output = Command::new(&resolved)
            .args(child_args)
            .env("CARGO_TERM_COLOR", "never")
            .output()
            .map_err(|e| format!("failed to execute {}: {e}", cmd[0]))?;
        Ok(ChildOutput {
            code: output.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    })
}

fn shell_quote_join(cmd: &[String]) -> String {
    cmd.iter()
        .map(|arg| {
            if !arg.is_empty()
                && arg.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'=')
                })
            {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', "'\"'\"'"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Retry a command sequence once, stopping each attempt at its first failure.
pub fn run_with_retry<F>(
    label: &str,
    commands: &[Vec<String>],
    env: &BTreeMap<String, String>,
    mut run: F,
) -> i32
where
    F: FnMut(&[String], &BTreeMap<String, String>) -> i32,
{
    let mut last_code = 1;
    for attempt in [1, 2] {
        println!("attempt {attempt}: {label}");
        let mut failed = false;
        for command in commands {
            let joined = shell_quote_join(command);
            println!("command: {joined}");
            let code = run(command, env);
            if code != 0 {
                println!(
                    "::notice title=Emulator CI::{label}: attempt {attempt} failed with exit {code}: {joined}"
                );
                last_code = code;
                failed = true;
                break;
            }
        }
        if !failed {
            return 0;
        }
        if attempt == 1 {
            println!(
                "::notice title=Emulator CI::retrying {label} once; first-attempt output retained above"
            );
        }
    }
    last_code
}

pub fn build_emulator_ci_plan(
    root: &Path,
    mode: &str,
    base_env: &BTreeMap<String, String>,
) -> Result<(String, Vec<Vec<String>>, BTreeMap<String, String>), String> {
    if !matches!(mode, "smoke" | "smoke-main" | "smoke-backup" | "release" | "user-release") {
        return Err("Usage: sshboss-xtask android-emulator-ci smoke|smoke-main|smoke-backup|release|user-release".into());
    }
    let mut env = base_env.clone();
    let prefix = vec![
        "cargo".to_string(),
        "xtask".to_string(),
        "run-cargo-ci".to_string(),
        "cargo".to_string(),
        "xtask".to_string(),
    ];
    if matches!(mode, "smoke" | "smoke-main" | "smoke-backup") {
        // Each smoke invocation uninstalls the app before setting up its fixtures.
        // The backup-only pass is therefore independent on a fresh emulator.
        env.remove("SSHBOSS_BACKUP_ONLY");
        env.remove("SSHBOSS_BIOMETRIC_ONLY");
        let conf_path = root.join("crates/sshboss-tauri/tauri.conf.json");
        let conf: serde_json::Value = serde_json::from_str(
            &crate::read_text_lf(&conf_path)
                .map_err(|e| format!("{}: {e}", conf_path.display()))?,
        )
        .map_err(|e| format!("{}: {e}", conf_path.display()))?;
        let application = conf
            .get("identifier")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("{}: missing identifier", conf_path.display()))?
            .to_string();
        let mut first = prefix.clone();
        first.push("android-emulator-smoke".to_string());
        let second = vec![
            "adb".to_string(),
            "shell".to_string(),
            "pm".to_string(),
            "clear".to_string(),
            application,
        ];
        let mut third = vec!["env".to_string(), "SSHBOSS_BACKUP_ONLY=1".to_string()];
        third.extend(prefix);
        third.push("android-emulator-smoke".to_string());
        let commands = match mode {
            "smoke-main" => vec![first],
            "smoke-backup" => vec![third],
            _ => vec![first, second, third],
        };
        return Ok((format!("Android emulator {mode}"), commands, env));
    }
    if mode == "user-release" {
        env.insert("SSHBOSS_REQUIRE_USER_BUILD".to_string(), "1".to_string());
    }
    let label = if mode == "user-release" {
        "release launch check on a user build".to_string()
    } else {
        "release launch check".to_string()
    };
    let mut cmd = prefix;
    cmd.push("android-release-launch-check".to_string());
    Ok((label, vec![cmd], env))
}

pub fn run_android_emulator_ci(root: &Path, args: &[String]) -> i32 {
    if args.len() != 1 {
        eprintln!("Usage: sshboss-xtask android-emulator-ci smoke|smoke-main|smoke-backup|release|user-release");
        return 2;
    }
    let base_env: BTreeMap<String, String> = std::env::vars().collect();
    let (label, commands, env) = match build_emulator_ci_plan(root, &args[0], &base_env) {
        Ok(plan) => plan,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };
    run_with_retry(&label, &commands, &env, |command, cmd_env| {
        let resolved = sshboss_platform::gui_os::resolve_command_program(&command[0]);
        Command::new(&resolved)
            .args(&command[1..])
            .envs(cmd_env)
            .status()
            .map(|s| s.code().unwrap_or(1))
            .unwrap_or(1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_root;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn invoke(output: &str, returncode: i32, args: Option<&[&str]>) -> (i32, String, Vec<Vec<String>>) {
        let default_args = [
            "--require-one-test",
            "cargo",
            "test",
            "--lib",
            "fixture",
            "--",
            "--exact",
        ];
        let args_vec = vec_s(args.unwrap_or(&default_args));
        let mut calls: Vec<Vec<String>> = Vec::new();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_cargo_ci_with(&args_vec, &mut out, &mut err, |cmd| {
            calls.push(cmd.to_vec());
            Ok(ChildOutput {
                code: returncode,
                stdout: output.to_string(),
                stderr: String::new(),
            })
        });
        let mut combined = String::from_utf8(out).unwrap();
        combined.push_str(&String::from_utf8(err).unwrap());
        (rc, combined, calls)
    }

    #[test]
    fn one_passed_test_is_required_and_option_is_not_forwarded() {
        let (rc, _, calls) = invoke(
            "test result: ok. 1 passed; 0 failed; 0 ignored; 4 filtered out;\n",
            0,
            None,
        );
        assert_eq!(rc, 0);
        assert_eq!(
            calls,
            vec![vec_s(&[
                "cargo", "--locked", "test", "--lib", "fixture", "--", "--exact"
            ])]
            .into_iter()
            .map(|_| vec_s(&[
                "cargo", "test", "--locked", "--lib", "fixture", "--", "--exact"
            ]))
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn empty_ignored_multiple_and_unrecognized_summaries_fail_closed() {
        let doubled = "test result: ok. 1 passed; 0 failed; 0 ignored;\n".repeat(2);
        for output in [
            "",
            "test result: ok. 0 passed; 0 failed; 0 ignored;",
            "test result: ok. 0 passed; 0 failed; 1 ignored;",
            "test result: ok. 2 passed; 0 failed; 0 ignored;",
            doubled.as_str(),
        ] {
            let (rc, text, _) = invoke(output, 0, None);
            assert_eq!(rc, 1, "output={output:?}");
            assert!(text.contains("Expected exactly one passed test"));
        }
    }

    #[test]
    fn exact_integration_target_is_nonempty_and_forwarded() {
        let args = [
            "--require-one-test",
            "cargo",
            "test",
            "--test",
            "integration",
            "fixture",
            "--",
            "--exact",
        ];
        let (rc, _, calls) = invoke(
            "test result: ok. 1 passed; 0 failed; 0 ignored;\n",
            0,
            Some(&args),
        );
        assert_eq!(rc, 0);
        assert_eq!(
            calls,
            vec![vec_s(&[
                "cargo",
                "test",
                "--locked",
                "--test",
                "integration",
                "fixture",
                "--",
                "--exact",
            ])]
        );
        assert_eq!(
            invoke("test result: ok. 0 passed; 0 failed; 0 ignored;\n", 0, Some(&args)).0,
            1
        );
        for bad in [
            &["--test"][..],
            &["--test", "--lib"][..],
            &["--test", "a", "--test", "b"][..],
            &["--lib", "--test", "a"][..],
        ] {
            let mut full = vec!["--require-one-test", "cargo", "test"];
            full.extend_from_slice(bad);
            full.extend_from_slice(&["--", "--exact"]);
            let (rc, _, calls) = invoke("", 0, Some(&full));
            assert_eq!(rc, 2);
            assert!(calls.is_empty());
        }
    }

    #[test]
    fn command_failures_keep_their_exit_code() {
        let (rc, text, _) = invoke("compilation failed", 101, None);
        assert_eq!(rc, 101);
        assert!(text.contains("::error"));
    }

    #[test]
    fn failure_annotations_keep_stdout_when_stderr_is_large() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cargo_ci_with(&vec_s(&["cargo", "test"]), &mut out, &mut err, |_| {
            Ok(ChildOutput {
                code: 101,
                stdout: "failures:\n    regression_test\n".into(),
                stderr: "compiler output\n".repeat(5000),
            })
        });
        assert_eq!(code, 101);
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("stdout (1/1)::failures:%0A    regression_test"));
        assert!(output.contains("stderr (1/4)"));
    }

    #[test]
    fn normal_commands_do_not_require_rust_summaries() {
        let (rc, _, _) = invoke("all done", 0, Some(&["npm", "test"]));
        assert_eq!(rc, 0);
    }

    #[test]
    fn cargo_commands_are_pinned_to_the_committed_lockfile() {
        let pinned = [
            (
                vec_s(&["cargo", "test", "-p", "sshboss-service", "--", "--nocapture"]),
                vec_s(&[
                    "cargo",
                    "test",
                    "--locked",
                    "-p",
                    "sshboss-service",
                    "--",
                    "--nocapture",
                ]),
            ),
            (
                vec_s(&["cargo", "test", "--workspace", "--all-targets"]),
                vec_s(&["cargo", "test", "--locked", "--workspace", "--all-targets"]),
            ),
        ];
        for (input, expected) in pinned {
            assert_eq!(pin_lockfile(&input), expected);
        }
        for untouched in [
            vec_s(&["cargo", "generate-lockfile"]),
            vec_s(&["cargo", "clean"]),
            vec_s(&["cargo", "xtask", "check-repo-hygiene"]),
            vec_s(&["cargo", "test", "--locked", "--workspace"]),
            vec_s(&["cargo", "build", "--frozen", "--release"]),
            vec_s(&["cargo", "metadata", "--offline"]),
            vec_s(&["npm", "test"]),
            vec_s(&["cargo"]),
        ] {
            assert_eq!(pin_lockfile(&untouched), untouched);
        }
    }

    #[test]
    fn strict_mode_rejects_non_exact_or_non_lib_commands() {
        for bad in [
            &["cargo", "test"][..],
            &["cargo", "test", "--lib"][..],
            &["npm", "--lib", "--", "--exact"][..],
        ] {
            let mut full = vec!["--require-one-test"];
            full.extend_from_slice(bad);
            let (rc, _, calls) = invoke("", 0, Some(&full));
            assert_eq!(rc, 2);
            assert!(calls.is_empty());
        }
    }

    #[test]
    fn retry_stops_sequence_and_preserves_second_failure() {
        let mut calls: Vec<Vec<String>> = Vec::new();
        let commands = vec![vec_s(&["first"]), vec_s(&["never"])];
        let rc = run_with_retry("fixture", &commands, &BTreeMap::new(), |cmd, _| {
            calls.push(cmd.to_vec());
            7
        });
        assert_eq!(rc, 7);
        assert_eq!(calls, vec![vec_s(&["first"]), vec_s(&["first"])]);
    }

    #[test]
    fn retry_restarts_whole_sequence_once() {
        let mut calls: Vec<Vec<String>> = Vec::new();
        let mut codes = [0, 8, 0, 0].into_iter();
        let commands = vec![vec_s(&["first"]), vec_s(&["second"])];
        let rc = run_with_retry("fixture", &commands, &BTreeMap::new(), |cmd, _| {
            calls.push(cmd.to_vec());
            codes.next().unwrap()
        });
        assert_eq!(rc, 0);
        assert_eq!(
            calls,
            vec![
                vec_s(&["first"]),
                vec_s(&["second"]),
                vec_s(&["first"]),
                vec_s(&["second"]),
            ]
        );
    }

    #[test]
    fn wrapper_modes_keep_environment_and_command_order() {
        let root = repo_root();
        for mode in ["smoke", "release", "user-release"] {
            let (_label, commands, env) =
                build_emulator_ci_plan(&root, mode, &BTreeMap::new()).unwrap();
            if mode == "smoke" {
                assert_eq!(commands.len(), 3);
                assert_eq!(&commands[1][..4], &["adb", "shell", "pm", "clear"]);
                assert_eq!(&commands[2][..2], &["env", "SSHBOSS_BACKUP_ONLY=1"]);
            } else {
                assert_eq!(
                    commands[0].last().map(String::as_str),
                    Some("android-release-launch-check")
                );
            }
            assert_eq!(
                env.get("SSHBOSS_REQUIRE_USER_BUILD").map(String::as_str),
                if mode == "user-release" {
                    Some("1")
                } else {
                    None
                }
            );
        }

        let (_, full, _) = build_emulator_ci_plan(&root, "smoke", &BTreeMap::new()).unwrap();
        let (_, main, _) = build_emulator_ci_plan(&root, "smoke-main", &BTreeMap::new()).unwrap();
        let (_, backup, env) = build_emulator_ci_plan(&root, "smoke-backup", &BTreeMap::from([
            ("SSHBOSS_BIOMETRIC_ONLY".to_string(), "1".to_string()),
            ("SSHBOSS_BACKUP_ONLY".to_string(), "1".to_string()),
        ])).unwrap();
        assert_eq!(main, vec![full[0].clone()]);
        assert_eq!(backup, vec![full[2].clone()]);
        assert!(!env.contains_key("SSHBOSS_BIOMETRIC_ONLY"));
        assert!(!env.contains_key("SSHBOSS_BACKUP_ONLY"));

        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("node");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(bin_dir.join("npm"), "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::write(bin_dir.join("npm.cmd"), "@echo off\r\nexit /b 0\r\n").unwrap();
        std::fs::write(bin_dir.join("cargo.exe"), b"MZ").unwrap();
        let dirs = vec![bin_dir.clone()];
        assert_eq!(
            sshboss_platform::gui_os::resolve_windows_program_in_paths(
                "npm",
                &dirs,
                Some(".COM;.EXE;.BAT;.CMD")
            ),
            Some(bin_dir.join("npm.cmd"))
        );
        assert_eq!(
            sshboss_platform::gui_os::resolve_windows_program_in_paths(
                "cargo",
                &dirs,
                Some(".COM;.EXE;.BAT;.CMD")
            ),
            Some(bin_dir.join("cargo.exe"))
        );
    }
}
