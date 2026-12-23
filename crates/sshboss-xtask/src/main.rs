use std::path::PathBuf;
use std::process::ExitCode;

use sshboss_xtask::{
    android_listeners, android_project, android_sdk, android_signing, android_smoke,
    android_ui_driver, build_version, cargo_resolution, desktop_entry,
    desktop_smokes, desktop_uri_smoke, desktop_vault_smoke, live_fixtures, live_kerberos_ci,
    native_listeners, packaging_smokes, portable_linux, repo_hygiene, repo_root, run_cargo_ci,
    shared_frontend, translations,
    ui_build, wayland_compatibility, windows_automation_smoke, windows_container_gui_smoke,
    windows_native_listeners, workflow_load, xml_schema,
};

fn usage() -> &'static str {
    "\
Usage: sshboss-xtask <subcommand> [options]

Subcommands:
  update-translations [--check] [--root <DIR>]
  install-desktop-entry --prefix <PREFIX> [--destdir <DESTDIR>] --template <FILE>
  install-linux [--prefix <PREFIX>] [--destdir <DESTDIR>] [--root <DIR>]
  android-application-id [--config <FILE>]
  configure-gradle-mirror [--gradle-user-home <DIR>]
  prepare-android-sdk
  prepare-android-project [--root <DIR>]
  check-android-toolchain [<PROJECT_DIR>]
  android-release-signing [--generated <DIR>]
  probe-android-webview-debugging [--tauri-dir <DIR>]
  verify-android-apk [--build-type debug|release] [--abi <ABI> ...] [--root <DIR>]
  android-emulator-smoke
  android-release-launch-check [--application-id <PKG>] [--guard-only]
  android-saf-smoke
  artifact-version
  check-build-version [--root <DIR>]
  cleanup-container-stage <CONTAINER> <STAGE_BASENAME>
  run-cargo-ci [--require-one-test] <COMMAND> [ARGS...]
  android-emulator-ci <smoke|smoke-main|smoke-backup|release|user-release>
  record-cargo-resolution [--output <DIR>]
  review-cargo-resolutions --commit <SHA> --input <PLATFORM> <DIR> <RUN_ID> ...
  check-shared-frontend [--root <DIR>]
  check-wayland-compatibility [--list]
  check-repo-hygiene
  android-select-saf-folder
  android-enroll-emulator-fingerprint [--additional]
  android-confirm-emulator-biometric <1|2>
  check-android-listeners <PACKAGE> [--foreign-listener <PORT>] [--adb <ARG> ...]
  check-native-listeners <PID> <CONFIG_DIR> [--watch <SECONDS>] [--proc-root <DIR>]
  desktop-vault-lifecycle-smoke <GUI_BINARY>
  desktop-container-gui-smoke
  desktop-x11-window-smoke [GUI_BINARY]
  desktop-wayland-smoke
  desktop-uri-smoke [--inside-xvfb] <PREFIX_DIR> <LABEL>
  desktop-file-manager-smoke [--binary <EXE>]
  check-deb-contents [--dir <DIR>]
  debian-lifecycle-smoke [<DEB_PATH>]
  debian-portable-build
  desktop-user-vault-smoke
  desktop-prefix-smoke
  check-shell-upload-manifest <CONFIG_DIR> [EXPECTED_SUFFIX ...]
  live-kerberos-ci
  live-fixture-update-apt
  live-kdrive-install-server
  live-kdrive-install-desktop
  live-kdrive-provision
  live-rdp-provision
  check-windows-native-listeners --pid <PID> --config-dir <DIR> [--watch <SEC>]
  windows-symlink-probe
  windows-container-gui-smoke --binary <EXE>
  windows-automation-smoke --binary <EXE> [--timeout-seconds <SEC>]
  windows-explorer-smoke --binary <EXE>
  windows-url-smoke --binary <EXE>
  check-workflow-load [<REPO_ROOT>]
  check-xml-schema [--require-xmllint] [--root <DIR>]
  ui-build [--root <DIR>]
  tauri <ARGS...>
  check-font-policy [--require-dist] [--root <DIR>]
"
}

fn result_to_code(res: Result<(), String>) -> i32 {
    match res {
        Ok(()) => 0,
        Err(err) => {
            if !err.is_empty() {
                eprintln!("{err}");
            }
            1
        }
    }
}

fn run(args: &[String]) -> i32 {
    let Some((sub, rest)) = args.split_first() else {
        eprint!("{}", usage());
        return 2;
    };
    match sub.as_str() {
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            0
        }
        "update-translations" => {
            let mut check = false;
            let mut root = repo_root();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--check" => check = true,
                    "--root" => {
                        i += 1;
                        let Some(val) = rest.get(i) else {
                            eprintln!("--root requires a path");
                            return 2;
                        };
                        root = PathBuf::from(val);
                    }
                    other => {
                        eprintln!("unknown update-translations flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            result_to_code(translations::run_update_translations(&root, check))
        }
        "install-desktop-entry" => {
            let mut prefix: Option<String> = None;
            let mut destdir = String::new();
            let mut template: Option<PathBuf> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--prefix" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--prefix requires a value");
                            return 2;
                        };
                        prefix = Some(v.to_string());
                    }
                    "--destdir" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--destdir requires a value");
                            return 2;
                        };
                        destdir = v.to_string();
                    }
                    "--template" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--template requires a path");
                            return 2;
                        };
                        template = Some(PathBuf::from(v));
                    }
                    other => {
                        eprintln!("unknown install-desktop-entry flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            let Some(prefix) = prefix else {
                eprintln!("--prefix is required");
                return 2;
            };
            let Some(template) = template else {
                eprintln!("--template is required");
                return 2;
            };
            result_to_code(desktop_entry::install_desktop_entry(
                &template, &prefix, &destdir,
            ))
        }
        "install-linux" => {
            let mut root = repo_root();
            let mut prefix: Option<String> = None;
            let mut destdir = String::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--prefix" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--prefix requires a value");
                            return 2;
                        };
                        prefix = Some(v.to_string());
                    }
                    "--destdir" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--destdir requires a value");
                            return 2;
                        };
                        destdir = v.to_string();
                    }
                    "--root" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--root requires a path");
                            return 2;
                        };
                        root = PathBuf::from(v);
                    }
                    other => {
                        eprintln!("unknown install-linux flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            result_to_code(desktop_entry::install_linux_prefix(
                &root,
                prefix.as_deref(),
                &destdir,
            ))
        }
        "android-application-id" => {
            let mut config = repo_root().join("crates/sshboss-tauri/tauri.conf.json");
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--config" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--config requires a path");
                            return 2;
                        };
                        config = PathBuf::from(v);
                    }
                    other => {
                        eprintln!("unknown android-application-id flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            match android_project::application_id(&config) {
                Ok(id) => {
                    println!("{id}");
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "prepare-android-project" => {
            let mut root = repo_root();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--root requires a path");
                            return 2;
                        };
                        root = PathBuf::from(v);
                    }
                    other => {
                        eprintln!("unknown prepare-android-project flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            result_to_code(android_project::prepare_android_project(&root))
        }
        "check-android-toolchain" => {
            if rest.len() > 1 {
                eprintln!("Usage: sshboss-xtask check-android-toolchain [<PROJECT_DIR>]");
                return 2;
            }
            let project = rest
                .first()
                .map(PathBuf::from)
                .unwrap_or_else(|| repo_root().join("crates/sshboss-tauri/gen/android"));
            result_to_code(android_project::check_android_toolchain(&project))
        }
        "android-release-signing" => {
            let root = repo_root();
            let mut generated = root.join("crates/sshboss-tauri/gen/android");
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--generated" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--generated requires a path");
                            return 2;
                        };
                        generated = PathBuf::from(v);
                    }
                    other => {
                        eprintln!("unknown android-release-signing flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            match android_signing::configure_from_process_env(&generated) {
                Ok(configured) => {
                    let rel_keystore = configured
                        .keystore
                        .strip_prefix(&root)
                        .unwrap_or(&configured.keystore);
                    println!(
                        "Release signing configured: alias {:?}, certificate SHA-256 {}, keystore {}",
                        configured.alias,
                        configured.digest,
                        rel_keystore.display()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "verify-android-apk" => {
            let mut build_type = "debug".to_string();
            let mut abis: Vec<String> = Vec::new();
            let mut root = repo_root();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--build-type" => {
                        i += 1;
                        let Some(val) = rest.get(i) else {
                            eprintln!("--build-type requires debug|release");
                            return 2;
                        };
                        if val != "debug" && val != "release" {
                            eprintln!("invalid --build-type: {val}");
                            return 2;
                        }
                        build_type = val.clone();
                    }
                    "--abi" => {
                        i += 1;
                        while i < rest.len() && !rest[i].starts_with("--") {
                            abis.push(rest[i].clone());
                            i += 1;
                        }
                        continue;
                    }
                    "--root" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--root requires a path");
                            return 2;
                        };
                        root = PathBuf::from(v);
                    }
                    other => {
                        eprintln!("unknown verify-android-apk flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            if abis.is_empty() {
                abis = vec!["aarch64".to_string()];
            }
            result_to_code(android_signing::verify_built_android_apks(
                &root,
                &build_type,
                &abis,
            ))
        }
        "artifact-version" => {
            if !rest.is_empty() {
                eprintln!("artifact-version takes no arguments");
                return 2;
            }
            match std::env::var("SOURCE_DATE_EPOCH") {
                Ok(epoch) => match ui_build::resolve_build_stamp(Some(&epoch)) {
                    Ok(stamp) => { println!("{stamp}"); 0 }
                    Err(error) => { eprintln!("{error}"); 1 }
                },
                Err(_) => { eprintln!("SOURCE_DATE_EPOCH must be set"); 1 }
            }
        }
        "check-build-version" => {
            let mut root = repo_root();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--root requires a path");
                            return 2;
                        };
                        root = PathBuf::from(v);
                    }
                    other => {
                        eprintln!("unknown check-build-version flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            result_to_code(build_version::check_all(&root))
        }
        "cleanup-container-stage" => {
            use std::io::IsTerminal;
            use zeroize::Zeroizing;
            if rest.len() != 2 {
                eprintln!("Usage: cargo xtask cleanup-container-stage <CONTAINER> <STAGE_BASENAME>");
                return 2;
            }
            if !std::io::stdin().is_terminal() {
                eprintln!("Container recovery requires an interactive terminal; passwords are not accepted as arguments.");
                return 1;
            }
            let file = match sshboss_platform::container_file::ContainerFile::try_acquire(std::path::Path::new(&rest[0])) {
                Ok(file) => file,
                Err(error) => { eprintln!("Cannot acquire the container: {error}"); return 1; }
            };
            let password = match sshboss_platform::terminal::read_password_no_echo("Container password: ") {
                Ok(Some(password)) => Zeroizing::new(password),
                Ok(None) => { eprintln!("No password was supplied; nothing was removed."); return 1; }
                Err(error) => { eprintln!("Cannot read password: {error}"); return 1; }
            };
            let (session, _) = match file.unlock(&password) {
                Ok(value) => value,
                Err(error) => { eprintln!("Cannot authenticate container: {error}"); return 1; }
            };
            match session.remove_verified_duplicate_stage(std::ffi::OsStr::new(&rest[1])) {
                Ok(()) => { println!("Verified duplicate encrypted stage removed."); 0 }
                Err(error) => { eprintln!("Stage cleanup refused or could not be confirmed: {error}"); 1 }
            }
        }
        "run-cargo-ci" => run_cargo_ci::run_cargo_ci(rest),
        "android-emulator-ci" => run_cargo_ci::run_android_emulator_ci(&repo_root(), rest),
        "record-cargo-resolution" => {
            let mut out: Option<PathBuf> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--out" | "--output" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--output requires a directory");
                            return 2;
                        };
                        out = Some(PathBuf::from(v));
                    }
                    other => {
                        eprintln!("unknown record-cargo-resolution flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            result_to_code(cargo_resolution::run_record_from_env(
                &repo_root(),
                out.as_deref(),
            ))
        }
        "review-cargo-resolutions" => cargo_resolution::run_review_cli(rest),
        "check-shared-frontend" => {
            let mut root = repo_root();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        i += 1;
                        let Some(v) = rest.get(i) else {
                            eprintln!("--root requires a path");
                            return 2;
                        };
                        root = PathBuf::from(v);
                    }
                    other => {
                        eprintln!("unknown check-shared-frontend flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            result_to_code(shared_frontend::check_all(&root))
        }
        "check-wayland-compatibility" => wayland_compatibility::run_cli(&repo_root(), rest),
        "check-repo-hygiene" => repo_hygiene::run_cli(&repo_root(), rest),
        "android-select-saf-folder" => {
            if !rest.is_empty() {
                eprintln!("android-select-saf-folder takes no arguments");
                return 2;
            }
            android_ui_driver::run_select_saf_folder()
        }
        "android-enroll-emulator-fingerprint" => {
            result_to_code(android_ui_driver::run_enroll_emulator_fingerprint(rest))
        }
        "android-confirm-emulator-biometric" => {
            result_to_code(android_ui_driver::run_confirm_emulator_biometric(rest))
        }
        "check-android-listeners" => result_to_code(android_listeners::run_cli(rest)),
        "check-native-listeners" => result_to_code(native_listeners::run_cli(rest)),
        "desktop-vault-lifecycle-smoke" => {
            if rest.len() != 1 {
                eprintln!("usage: sshboss-xtask desktop-vault-lifecycle-smoke <GUI_BINARY>");
                return 2;
            }
            result_to_code(desktop_vault_smoke::run_desktop_vault_lifecycle_smoke(
                &PathBuf::from(&rest[0]),
            ))
        }
        "configure-gradle-mirror" => {
            result_to_code(android_sdk::run_configure_gradle_mirror(rest))
        }
        "prepare-android-sdk" => result_to_code(android_sdk::run_prepare_android_sdk(rest)),
        "probe-android-webview-debugging" => {
            result_to_code(android_sdk::run_probe_webview_debugging_cli(rest))
        }
        "android-emulator-smoke" => result_to_code(android_smoke::run_android_emulator_smoke(rest)),
        "android-release-launch-check" => {
            result_to_code(android_smoke::run_android_release_launch_check(rest))
        }
        "android-saf-smoke" => android_smoke::run_android_saf_smoke(rest),
        "desktop-container-gui-smoke" => {
            result_to_code(desktop_smokes::run_desktop_container_gui_smoke(rest))
        }
        "desktop-x11-window-smoke" => {
            result_to_code(desktop_smokes::run_desktop_x11_window_smoke(rest))
        }
        "desktop-wayland-smoke" => result_to_code(desktop_smokes::run_desktop_wayland_smoke(rest)),
        "desktop-uri-smoke" => result_to_code(desktop_uri_smoke::run_desktop_uri_smoke(rest)),
        "desktop-file-manager-smoke" => {
            result_to_code(packaging_smokes::run_desktop_file_manager_smoke(rest))
        }
        "check-deb-contents" => result_to_code(packaging_smokes::run_check_deb_contents(rest)),
        "debian-lifecycle-smoke" => {
            result_to_code(packaging_smokes::run_debian_lifecycle_smoke(rest))
        }
        "debian-portable-build" => result_to_code(portable_linux::run_cli(rest)),
        "desktop-user-vault-smoke" => {
            result_to_code(packaging_smokes::run_desktop_user_vault_smoke(rest))
        }
        "desktop-prefix-smoke" => {
            result_to_code(packaging_smokes::run_desktop_prefix_smoke(rest))
        }
        "check-shell-upload-manifest" => {
            result_to_code(desktop_smokes::run_check_shell_upload_manifest_cli(rest))
        }
        "live-kerberos-ci" => result_to_code(live_kerberos_ci::run_live_kerberos_ci(rest)),
        "live-fixture-update-apt"
        | "live-kdrive-install-server"
        | "live-kdrive-install-desktop"
        | "live-kdrive-provision"
        | "live-rdp-provision" => result_to_code(live_fixtures::run_cli(sub, rest)),
        "check-windows-native-listeners" => {
            result_to_code(windows_native_listeners::run_cli(rest))
        }
        "windows-symlink-probe" => {
            result_to_code(packaging_smokes::run_windows_symlink_probe(rest))
        }
        "windows-container-gui-smoke" => {
            result_to_code(windows_container_gui_smoke::run_cli(rest))
        }
        "windows-automation-smoke" => result_to_code(windows_automation_smoke::run_cli(rest)),
        "windows-explorer-smoke" => {
            result_to_code(packaging_smokes::run_windows_explorer_smoke(rest))
        }
        "windows-url-smoke" => result_to_code(packaging_smokes::run_windows_url_smoke(rest)),
        "check-workflow-load" => result_to_code(workflow_load::run_cli(rest)),
        "check-xml-schema" => result_to_code(xml_schema::run_cli(rest)),
        "ui-build" => {
            let mut root = repo_root();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        i += 1;
                        let Some(val) = rest.get(i) else {
                            eprintln!("--root requires a path");
                            return 2;
                        };
                        root = PathBuf::from(val);
                    }
                    other => {
                        eprintln!("unknown ui-build flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            result_to_code(ui_build::run_ui_build(&root))
        }
        "tauri" => {
            let root = repo_root();
            result_to_code(ui_build::run_tauri_cli(&root, rest))
        }
        "check-font-policy" => {
            let mut root = repo_root();
            let mut require_dist = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--require-dist" => require_dist = true,
                    "--root" => {
                        i += 1;
                        let Some(val) = rest.get(i) else {
                            eprintln!("--root requires a path");
                            return 2;
                        };
                        root = PathBuf::from(val);
                    }
                    other => {
                        eprintln!("unknown check-font-policy flag: {other}");
                        return 2;
                    }
                }
                i += 1;
            }
            result_to_code(ui_build::check_font_policy(&root, require_dist))
        }
        other => {
            eprintln!("unknown subcommand: {other}\n\n{}", usage());
            2
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run(&args);
    ExitCode::from(code.clamp(0, 255) as u8)
}
