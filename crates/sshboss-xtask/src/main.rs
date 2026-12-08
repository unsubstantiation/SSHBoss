use std::path::PathBuf;
use std::process::ExitCode;

use sshboss_xtask::{
    android_project, android_signing, build_version, desktop_entry, repo_root, translations,
};

fn usage() -> &'static str {
    "\
Usage: sshboss-xtask <subcommand> [options]

Subcommands:
  compile-translations [--check] [--root <DIR>]
  build-unified-locales [--check] [--root <DIR>]
  update-translations [--check] [--root <DIR>]
  install-desktop-entry --prefix <PREFIX> [--destdir <DESTDIR>] --template <FILE>
  android-application-id [--config <FILE>]
  prepare-android-project [--root <DIR>]
  android-release-signing [--generated <DIR>]
  verify-android-apk [--build-type debug|release] [--abi <ABI> ...] [--root <DIR>]
  check-build-version [--root <DIR>]
"
}

fn run(args: &[String]) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(usage().to_string());
    };
    match sub.as_str() {
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            Ok(())
        }
        "compile-translations" => {
            let mut check = false;
            let mut root = repo_root();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--check" => check = true,
                    "--root" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--root requires a path")?;
                        root = PathBuf::from(val);
                    }
                    other => return Err(format!("unknown compile-translations flag: {other}")),
                }
                i += 1;
            }
            translations::run_compile_translations(&root, check)
        }
        "build-unified-locales" => {
            let mut check = false;
            let mut root = repo_root();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--check" => check = true,
                    "--root" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--root requires a path")?;
                        root = PathBuf::from(val);
                    }
                    other => return Err(format!("unknown build-unified-locales flag: {other}")),
                }
                i += 1;
            }
            translations::run_build_unified_locales(&root, check)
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
                        let val = rest.get(i).ok_or("--root requires a path")?;
                        root = PathBuf::from(val);
                    }
                    other => return Err(format!("unknown update-translations flag: {other}")),
                }
                i += 1;
            }
            translations::run_update_translations(&root, check)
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
                        prefix = Some(
                            rest.get(i)
                                .ok_or("--prefix requires a value")?
                                .to_string(),
                        );
                    }
                    "--destdir" => {
                        i += 1;
                        destdir = rest
                            .get(i)
                            .ok_or("--destdir requires a value")?
                            .to_string();
                    }
                    "--template" => {
                        i += 1;
                        template = Some(PathBuf::from(
                            rest.get(i).ok_or("--template requires a path")?,
                        ));
                    }
                    other => return Err(format!("unknown install-desktop-entry flag: {other}")),
                }
                i += 1;
            }
            let prefix = prefix.ok_or("--prefix is required")?;
            let template = template.ok_or("--template is required")?;
            desktop_entry::install_desktop_entry(&template, &prefix, &destdir)
        }
        "android-application-id" => {
            let mut config = repo_root().join("crates/sshboss-tauri/tauri.conf.json");
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--config" => {
                        i += 1;
                        config = PathBuf::from(rest.get(i).ok_or("--config requires a path")?);
                    }
                    other => return Err(format!("unknown android-application-id flag: {other}")),
                }
                i += 1;
            }
            let id = android_project::application_id(&config)?;
            println!("{id}");
            Ok(())
        }
        "prepare-android-project" => {
            let mut root = repo_root();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        i += 1;
                        root = PathBuf::from(rest.get(i).ok_or("--root requires a path")?);
                    }
                    other => return Err(format!("unknown prepare-android-project flag: {other}")),
                }
                i += 1;
            }
            android_project::prepare_android_project(&root)
        }
        "android-release-signing" => {
            let root = repo_root();
            let mut generated = root.join("crates/sshboss-tauri/gen/android");
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--generated" => {
                        i += 1;
                        generated =
                            PathBuf::from(rest.get(i).ok_or("--generated requires a path")?);
                    }
                    other => return Err(format!("unknown android-release-signing flag: {other}")),
                }
                i += 1;
            }
            let configured = android_signing::configure_from_process_env(&generated)?;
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
            Ok(())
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
                        let val = rest.get(i).ok_or("--build-type requires debug|release")?;
                        if val != "debug" && val != "release" {
                            return Err(format!("invalid --build-type: {val}"));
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
                        root = PathBuf::from(rest.get(i).ok_or("--root requires a path")?);
                    }
                    other => return Err(format!("unknown verify-android-apk flag: {other}")),
                }
                i += 1;
            }
            if abis.is_empty() {
                abis = vec!["aarch64".to_string(), "x86_64".to_string()];
            }
            android_signing::verify_built_android_apks(&root, &build_type, &abis)
        }
        "check-build-version" => {
            let mut root = repo_root();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        i += 1;
                        root = PathBuf::from(rest.get(i).ok_or("--root requires a path")?);
                    }
                    other => return Err(format!("unknown check-build-version flag: {other}")),
                }
                i += 1;
            }
            build_version::check_all(&root)
        }
        other => Err(format!("unknown subcommand: {other}\n\n{}", usage())),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}
