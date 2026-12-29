//! Android SDK setup (`prepare-android-sdk`) and release WebView debugging
//! binary probe (`probe-android-webview-debugging`).

use std::cmp::Ordering;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use regex::Regex;
use sshboss_crypto::digests::sha256_hex;

use crate::android_signing::read_zip_entries;
use crate::repo_hygiene::rel_posix;

const WEBVIEW_DEBUG_CALL: &[u8] = b"setWebContentsDebuggingEnabled";

const GRADLE_MIRROR_SCRIPT: &str = "\
// The Gradle Plugin Portal redirects many plugin dependencies to Maven Central.
// Search the same Central mirror first while retaining the project's plugin
// repositories as fallback for artifacts that are not published to Central.
beforeSettings { settings ->
  settings.pluginManagement.repositories {
    maven { url = uri(\"https://maven-central.storage-download.googleapis.com/maven2/\") }
    // Adding a repository disables Gradle's implicit plugin portal, including
    // in buildSrc. Keep it for plugins not published on Maven Central.
    gradlePluginPortal()
  }
}
allprojects {
  buildscript {
    repositories {
      all { ArtifactRepository repo ->
        if (repo instanceof MavenArtifactRepository && repo.url.toString().startsWith(\"https://repo.maven.apache.org/maven2\")) {
          repo.url = uri(\"https://maven-central.storage-download.googleapis.com/maven2/\")
        }
      }
    }
  }
  repositories {
    all { ArtifactRepository repo ->
      if (repo instanceof MavenArtifactRepository && repo.url.toString().startsWith(\"https://repo.maven.apache.org/maven2\")) {
        repo.url = uri(\"https://maven-central.storage-download.googleapis.com/maven2/\")
      }
    }
  }
}
";

pub fn configure_gradle_mirror_in(gradle_user_home: &Path) -> Result<PathBuf, String> {
    let init_dir = gradle_user_home.join("init.d");
    std::fs::create_dir_all(&init_dir)
        .map_err(|e| format!("failed to create {}: {e}", init_dir.display()))?;
    let script_path = init_dir.join("maven-mirror.gradle");
    std::fs::write(&script_path, GRADLE_MIRROR_SCRIPT)
        .map_err(|e| format!("failed to write {}: {e}", script_path.display()))?;
    Ok(script_path)
}

pub fn run_configure_gradle_mirror(args: &[String]) -> Result<(), String> {
    let mut gradle_user_home: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--gradle-user-home" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--gradle-user-home requires a directory".to_string());
                };
                gradle_user_home = Some(PathBuf::from(val));
            }
            other => {
                return Err(format!("unknown configure-gradle-mirror flag: {other}"));
            }
        }
        i += 1;
    }
    let home_dir = match gradle_user_home {
        Some(dir) => dir,
        None => {
            let user_home = std::env::var("HOME")
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| std::env::var("USERPROFILE").ok().filter(|s| !s.is_empty()))
                .ok_or_else(|| "HOME is not set".to_string())?;
            PathBuf::from(user_home).join(".gradle")
        }
    };
    let path = configure_gradle_mirror_in(&home_dir)?;
    println!("Configured Gradle Maven Central mirror at {}", path.display());
    Ok(())
}

fn compare_version_str(a: &str, b: &str) -> Ordering {
    let split = |s: &str| -> Vec<Result<u64, String>> {
        s.split(['.', '-', '_'])
            .map(|seg| seg.parse::<u64>().map_err(|_| seg.to_string()))
            .collect()
    };
    let va = split(a);
    let vb = split(b);
    for (sa, sb) in va.iter().zip(vb.iter()) {
        let ord = match (sa, sb) {
            (Ok(na), Ok(nb)) => na.cmp(nb),
            (Err(ta), Err(tb)) => ta.cmp(tb),
            (Ok(_), Err(_)) => Ordering::Greater,
            (Err(_), Ok(_)) => Ordering::Less,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    va.len().cmp(&vb.len())
}

pub fn select_latest_ndk(sdk: &Path) -> Result<PathBuf, String> {
    let ndk_root = sdk.join("ndk");
    let entries = std::fs::read_dir(&ndk_root)
        .map_err(|e| format!("failed to read {}: {e}", ndk_root.display()))?;
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    if dirs.is_empty() {
        return Err(format!("no NDK installations found under {}", ndk_root.display()));
    }
    dirs.sort_by(|a, b| {
        let na = a.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let nb = b.file_name().and_then(|s| s.to_str()).unwrap_or("");
        compare_version_str(na, nb)
    });
    Ok(dirs.pop().unwrap())
}

pub fn run_prepare_android_sdk(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err(format!("unexpected prepare-android-sdk arguments: {args:?}"));
    }
    let sdk_str = std::env::var("ANDROID_SDK_ROOT")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("ANDROID_HOME").ok().filter(|s| !s.is_empty()))
        .ok_or_else(|| "Android SDK location is not configured".to_string())?;
    let sdk = PathBuf::from(&sdk_str);
    let ndk = select_latest_ndk(&sdk)?;

    if let Some(gh_env) = std::env::var_os("GITHUB_ENV").filter(|v| !v.is_empty()) {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&gh_env)
            .map_err(|e| format!("open GITHUB_ENV ({}): {e}", Path::new(&gh_env).display()))?;
        writeln!(file, "ANDROID_HOME={}", sdk.display())
            .and_then(|()| writeln!(file, "ANDROID_SDK_ROOT={}", sdk.display()))
            .and_then(|()| writeln!(file, "NDK_HOME={}", ndk.display()))
            .map_err(|e| format!("write GITHUB_ENV: {e}"))?;
    }

    let sdkmanager = sshboss_platform::gui_os::resolve_command_program(
        &sdk.join("cmdline-tools/latest/bin/sdkmanager")
            .to_string_lossy(),
    );

    if let Ok(mut child) = Command::new(&sdkmanager)
        .arg("--licenses")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all("y\n".repeat(64).as_bytes());
        }
        let _ = child.wait();
    }

    let status = Command::new(&sdkmanager)
        .args(["platforms;android-36", "build-tools;36.0.0"])
        .status()
        .map_err(|e| format!("failed to execute {}: {e}", sdkmanager.display()))?;
    if !status.success() {
        return Err(format!(
            "sdkmanager exited with status {}",
            status.code().unwrap_or(1)
        ));
    }
    Ok(())
}

fn walk_matching_files(root: &Path, predicate: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    crate::smoke_support::walk_files_where(root, |_| true, predicate)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn probe_webview_debugging_with<W: Write>(
    tauri_dir: &Path,
    cargo_target_override: Option<&Path>,
    out: &mut W,
) -> Result<(), String> {
    let mut offenders: Vec<String> = Vec::new();
    let mut control: Vec<String> = Vec::new();

    let mut report = |label: String, data: &[u8], path: &Path, out: &mut W| {
        let carries = contains_subslice(data, WEBVIEW_DEBUG_CALL);
        let norm = path.to_string_lossy().replace('\\', "/");
        if norm.contains("/debug/") {
            if carries {
                control.push(label);
            }
            return;
        }
        let verdict = if carries { "carries" } else { "no" };
        let _ = writeln!(
            out,
            "::notice::{label}: {} {} bytes; {verdict} setWebContentsDebuggingEnabled",
            &sha256_hex(data)[..16],
            data.len()
        );
        if carries {
            offenders.push(label);
        }
    };

    let mut scan = |out: &mut W| -> Result<(), String> {
        let jni = tauri_dir.join("gen/android/app/src/main/jniLibs");
        for lib in walk_matching_files(&jni, &|p| {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            name.starts_with("lib") && name.ends_with(".so")
        }) {
            let data = std::fs::read(&lib).map_err(|e| format!("{}: {e}", lib.display()))?;
            report(
                format!("packaged {}", rel_posix(&lib, tauri_dir)),
                &data,
                &lib,
                out,
            );
        }

        let outputs = tauri_dir.join("gen/android/app/build/outputs/apk");
        for apk in walk_matching_files(&outputs, &|p| {
            p.extension().and_then(|s| s.to_str()) == Some("apk")
        }) {
            let archive = std::fs::read(&apk).map_err(|e| format!("{}: {e}", apk.display()))?;
            let entries = read_zip_entries(&archive)?;
            let apk_name = apk
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("app.apk");
            for (entry_name, data) in entries {
                if entry_name.ends_with("libsshboss_tauri.so") {
                    report(format!("{apk_name} packs {entry_name}"), &data, &apk, out);
                }
            }
        }

        let target = match cargo_target_override {
            Some(dir) => dir.to_path_buf(),
            None => std::env::var_os("CARGO_TARGET_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| tauri_dir.join("../../target")),
        };
        for lib in walk_matching_files(&target, &|p| {
            p.file_name().and_then(|s| s.to_str()) == Some("libsshboss_tauri.so")
        }) {
            let norm = lib.to_string_lossy().replace('\\', "/");
            if norm.contains("/build/") && norm.contains("/out/") {
                continue;
            }
            let data = std::fs::read(&lib).map_err(|e| format!("{}: {e}", lib.display()))?;
            report(
                format!("built {}", rel_posix(&lib, tauri_dir)),
                &data,
                &lib,
                out,
            );
        }

        let lock_path = tauri_dir.join("../../Cargo.lock");
        if lock_path.is_file() {
            let text = crate::read_text_lf(&lock_path)
                .map_err(|e| format!("{}: {e}", lock_path.display()))?;
            let mut resolved = Vec::new();
            for pkg in ["wry", "tauri-runtime-wry", "tauri"] {
                let re = Regex::new(&format!(
                    r#"\nname = "{}"\nversion = "([^"]+)"\n"#,
                    regex::escape(pkg)
                ))
                .unwrap();
                for caps in re.captures_iter(&text) {
                    resolved.push(format!("{pkg} {}", &caps[1]));
                }
            }
            if !resolved.is_empty() {
                let _ = writeln!(out, "::notice::resolved {}", resolved.join(", "));
            }
        }
        Ok(())
    };

    if let Err(err) = scan(out) {
        let _ = writeln!(out, "::notice::the library probe could not finish: {err}");
    }
    if !control.is_empty() {
        let noun = if control.len() == 1 {
            "library carries"
        } else {
            "libraries carry"
        };
        let _ = writeln!(
            out,
            "::notice::the scan can see the call: {} debug-profile {noun} it, as a debug build should",
            control.len()
        );
    }
    if !offenders.is_empty() {
        let joined = offenders.join("; ");
        let _ = writeln!(
            out,
            "::error::a release library can turn WebView debugging on: {joined}"
        );
        return Err(format!(
            "a release library can turn WebView debugging on: {joined}"
        ));
    }
    Ok(())
}

pub fn run_probe_webview_debugging_cli(args: &[String]) -> Result<(), String> {
    let mut tauri_dir = if Path::new("gen/android").exists() {
        PathBuf::from(".")
    } else {
        crate::repo_root().join("crates/sshboss-tauri")
    };
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--tauri-dir" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--tauri-dir requires a path".to_string());
                };
                tauri_dir = PathBuf::from(val);
            }
            other => {
                return Err(format!(
                    "unknown probe-android-webview-debugging flag: {other}"
                ))
            }
        }
        i += 1;
    }
    let mut stdout = std::io::stdout();
    probe_webview_debugging_with(&tauri_dir, None, &mut stdout)
}
