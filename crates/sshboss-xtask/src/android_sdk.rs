//! Android SDK setup (`prepare-android-sdk`) and release WebView debugging
//! binary probe (`probe-android-webview-debugging`).

use std::cmp::Ordering;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::android_signing::read_zip_entries;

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
    fn visit(dir: &Path, pred: &dyn Fn(&Path) -> bool, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.is_dir() {
                visit(&p, pred, out);
            } else if p.is_file() && pred(&p) {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    if root.is_dir() {
        visit(root, predicate, &mut out);
    }
    out.sort();
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn sha256_prefix16(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn display_rel(base: &Path, path: &Path) -> String {
    path.strip_prefix(base)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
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
            sha256_prefix16(data),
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
                format!("packaged {}", display_rel(tauri_dir, &lib)),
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
                format!("built {}", display_rel(tauri_dir, &lib)),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_highest_version_sorted_ndk_directory() {
        let tmp = tempfile::tempdir().unwrap();
        for v in ["25.2.9519653", "27.2.12479018", "26.1.10909125", "9.1.0"] {
            std::fs::create_dir_all(tmp.path().join("ndk").join(v)).unwrap();
        }
        let chosen = select_latest_ndk(tmp.path()).unwrap();
        assert_eq!(
            chosen.file_name().and_then(|s| s.to_str()),
            Some("27.2.12479018")
        );
    }

    #[test]
    fn webview_probe_accepts_clean_release_with_debug_control_and_refuses_release_offender() {
        let tmp = tempfile::tempdir().unwrap();
        let tauri = tmp.path().join("crates/sshboss-tauri");
        let jni_dir = tauri.join("gen/android/app/src/main/jniLibs/x86_64");
        let target_rel = tmp.path().join("target/x86_64-linux-android/release");
        let target_dbg = tmp.path().join("target/x86_64-linux-android/debug");
        let target_out = tmp
            .path()
            .join("target/x86_64-linux-android/release/build/foo-123/out");
        for d in [&jni_dir, &target_rel, &target_dbg, &target_out] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            tmp.path().join("Cargo.lock"),
            "# lock\n[[package]]\nname = \"wry\"\nversion = \"0.50.0\"\n\n[[package]]\nname = \"tauri\"\nversion = \"2.4.0\"\n",
        )
        .unwrap();
        std::fs::write(jni_dir.join("libsshboss_tauri.so"), b"clean-release-elf").unwrap();
        std::fs::write(target_rel.join("libsshboss_tauri.so"), b"clean-release-elf").unwrap();
        std::fs::write(
            target_dbg.join("libsshboss_tauri.so"),
            b"elf-setWebContentsDebuggingEnabled-debug",
        )
        .unwrap();
        std::fs::write(
            target_out.join("libsshboss_tauri.so"),
            b"elf-setWebContentsDebuggingEnabled-ignored-build-out",
        )
        .unwrap();

        let mut buf = Vec::new();
        probe_webview_debugging_with(&tauri, Some(&tmp.path().join("target")), &mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("no setWebContentsDebuggingEnabled"), "{text}");
        assert!(text.contains("::notice::resolved wry 0.50.0, tauri 2.4.0"), "{text}");
        assert!(
            text.contains("1 debug-profile library carries it, as a debug build should"),
            "{text}"
        );

        std::fs::write(
            jni_dir.join("libsshboss_tauri.so"),
            b"bad-release-setWebContentsDebuggingEnabled-elf",
        )
        .unwrap();
        let mut bad_buf = Vec::new();
        let err =
            probe_webview_debugging_with(&tauri, Some(&tmp.path().join("target")), &mut bad_buf)
                .unwrap_err();
        let bad_text = String::from_utf8(bad_buf).unwrap();
        assert!(err.contains("packaged"), "{err}");
        assert!(
            bad_text.contains("::error::a release library can turn WebView debugging on:"),
            "{bad_text}"
        );
    }

    #[test]
    fn writes_gradle_maven_central_mirror_init_script() {
        let tmp = tempfile::tempdir().unwrap();
        let path = configure_gradle_mirror_in(&tmp.path().join(".gradle")).unwrap();
        assert_eq!(path, tmp.path().join(".gradle/init.d/maven-mirror.gradle"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("https://repo.maven.apache.org/maven2"));
        assert!(text.contains("https://maven-central.storage-download.googleapis.com/maven2/"));
        assert!(text.contains("beforeSettings { settings ->"));
        assert!(text.contains("settings.pluginManagement.repositories"));
        assert!(text.contains("gradlePluginPortal()"));
    }
}
