//! Android application identifier, manifest hardening, and native Kotlin bridge
//! tests (`android-manifest` in `CASE_SOURCES`).

use std::collections::BTreeSet;
use std::path::Path;

use regex::Regex;
use sshboss_xtask::android_project::{
    application_id, prepare_android_project, REQUIRED_ACTIVITY_CONFIG_CHANGES, SESSION_URL_SCHEMES,
};
use sshboss_xtask::repo_root;

const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

const MANIFEST_FIXTURE: &str = "\
<?xml version=\"1.0\" encoding=\"utf-8\"?>
<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">
    <uses-permission android:name=\"android.permission.INTERNET\" />
    <application android:label=\"SSHBoss\">
        <activity
            android:configChanges=\"orientation|keyboardHidden|keyboard|screenSize|locale|smallestScreenSize|screenLayout|uiMode\"
            android:name=\".MainActivity\"
            android:exported=\"true\">
            <intent-filter>
                <action android:name=\"android.intent.action.MAIN\" />
                <category android:name=\"android.intent.category.LAUNCHER\" />
            </intent-filter>
        </activity>
    </application>
</manifest>
";

fn write_project(
    root: &Path,
    identifier: &str,
    gradle_app_id: Option<&str>,
    suffix: &str,
    activity_pkg: Option<&str>,
    manifest_override: Option<&str>,
    activity_override: Option<&str>,
) {
    let tauri_dir = root.join("crates/sshboss-tauri");
    std::fs::create_dir_all(tauri_dir.join("android")).unwrap();
    std::fs::write(
        tauri_dir.join("tauri.conf.json"),
        serde_json::json!({ "identifier": identifier }).to_string(),
    )
    .unwrap();
    let real_plugin = repo_root().join("crates/sshboss-tauri/android/SSHBossAndroidPlugin.kt");
    std::fs::copy(real_plugin, tauri_dir.join("android/SSHBossAndroidPlugin.kt")).unwrap();

    let app_dir = tauri_dir.join("gen/android/app");
    let pkg = activity_pkg.unwrap_or(identifier);
    let mut act_dir = app_dir.join("src/main/java");
    for seg in pkg.split('.') {
        act_dir.push(seg);
    }
    std::fs::create_dir_all(&act_dir).unwrap();
    std::fs::write(
        app_dir.join("src/main/AndroidManifest.xml"),
        manifest_override.unwrap_or(MANIFEST_FIXTURE),
    )
    .unwrap();
    let gid = gradle_app_id.unwrap_or(identifier);
    std::fs::write(
        app_dir.join("build.gradle.kts"),
        format!(
            "android {{\n    defaultConfig {{\n        applicationId = \"{gid}\"\n    }}\n    buildTypes {{\n        getByName(\"debug\") {{\n            isDebuggable = true\n{suffix}        }}\n    }}\n}}\n"
        ),
    )
    .unwrap();
    let default_act = format!(
        "package {pkg}\n\nclass MainActivity : TauriActivity() {{\n  override fun onCreate(savedInstanceState: android.os.Bundle?) {{\n    super.onCreate(savedInstanceState)\n  }}\n}}\n"
    );
    std::fs::write(
        act_dir.join("MainActivity.kt"),
        activity_override.unwrap_or(&default_act),
    )
    .unwrap();
}

fn kotlin_command_body<'a>(kotlin: &'a str, name: &str) -> &'a str {
    let header = format!("fun {name}(invoke: Invoke)");
    let pos = kotlin
        .find(&header)
        .unwrap_or_else(|| panic!("missing @Command fun {name}"));
    let rest = &kotlin[pos..];
    let end = ["\n  @Command", "\n  private fun"]
        .into_iter()
        .filter_map(|sep| rest[header.len()..].find(sep).map(|i| header.len() + i))
        .min()
        .unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn application_id_matches_checked_in_tauri_config_and_rejects_invalid_identifiers() {
    let root = repo_root();
    let conf_path = root.join("crates/sshboss-tauri/tauri.conf.json");
    let id = application_id(&conf_path).unwrap();
    assert_eq!(id, "com.sshboss.app");

    let raw_conf: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&conf_path).unwrap()).unwrap();
    assert!(raw_conf["bundle"]["android"]
        .get("debugApplicationIdSuffix")
        .is_none());

    let plugin =
        std::fs::read_to_string(root.join("crates/sshboss-tauri/android/SSHBossAndroidPlugin.kt"))
            .unwrap();
    assert!(plugin.contains(&format!("package {id}")));

    for bad in [
        serde_json::json!({}),
        serde_json::json!({"identifier": ""}),
        serde_json::json!({"identifier": "single"}),
        serde_json::json!({"identifier": "com.sshboss-app.client"}),
        serde_json::json!({"identifier": "com.1sshboss.app"}),
        serde_json::json!({"identifier": 42}),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("tauri.conf.json");
        std::fs::write(&p, bad.to_string()).unwrap();
        assert!(application_id(&p).is_err(), "accepted invalid {bad}");
    }
}

#[test]
fn test_android_native_bridge_is_copied_and_registered() {
    let root = repo_root();
    let tmp = tempfile::tempdir().unwrap();
    write_project(tmp.path(), "com.sshboss.app", None, "", None, None, None);
    prepare_android_project(tmp.path()).unwrap();

    let copied = tmp.path().join(
        "crates/sshboss-tauri/gen/android/app/src/main/java/com/sshboss/app/SSHBossAndroidPlugin.kt",
    );
    assert!(copied.is_file());

    let manifest = std::fs::read_to_string(
        tmp.path()
            .join("crates/sshboss-tauri/gen/android/app/src/main/AndroidManifest.xml"),
    )
    .unwrap();
    for required in [
        "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.USE_BIOMETRIC",
        "android.permission.USE_FINGERPRINT",
        "android:maxSdkVersion=\"28\"",
        "android.intent.action.SEND",
        "android.intent.action.SEND_MULTIPLE",
        "android.intent.action.VIEW",
        "android.intent.category.BROWSABLE",
        "SSHBossTransferService",
        "SSHBossExportProvider",
        "${applicationId}.outgoing",
        "@xml/sshboss_outgoing_files",
    ] {
        assert!(manifest.contains(required), "manifest missing {required}");
    }

    let doc = roxmltree::Document::parse(&manifest).unwrap();
    let main_act = doc
        .descendants()
        .find(|n| {
            n.is_element()
                && n.has_tag_name("activity")
                && n.attribute((ANDROID_NS, "name")) == Some(".MainActivity")
        })
        .unwrap();
    assert_eq!(main_act.attribute((ANDROID_NS, "launchMode")), Some("singleTask"));
    let cfg_changes: BTreeSet<&str> = main_act
        .attribute((ANDROID_NS, "configChanges"))
        .unwrap()
        .split('|')
        .collect();
    for req in REQUIRED_ACTIVITY_CONFIG_CHANGES {
        assert!(cfg_changes.contains(req), "missing configChanges token {req}");
    }

    let view_schemes: BTreeSet<&str> = main_act
        .children()
        .filter(|n| n.is_element() && n.has_tag_name("intent-filter"))
        .filter(|f| {
            f.children().any(|c| {
                c.is_element()
                    && c.has_tag_name("action")
                    && c.attribute((ANDROID_NS, "name")) == Some("android.intent.action.VIEW")
            })
        })
        .flat_map(|f| f.children())
        .filter(|c| c.is_element() && c.has_tag_name("data"))
        .filter_map(|d| d.attribute((ANDROID_NS, "scheme")))
        .collect();
    let expected_schemes: BTreeSet<&str> = SESSION_URL_SCHEMES.iter().copied().collect();
    assert_eq!(view_schemes, expected_schemes);
    assert!(!view_schemes.contains("http"));
    assert!(!view_schemes.contains("https"));

    let url_reg =
        std::fs::read_to_string(root.join("crates/sshboss-platform/src/url_registration.rs"))
            .unwrap();
    let rust_schemes: BTreeSet<String> = Regex::new(r#""([a-z0-9]+)""#)
        .unwrap()
        .captures_iter(
            url_reg
                .split("pub const SCHEMES: &[&str] = &[")
                .nth(1)
                .unwrap()
                .split("];")
                .next()
                .unwrap(),
        )
        .map(|c| c[1].to_string())
        .collect();
    assert_eq!(
        rust_schemes,
        expected_schemes.into_iter().map(String::from).collect()
    );

    let activity = std::fs::read_to_string(
        tmp.path().join(
            "crates/sshboss-tauri/gen/android/app/src/main/java/com/sshboss/app/MainActivity.kt",
        ),
    )
    .unwrap();
    assert!(activity.contains("hideAndroidNavigationBar(this)"));
    assert!(activity.contains("override fun onResume()"));
    assert!(activity.contains("override fun onWindowFocusChanged(hasFocus: Boolean)"));

    let share_paths = std::fs::read_to_string(
        tmp.path()
            .join("crates/sshboss-tauri/gen/android/app/src/main/res/xml/sshboss_outgoing_files.xml"),
    )
    .unwrap();
    assert!(share_paths.contains("cache-path"));
    assert!(share_paths.contains("outgoing-shares/"));
    assert!(!share_paths.contains("files-path"));
    assert!(!share_paths.contains("root-path"));

    let rust_lib =
        std::fs::read_to_string(root.join("crates/sshboss-tauri/src/lib.rs")).unwrap();
    assert!(rust_lib.contains("register_android_plugin(\"com.sshboss.app\", \"SSHBossAndroidPlugin\")"));
    assert!(rust_lib.contains("PluginHandle<R>"));

    let kotlin = std::fs::read_to_string(&copied).unwrap();
    let rust_cmds: BTreeSet<String> = Regex::new(r#"run_mobile_plugin::<[^>]+>\(\s*"([A-Za-z0-9_]+)""#)
        .unwrap()
        .captures_iter(&rust_lib)
        .map(|c| c[1].to_string())
        .collect();
    let kt_cmds: BTreeSet<String> = Regex::new(r"@Command\s+fun\s+([A-Za-z0-9_]+)\s*\(")
        .unwrap()
        .captures_iter(&kotlin)
        .map(|c| c[1].to_string())
        .collect();
    assert_eq!(rust_cmds, kt_cmds);
    assert!(rust_cmds.contains("exportSharePaths"));
    assert!(rust_cmds.contains("drainLaunchUrl"));

    for cmd in [
        "pickDocumentRead",
        "pickDocumentWrite",
        "pickTree",
        "biometricUnlock",
        "biometricEnrollSecret",
    ] {
        let body = kotlin_command_body(&kotlin, cmd);
        assert!(
            body.contains("startActivityForResult(invoke,"),
            "{cmd} must launch via startActivityForResult"
        );
        assert!(!body.contains("pendingInvoke = invoke"));
    }
    let share_body = kotlin_command_body(&kotlin, "exportSharePaths");
    assert!(share_body.contains("outgoingShareRoot"));
    assert!(share_body.contains("canonicalPath"));
    assert!(share_body.contains("SSHBossExportProvider"));
    assert!(share_body.contains("FLAG_GRANT_READ_URI_PERMISSION"));
    assert!(!share_body.contains("FLAG_GRANT_WRITE_URI_PERMISSION"));
}

#[test]
fn test_outgoing_share_provider_is_private_and_prepare_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    write_project(tmp.path(), "com.sshboss.app", None, "", None, None, None);
    prepare_android_project(tmp.path()).unwrap();

    let manifest_path = tmp
        .path()
        .join("crates/sshboss-tauri/gen/android/app/src/main/AndroidManifest.xml");
    let first = std::fs::read_to_string(&manifest_path).unwrap();
    prepare_android_project(tmp.path()).unwrap();
    let second = std::fs::read_to_string(&manifest_path).unwrap();
    assert_eq!(first, second);
    assert_eq!(second.matches("SSHBossExportProvider").count(), 1);

    // Reject an exported outgoing provider on a subsequent run.
    let tampered = second.replace(
        "android:authorities=\"${applicationId}.outgoing\" android:exported=\"false\"",
        "android:authorities=\"${applicationId}.outgoing\" android:exported=\"true\"",
    );
    std::fs::write(&manifest_path, tampered).unwrap();
    assert!(prepare_android_project(tmp.path()).is_err());

    // Also verify drift, suffix, backup=true, and unguarded WebView debugging rejections.
    let t_drift = tempfile::tempdir().unwrap();
    write_project(
        t_drift.path(),
        "com.sshboss.app",
        Some("com.sshboss.stale"),
        "",
        None,
        None,
        None,
    );
    assert!(prepare_android_project(t_drift.path())
        .unwrap_err()
        .contains("com.sshboss.app"));

    let t_suffix = tempfile::tempdir().unwrap();
    write_project(
        t_suffix.path(),
        "com.sshboss.app",
        None,
        "            applicationIdSuffix = \".debug\"\n",
        None,
        None,
        None,
    );
    assert!(prepare_android_project(t_suffix.path())
        .unwrap_err()
        .contains("suffixed application ID"));

    let t_debug = tempfile::tempdir().unwrap();
    let unguarded = "package com.sshboss.app\nclass MainActivity : TauriActivity() {\n  override fun onCreate(savedInstanceState: android.os.Bundle?) {\n    android.webkit.WebView.setWebContentsDebuggingEnabled(true)\n    super.onCreate(savedInstanceState)\n  }\n}\n";
    write_project(
        t_debug.path(),
        "com.sshboss.app",
        None,
        "",
        None,
        None,
        Some(unguarded),
    );
    assert!(prepare_android_project(t_debug.path())
        .unwrap_err()
        .contains("BuildConfig.DEBUG"));
}
