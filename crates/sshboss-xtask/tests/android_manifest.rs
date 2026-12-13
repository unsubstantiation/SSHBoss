//! Android application identifier, manifest hardening, and native Kotlin bridge
//! tests (`android-manifest` in `CASE_SOURCES`).

use std::collections::BTreeSet;
use std::path::Path;

use regex::Regex;
use sshboss_xtask::android_project::{
    application_id, prepare_android_project, REQUIRED_ACTIVITY_CONFIG_CHANGES, SESSION_URL_SCHEMES,
};
use sshboss_xtask::repo_root;

const EXPECTED: &str = "com.fairuniversal.sshboss";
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

    let wrapper = tauri_dir.join("gen/android/gradle/wrapper");
    std::fs::create_dir_all(&wrapper).unwrap();
    std::fs::write(wrapper.join("gradle-wrapper.properties"),
        "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.9.2-bin.zip\n").unwrap();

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
            "android {{\n    compileSdk = 36\n    defaultConfig {{\n        targetSdk = 36\n        applicationId = \"{gid}\"\n    }}\n    buildTypes {{\n        getByName(\"debug\") {{\n            isDebuggable = true\n{suffix}        }}\n    }}\n}}\n"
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
    let header = format!("fun {name}(invoke: Invoke) {{");
    let pos = kotlin
        .find(&header)
        .unwrap_or_else(|| panic!("missing @Command fun {name}"));
    let rest = &kotlin[pos + header.len()..];
    let end = ["\n  @Command", "\n  private fun"]
        .into_iter()
        .filter_map(|sep| rest.find(sep))
        .min()
        .unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn application_id_matches_checked_in_tauri_config_and_rejects_invalid_identifiers() {
    let root = repo_root();
    let conf_path = root.join("crates/sshboss-tauri/tauri.conf.json");
    let id = application_id(&conf_path).unwrap();
    assert_eq!(id, EXPECTED);

    for reader in [
        "crates/sshboss-xtask/src/android_smoke.rs",
        "crates/sshboss-xtask/src/android_emulator_cases.rs",
        "crates/sshboss-xtask/src/android_emulator_cases/vault_and_backup.rs",
        "crates/sshboss-xtask/src/android_emulator_cases/saf_cases.rs",
        "crates/sshboss-xtask/src/android_emulator_cases/protocol_and_ui_cases.rs",
        "crates/sshboss-xtask/src/android_saf_harness.rs",
        "crates/sshboss-xtask/src/android_project.rs",
        "crates/sshboss-xtask/src/android_signing.rs",
    ] {
        let text = sshboss_xtask::read_text_lf(root.join(reader)).unwrap();
        assert!(!text.contains(EXPECTED), "{reader} repeats {EXPECTED}");
    }

    let raw_conf: serde_json::Value =
        serde_json::from_str(&sshboss_xtask::read_text_lf(&conf_path).unwrap()).unwrap();
    assert!(raw_conf["app"].get("appDirectoriesOverride").is_none());
    assert!(raw_conf["bundle"]["android"]
        .get("debugApplicationIdSuffix")
        .is_none());

    let docs = sshboss_xtask::read_text_lf(root.join("docs/android.md")).unwrap();
    assert!(docs.contains(&format!("/data/user/0/{EXPECTED}")));
    assert!(docs.contains("app_data_dir"));

    let harness =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-xtask/src/android_smoke.rs"))
            .unwrap();
    assert!(harness.contains("resolve_application_id"));
    assert!(harness.contains("\"start\""));
    assert!(harness.contains("\"pidof\""));
    assert!(harness.matches("application").count() >= 3);
    assert!(harness.contains("/data/user/0/{application}"));

    let plugin =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-tauri/android/SSHBossAndroidPlugin.kt"))
            .unwrap();
    assert!(plugin.contains(&format!("package {EXPECTED}")));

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
    write_project(tmp.path(), EXPECTED, None, "", None, None, None);
    prepare_android_project(tmp.path()).unwrap();

    let copied = tmp.path().join(
        "crates/sshboss-tauri/gen/android/app/src/main/java/com/fairuniversal/sshboss/SSHBossAndroidPlugin.kt",
    );
    assert!(copied.is_file());

    let manifest = sshboss_xtask::read_text_lf(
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
    assert_eq!(
        main_act.attribute((ANDROID_NS, "launchMode")),
        Some("singleTask")
    );
    let cfg_changes: BTreeSet<&str> = main_act
        .attribute((ANDROID_NS, "configChanges"))
        .unwrap()
        .split('|')
        .collect();
    for req in REQUIRED_ACTIVITY_CONFIG_CHANGES {
        assert!(
            cfg_changes.contains(req),
            "missing configChanges token {req}"
        );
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
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-platform/src/url_registration.rs"))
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

    let activity = sshboss_xtask::read_text_lf(
        tmp.path().join(
            "crates/sshboss-tauri/gen/android/app/src/main/java/com/fairuniversal/sshboss/MainActivity.kt",
        ),
    )
    .unwrap();
    assert!(activity.contains("hideAndroidNavigationBar(this)"));
    assert!(activity.contains("override fun onResume()"));
    assert!(activity.contains("override fun onWindowFocusChanged(hasFocus: Boolean)"));

    let share_paths = sshboss_xtask::read_text_lf(
        tmp.path()
            .join("crates/sshboss-tauri/gen/android/app/src/main/res/xml/sshboss_outgoing_files.xml"),
    )
    .unwrap();
    assert!(share_paths.contains("cache-path"));
    assert!(share_paths.contains("outgoing-shares/"));
    assert!(!share_paths.contains("files-path"));
    assert!(!share_paths.contains("root-path"));

    let rust_lib = sshboss_xtask::read_text_lf(root.join("crates/sshboss-tauri/src/lib.rs")).unwrap();
    assert!(rust_lib.contains("commands::sshboss_open_external_uri"));
    assert!(rust_lib.contains("commands::sshboss_drain_android_intents"));
    let rust_android =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-tauri/src/android.rs")).unwrap();
    assert!(rust_android.contains("use super::AndroidState;"));
    assert!(rust_android.contains("set_external_uri(bridge.clone())"));
    assert!(rust_android.contains("SafProviderAdapter::new"));
    assert!(rust_android.contains("KeystoreEnvelopeAdapter::new"));
    let rust_host =
        sshboss_xtask::read_text_lf(root.join("crates/sshboss-platform/src/android_host.rs"))
            .unwrap();
    for needle in [
        "pub fn validate_external_uri(",
        "pub struct IncomingIntentStore",
        "pub struct OutgoingExportStore",
        "pub struct BiometricCredentialStore",
        "pub fn resolve_saf_document_id(",
        "let _guard = self.stage_lock.lock().unwrap();",
    ] {
        assert!(rust_host.contains(needle), "rust android_host missing {needle}");
    }

    let kotlin = sshboss_xtask::read_text_lf(&copied).unwrap();
    assert!(
        kotlin.lines().count() <= 900,
        "SSHBossAndroidPlugin.kt grew beyond thin OS shim ({} lines)",
        kotlin.lines().count()
    );
    for cmd in [
        "hostPaths",
        "drainIntents",
        "showToast",
        "pickTree",
        "safGrants",
        "safChildren",
        "safStat",
        "safReadChunk",
        "safCreateOrTruncate",
        "safCreateDir",
        "safAppendChunk",
        "safDelete",
        "safRename",
        "contentMeta",
        "contentReadChunk",
        "openExport",
        "openExternalUri",
        "foregroundStart",
        "foregroundUpdate",
        "foregroundStop",
        "biometricAvailable",
        "biometricDeleteKey",
        "biometricCipher",
        "keystoreEncrypt",
        "keystoreDecrypt",
        "readClipboard",
        "writeClipboard",
    ] {
        assert!(kotlin.contains(&format!("fun {cmd}(")), "missing {cmd}");
    }
    assert!(kotlin.contains("\"http\", \"https\", \"rdp\""));

    for cmd in [
        "safGrants",
        "safChildren",
        "safStat",
        "safReadChunk",
        "safCreateOrTruncate",
        "safCreateDir",
        "safAppendChunk",
        "safDelete",
        "safRename",
        "contentMeta",
        "contentReadChunk",
        "keystoreEncrypt",
        "keystoreDecrypt",
    ] {
        let body = kotlin_command_body(&kotlin, cmd);
        assert!(body.contains("runIo(invoke,"), "{cmd} missing runIo(invoke,");
    }
    assert!(kotlin.contains("activity.runOnUiThread"));
    assert!(kotlin.contains("sshboss_drain_android_intents"));
}

#[test]
fn test_outgoing_share_provider_is_private_and_prepare_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    write_project(tmp.path(), EXPECTED, None, "", None, None, None);
    prepare_android_project(tmp.path()).unwrap();

    let manifest_path = tmp
        .path()
        .join("crates/sshboss-tauri/gen/android/app/src/main/AndroidManifest.xml");
    let first = sshboss_xtask::read_text_lf(&manifest_path).unwrap();
    prepare_android_project(tmp.path()).unwrap();
    let second = sshboss_xtask::read_text_lf(&manifest_path).unwrap();
    assert_eq!(first, second);
    assert_eq!(second.matches("SSHBossExportProvider").count(), 1);

    let tampered = second.replace(
        "android:authorities=\"${applicationId}.outgoing\" android:exported=\"false\"",
        "android:authorities=\"${applicationId}.outgoing\" android:exported=\"true\"",
    );
    std::fs::write(&manifest_path, tampered).unwrap();
    assert!(prepare_android_project(tmp.path()).is_err());

    let t_drift = tempfile::tempdir().unwrap();
    write_project(
        t_drift.path(),
        EXPECTED,
        Some("com.fairuniversal.stale"),
        "",
        None,
        None,
        None,
    );
    assert!(prepare_android_project(t_drift.path())
        .unwrap_err()
        .contains(EXPECTED));

    let t_suffix = tempfile::tempdir().unwrap();
    write_project(
        t_suffix.path(),
        EXPECTED,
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
    let unguarded = format!(
        "package {EXPECTED}\nclass MainActivity : TauriActivity() {{\n  override fun onCreate(savedInstanceState: android.os.Bundle?) {{\n    android.webkit.WebView.setWebContentsDebuggingEnabled(true)\n    super.onCreate(savedInstanceState)\n  }}\n}}\n"
    );
    write_project(
        t_debug.path(),
        EXPECTED,
        None,
        "",
        None,
        None,
        Some(&unguarded),
    );
    assert!(prepare_android_project(t_debug.path())
        .unwrap_err()
        .contains("BuildConfig.DEBUG"));

    // Generated Gradle BuildTask.kt must resolve @tauri-apps/cli inside ui/node_modules
    // relative to crates/sshboss-tauri (and remain idempotent across repeat runs).
    let t_task = tempfile::tempdir().unwrap();
    write_project(t_task.path(), EXPECTED, None, "", None, None, None);
    let build_task = t_task
        .path()
        .join("crates/sshboss-tauri/gen/android/buildSrc/src/main/java/com/fairuniversal/sshboss/kotlin/BuildTask.kt");
    std::fs::create_dir_all(build_task.parent().unwrap()).unwrap();
    std::fs::write(
        &build_task,
        concat!(
            "open class BuildTask : DefaultTask() {\n",
            "    fun runTauriCli(executable: String) {\n",
            "        val args = listOf(\"tauri\", \"android\", \"android-studio-script\");\n",
            "    }\n",
            "}\n",
        ),
    )
    .unwrap();
    prepare_android_project(t_task.path()).unwrap();
    let patched_task = sshboss_xtask::read_text_lf(&build_task).unwrap();
    assert!(patched_task.contains(
        "listOf(\"../../ui/node_modules/@tauri-apps/cli/tauri.js\", \"android\", \"android-studio-script\")"
    ));
    assert!(!patched_task.contains("listOf(\"tauri\","));
    prepare_android_project(t_task.path()).unwrap();
    assert_eq!(
        sshboss_xtask::read_text_lf(&build_task).unwrap(),
        patched_task
    );

    std::fs::write(&build_task, "open class BuildTask : DefaultTask() {}\n").unwrap();
    assert!(prepare_android_project(t_task.path())
        .unwrap_err()
        .contains("BuildTask.kt"));
}
