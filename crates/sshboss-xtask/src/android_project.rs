//! Android `applicationId` resolution and security-critical preparation of the
//! generated Tauri Android project (`AndroidManifest.xml`, `SSHBossAndroidPlugin.kt`,
//! `build.gradle.kts`, and `MainActivity.kt`).

use std::path::{Path, PathBuf};

use regex::Regex;

/// Session-URL schemes registered for Android `ACTION_VIEW` deep links, kept in
/// lockstep with `sshboss_platform::url_registration::SCHEMES` (never `http`/`https`).
pub const SESSION_URL_SCHEMES: &[&str] = &[
    "sftp", "ssh", "scp", "ftp", "ftps", "ftpes", "dav", "davs", "webdav", "webdavs", "s3",
];

pub const REQUIRED_ACTIVITY_CONFIG_CHANGES: &[&str] = &[
    "orientation",
    "keyboardHidden",
    "keyboard",
    "screenSize",
    "locale",
    "smallestScreenSize",
    "screenLayout",
    "uiMode",
    "navigation",
    "density",
    "fontScale",
    "layoutDirection",
];

const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

/// Read and validate the Android `applicationId` from `tauri.conf.json`.
pub fn application_id(config: &Path) -> Result<String, String> {
    let raw = crate::read_text_lf(config)
        .map_err(|e| format!("failed to read {}: {e}", config.display()))?;
    let parsed: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse {}: {e}", config.display()))?;
    let pkg_re = Regex::new(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$").unwrap();
    let id_val = parsed.get("identifier");
    let Some(identifier) = id_val.and_then(|v| v.as_str()) else {
        return Err(format!(
            "{} has no usable application identifier: {id_val:?}",
            config.display()
        ));
    };
    if !pkg_re.is_match(identifier) {
        return Err(format!(
            "{} has no usable application identifier: {identifier:?}",
            config.display()
        ));
    }
    Ok(identifier.to_string())
}

fn ensure_main_activity_config_changes(tag: &str) -> String {
    let cfg_re = Regex::new(r#"android:configChanges="([^"]*)""#).unwrap();
    let mut tokens: Vec<String> = Vec::new();
    let existing = cfg_re.find(tag);
    if let Some(caps) = cfg_re.captures(tag) {
        for item in caps[1].split('|') {
            let cleaned = item.trim();
            if !cleaned.is_empty() && !tokens.iter().any(|t| t == cleaned) {
                tokens.push(cleaned.to_string());
            }
        }
    }
    for &required in REQUIRED_ACTIVITY_CONFIG_CHANGES {
        if !tokens.iter().any(|t| t == required) {
            tokens.push(required.to_string());
        }
    }
    let joined = tokens.join("|");
    let mut updated = if let Some(m) = existing {
        format!(
            "{}android:configChanges=\"{joined}\"{}",
            &tag[..m.start()],
            &tag[m.end()..]
        )
    } else if let Some(stem) = tag.strip_suffix("/>") {
        format!("{stem} android:configChanges=\"{joined}\" />")
    } else {
        format!(
            "{} android:configChanges=\"{joined}\">",
            &tag[..tag.len() - 1]
        )
    };
    if !updated.contains("android:launchMode=") {
        updated = if let Some(stem) = updated.strip_suffix("/>") {
            format!("{stem} android:launchMode=\"singleTask\" />")
        } else {
            format!(
                "{} android:launchMode=\"singleTask\">",
                &updated[..updated.len() - 1]
            )
        };
    }
    updated
}

const TAURI_BARE_STUDIO_ARGS: &str = "\"tauri\", \"android\", \"android-studio-script\"";
const TAURI_UI_CLI_STUDIO_ARGS: &str =
    "\"../../ui/node_modules/@tauri-apps/cli/tauri.js\", \"android\", \"android-studio-script\"";

fn find_files_named(dir: &Path, target_name: &str, out: &mut Vec<PathBuf>) {
    out.extend(crate::smoke_support::walk_files_where(
        dir,
        |_| true,
        |path| path.file_name().and_then(|name| name.to_str()) == Some(target_name),
    ));
}

/// Rewrite the generated Gradle `BuildTask.kt` so `:app:rustBuild*` invokes
/// `node ../../ui/node_modules/@tauri-apps/cli/tauri.js android android-studio-script`
/// from `crates/sshboss-tauri` instead of looking for a local `tauri` script
/// under `crates/sshboss-tauri`.
pub fn patch_android_build_task(root: &Path) -> Result<(), String> {
    let build_src = root.join("crates/sshboss-tauri/gen/android/buildSrc");
    if !build_src.is_dir() {
        return Ok(());
    }
    let mut tasks = Vec::new();
    find_files_named(&build_src, "BuildTask.kt", &mut tasks);
    if tasks.len() != 1 {
        return Err(format!(
            "Expected exactly one BuildTask.kt under {}, found {}",
            build_src.display(),
            tasks.len()
        ));
    }
    let task_path = &tasks[0];
    let mut task_text = crate::read_text_lf(task_path)
        .map_err(|e| format!("failed to read {}: {e}", task_path.display()))?;
    if task_text.contains(TAURI_UI_CLI_STUDIO_ARGS) {
        return Ok(());
    }
    if task_text.matches(TAURI_BARE_STUDIO_ARGS).count() != 1 {
        return Err(format!(
            "Unexpected Tauri CLI invocation in {}; review BuildTask.kt generation",
            task_path.display()
        ));
    }
    task_text = task_text.replacen(TAURI_BARE_STUDIO_ARGS, TAURI_UI_CLI_STUDIO_ARGS, 1);
    std::fs::write(task_path, task_text)
        .map_err(|e| format!("failed to write {}: {e}", task_path.display()))?;
    Ok(())
}

/// Keep the generated project on the available and tested Android API level.
/// Fail closed if the upstream template changes shape rather than silently
/// raising the target SDK and changing runtime behavior.
fn patch_android_sdk_levels(text: &str) -> Result<String, String> {
    let mut result = text.to_string();
    for key in ["compileSdk", "targetSdk"] {
        let pattern = Regex::new(&format!(r"(?m)^(\s*{key}\s*=\s*)(\d+)(\s*)$")).unwrap();
        let caps: Vec<_> = pattern.captures_iter(&result).collect();
        if caps.len() != 1 || !matches!(&caps[0][2], "36" | "37") {
            return Err(format!("Unexpected Android {key}; review the generated template"));
        }
        result = pattern.replace(&result, "${1}36${3}").into_owned();
    }
    Ok(result)
}

// SHA-256 published with Gradle's official 9.9.2 distribution release.
const GRADLE_DISTRIBUTION_URL: &str = "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.9.2-bin.zip";
const GRADLE_DISTRIBUTION_SHA256: &str = "971fcd7150ca4ba04852c0b2ca0d2d0ab9468e14b03473eab19528809914c76b";

fn patch_gradle_wrapper_checksum(text: &str) -> Result<String, String> {
    let urls: Vec<_> = text.lines().filter(|line| line.trim_start().starts_with("distributionUrl=")).collect();
    if urls.as_slice() != [GRADLE_DISTRIBUTION_URL] {
        return Err("Unexpected Gradle wrapper distribution URL; review version and checksum".into());
    }
    let checksums: Vec<_> = text.lines().filter(|line| line.trim_start().starts_with("distributionSha256Sum=")).collect();
    let expected = format!("distributionSha256Sum={GRADLE_DISTRIBUTION_SHA256}");
    match checksums.as_slice() {
        [] => Ok(format!("{}\n{expected}\n", text.trim_end_matches('\n'))),
        [value] if *value == expected => Ok(text.to_string()),
        _ => Err("Unexpected Gradle wrapper checksum; review distribution integrity".into()),
    }
}

/// Apply security-critical manifest, Gradle, plugin, and `MainActivity` checks
/// and patches to a generated Tauri Android project rooted under `root`.
pub fn prepare_android_project(root: &Path) -> Result<(), String> {
    let manifest = root.join("crates/sshboss-tauri/gen/android/app/src/main/AndroidManifest.xml");
    let mut text = crate::read_text_lf(&manifest)
        .map_err(|e| format!("failed to read {}: {e}", manifest.display()))?;
    if text.matches("<application").count() != 1 {
        return Err("Unexpected Tauri Android manifest; review backup policy".to_string());
    }
    if text.contains("android:allowBackup=") {
        if !text.contains("android:allowBackup=\"false\"") {
            return Err("Android backup must remain disabled for the app-private vault".to_string());
        }
    } else {
        text = text.replacen(
            "<application",
            "<application\n        android:allowBackup=\"false\"",
            1,
        );
    }

    let internet_permission = "    <uses-permission android:name=\"android.permission.INTERNET\" />";
    if !text.contains("android.permission.FOREGROUND_SERVICE_DATA_SYNC") {
        if !text.contains(internet_permission) {
            return Err(
                "Unexpected Android manifest permissions; add foreground-service permissions"
                    .to_string(),
            );
        }
        text = text.replace(
            internet_permission,
            &format!(
                "{internet_permission}\n    <uses-permission android:name=\"android.permission.FOREGROUND_SERVICE\" />\n    <uses-permission android:name=\"android.permission.FOREGROUND_SERVICE_DATA_SYNC\" />\n    <uses-permission android:name=\"android.permission.POST_NOTIFICATIONS\" />"
            ),
        );
    }
    if !text.contains("android.permission.USE_BIOMETRIC") {
        if !text.contains(internet_permission) {
            return Err(
                "Unexpected Android manifest permissions; add biometric permission".to_string(),
            );
        }
        text = text.replacen(
            internet_permission,
            &format!(
                "{internet_permission}\n    <uses-permission android:name=\"android.permission.USE_BIOMETRIC\" />"
            ),
            1,
        );
    }
    if !text.contains("android.permission.USE_FINGERPRINT") {
        if !text.contains(internet_permission) {
            return Err(
                "Unexpected Android manifest permissions; add fingerprint permission".to_string(),
            );
        }
        text = text.replacen(
            internet_permission,
            &format!(
                "{internet_permission}\n    <uses-permission android:name=\"android.permission.USE_FINGERPRINT\" android:maxSdkVersion=\"28\" />"
            ),
            1,
        );
    }
    if text.matches("android:name=\".MainActivity\"").count() != 1 {
        return Err("Unexpected Android activity layout; review share intent filters".to_string());
    }

    let act_re = Regex::new(r#"<activity\b[^>]*android:name="\.MainActivity"[^>]*>"#).unwrap();
    let Some(act_match) = act_re.find(&text) else {
        return Err("Unexpected Android MainActivity tag; review configChanges policy".to_string());
    };
    let updated_tag = ensure_main_activity_config_changes(act_match.as_str());
    text = format!(
        "{}{updated_tag}{}",
        &text[..act_match.start()],
        &text[act_match.end()..]
    );

    if !text.contains("android.intent.action.SEND_MULTIPLE") {
        if text.matches("</activity>").count() != 1 {
            return Err(
                "Unexpected Android activity closing tag; review share intent filters".to_string(),
            );
        }
        let filters = concat!(
            "            <intent-filter>\n",
            "                <action android:name=\"android.intent.action.SEND\" />\n",
            "                <category android:name=\"android.intent.category.DEFAULT\" />\n",
            "                <data android:mimeType=\"*/*\" />\n",
            "            </intent-filter>\n",
            "            <intent-filter>\n",
            "                <action android:name=\"android.intent.action.SEND_MULTIPLE\" />\n",
            "                <category android:name=\"android.intent.category.DEFAULT\" />\n",
            "                <data android:mimeType=\"*/*\" />\n",
            "            </intent-filter>\n",
        );
        text = text.replacen("</activity>", &format!("{filters}        </activity>"), 1);
    }

    if !text.contains("android.intent.action.VIEW") {
        if text.matches("</activity>").count() != 1 {
            return Err(
                "Unexpected Android activity closing tag; review link intent filters".to_string(),
            );
        }
        let mut filters = String::from(
            "            <intent-filter>\n                <action android:name=\"android.intent.action.VIEW\" />\n                <category android:name=\"android.intent.category.DEFAULT\" />\n                <category android:name=\"android.intent.category.BROWSABLE\" />\n",
        );
        for scheme in SESSION_URL_SCHEMES {
            filters.push_str(&format!(
                "                <data android:scheme=\"{scheme}\" />\n"
            ));
        }
        filters.push_str("            </intent-filter>\n");
        text = text.replacen("</activity>", &format!("{filters}        </activity>"), 1);
    }

    if !text.contains("SSHBossTransferService") {
        if text.matches("</application>").count() != 1 {
            return Err(
                "Unexpected Android application closing tag; register the transfer service"
                    .to_string(),
            );
        }
        text = text.replacen(
            "    </application>",
            "        <service android:name=\".SSHBossTransferService\" android:exported=\"false\" android:foregroundServiceType=\"dataSync\" />\n    </application>",
            1,
        );
    }

    if !text.contains("@xml/sshboss_outgoing_files") {
        if text.matches("    </application>").count() != 1 {
            return Err(
                "Unexpected Android application closing tag; register outgoing share provider"
                    .to_string(),
            );
        }
        text = text.replacen(
            "    </application>",
            concat!(
                "        <provider android:name=\".SSHBossExportProvider\"\n",
                "            android:authorities=\"${applicationId}.outgoing\" android:exported=\"false\"\n",
                "            android:grantUriPermissions=\"true\">\n",
                "            <meta-data android:name=\"android.support.FILE_PROVIDER_PATHS\"\n",
                "                android:resource=\"@xml/sshboss_outgoing_files\" />\n",
                "        </provider>\n",
                "    </application>",
            ),
            1,
        );
    }

    let doc = roxmltree::Document::parse(&text)
        .map_err(|e| format!("Invalid AndroidManifest.xml after preparation: {e}"))?;
    let app_node = doc
        .root_element()
        .children()
        .find(|n| n.is_element() && n.has_tag_name("application"));
    let providers: Vec<_> = app_node
        .into_iter()
        .flat_map(|a| a.children())
        .filter(|n| {
            n.is_element()
                && n.has_tag_name("provider")
                && n.attribute((ANDROID_NS, "name")) == Some(".SSHBossExportProvider")
        })
        .collect();
    let provider_valid = providers.len() == 1 && {
        let p = providers[0];
        p.attribute((ANDROID_NS, "exported")) == Some("false")
            && p.attribute((ANDROID_NS, "grantUriPermissions")) == Some("true")
            && p.attribute((ANDROID_NS, "authorities")) == Some("${applicationId}.outgoing")
            && p.children().any(|m| {
                m.is_element()
                    && m.has_tag_name("meta-data")
                    && m.attribute((ANDROID_NS, "name"))
                        == Some("android.support.FILE_PROVIDER_PATHS")
                    && m.attribute((ANDROID_NS, "resource")) == Some("@xml/sshboss_outgoing_files")
            })
    };
    if !provider_valid {
        return Err("Invalid outgoing share provider configuration".to_string());
    }
    std::fs::write(&manifest, &text)
        .map_err(|e| format!("failed to write {}: {e}", manifest.display()))?;

    let share_paths =
        root.join("crates/sshboss-tauri/gen/android/app/src/main/res/xml/sshboss_outgoing_files.xml");
    if let Some(parent) = share_paths.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(
        &share_paths,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<paths xmlns:android=\"http://schemas.android.com/apk/res/android\">\n    <cache-path name=\"exports\" path=\"outgoing-shares/\" />\n</paths>\n",
    )
    .map_err(|e| e.to_string())?;

    let application = application_id(&root.join("crates/sshboss-tauri/tauri.conf.json"))?;
    let plugin_source = root.join("crates/sshboss-tauri/android/SSHBossAndroidPlugin.kt");
    let mut plugin_target = root.join("crates/sshboss-tauri/gen/android/app/src/main/java");
    for part in application.split('.') {
        plugin_target.push(part);
    }
    plugin_target.push("SSHBossAndroidPlugin.kt");
    if let Some(parent) = plugin_target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let plugin_body = crate::read_text_lf(&plugin_source)
        .map_err(|e| format!("failed to read {}: {e}", plugin_source.display()))?;
    std::fs::write(&plugin_target, plugin_body)
        .map_err(|e| format!("failed to write {}: {e}", plugin_target.display()))?;

    let wrapper = root.join("crates/sshboss-tauri/gen/android/gradle/wrapper/gradle-wrapper.properties");
    let wrapper_text = crate::read_text_lf(&wrapper)
        .map_err(|e| format!("failed to read {}: {e}", wrapper.display()))?;
    let wrapper_text = patch_gradle_wrapper_checksum(&wrapper_text)?;
    std::fs::write(&wrapper, wrapper_text).map_err(|e| format!("failed to write {}: {e}", wrapper.display()))?;

    let gradle = root.join("crates/sshboss-tauri/gen/android/app/build.gradle.kts");
    if !gradle.is_file() {
        return Err(format!(
            "The generated Gradle module is missing: {}",
            gradle.display()
        ));
    }
    let gradle_text = crate::read_text_lf(&gradle).map_err(|e| e.to_string())?;
    let gradle_text = patch_android_sdk_levels(&gradle_text)?;
    if !gradle_text.contains(&format!("applicationId = \"{application}\""))
        && !gradle_text.contains(&format!("applicationId \"{application}\""))
    {
        return Err(format!(
            "The generated Android project does not use the configured application identifier {application}; regenerate it (tauri android init) after an identifier change"
        ));
    }
    if gradle_text.contains("applicationIdSuffix") {
        return Err(
            "The generated Android project installs under a suffixed application ID, so its data directory would not be the configured identifier; remove bundle.android.debugApplicationIdSuffix and regenerate the project"
                .to_string(),
        );
    }

    std::fs::write(&gradle, &gradle_text).map_err(|e| e.to_string())?;

    let mut activities = Vec::new();
    find_files_named(
        &root.join("crates/sshboss-tauri/gen/android/app/src/main"),
        "MainActivity.kt",
        &mut activities,
    );
    if activities.len() != 1 {
        return Err("Unexpected Tauri Android activity layout".to_string());
    }
    let activity = &activities[0];
    let norm_act = activity.to_string_lossy().replace('\\', "/");
    if !norm_act.contains(&application.replace('.', "/")) {
        return Err(format!(
            "The generated MainActivity does not live under the package {application}"
        ));
    }
    let mut act_text = crate::read_text_lf(activity).map_err(|e| e.to_string())?;
    let needle = "super.onCreate(savedInstanceState)";
    if act_text.matches(needle).count() != 1 {
        return Err("Unexpected Tauri activity; review debug WebView inspection".to_string());
    }
    if !act_text.contains("WebView.setWebContentsDebuggingEnabled") {
        act_text = act_text.replacen(
            needle,
            &format!(
                "if (BuildConfig.DEBUG) android.webkit.WebView.setWebContentsDebuggingEnabled(true)\n        {needle}"
            ),
            1,
        );
    } else {
        let lines: Vec<&str> = act_text.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if !line.contains("setWebContentsDebuggingEnabled") {
                continue;
            }
            let start = idx.saturating_sub(3);
            let window = lines[start..=idx].join("\n");
            if !window.contains("BuildConfig.DEBUG") {
                return Err(format!(
                    "The generated MainActivity enables WebView debugging with no BuildConfig.DEBUG guard, so the signed release artifact would expose a DevTools socket to anything on the device:\n{window}"
                ));
            }
        }
    }
    if !act_text.contains("hideAndroidNavigationBar(this)") {
        act_text = act_text.replacen(
            needle,
            &format!("{needle}\n        hideAndroidNavigationBar(this)"),
            1,
        );
    }
    if act_text.contains("class MainActivity") && !act_text.contains("override fun onResume()") {
        let closing = act_text
            .rfind('}')
            .ok_or("Unexpected MainActivity class body; review navigation-bar lifecycle hooks")?;
        let lifecycle_hooks = concat!(
            "\n",
            "  override fun onResume() {\n",
            "    super.onResume()\n",
            "    hideAndroidNavigationBar(this)\n",
            "  }\n",
            "\n",
            "  override fun onWindowFocusChanged(hasFocus: Boolean) {\n",
            "    super.onWindowFocusChanged(hasFocus)\n",
            "    if (hasFocus) {\n",
            "      hideAndroidNavigationBar(this)\n",
            "    }\n",
            "  }\n",
            "}",
        );
        act_text = format!(
            "{}{lifecycle_hooks}{}",
            &act_text[..closing],
            &act_text[closing + 1..]
        );
    }
    std::fs::write(activity, act_text).map_err(|e| e.to_string())?;
    patch_android_build_task(root)?;
    Ok(())
}

const GRADLE_VERSION_NEEDLE: &str = "gradle-9.9.2-bin.zip";
const AGP_COORD: &str = "com.android.tools.build:gradle:9.5.2";
const KOTLIN_PLUGIN_COORD: &str = "org.jetbrains.kotlin:kotlin-gradle-plugin:2.2.10";
const ANDROID_API_LEVEL: &str = "36";

/// Verify the generated Tauri Android project matches the pinned Gradle,
/// AGP, Kotlin plugin, and Android SDK versions. Replaces the retired
/// `.github/scripts/check-android-toolchain.sh` script.
pub fn check_android_toolchain(project: &Path) -> Result<(), String> {
    let wrapper = project.join("gradle/wrapper/gradle-wrapper.properties");
    let wrapper_text = crate::read_text_lf(&wrapper)
        .map_err(|e| format!("failed to read {}: {e}", wrapper.display()))?;
    if !wrapper_text.contains(GRADLE_VERSION_NEEDLE) {
        return Err(format!(
            "{} does not pin {GRADLE_VERSION_NEEDLE}",
            wrapper.display()
        ));
    }
    let expected_sum = format!("distributionSha256Sum={GRADLE_DISTRIBUTION_SHA256}");
    if !wrapper_text.lines().any(|line| line == expected_sum) {
        return Err(format!(
            "{} does not pin {expected_sum}",
            wrapper.display()
        ));
    }

    let root_gradle = project.join("build.gradle.kts");
    let root_gradle_text = crate::read_text_lf(&root_gradle)
        .map_err(|e| format!("failed to read {}: {e}", root_gradle.display()))?;
    if !root_gradle_text.contains(AGP_COORD) {
        return Err(format!(
            "{} does not pin {AGP_COORD}",
            root_gradle.display()
        ));
    }
    if !root_gradle_text.contains(KOTLIN_PLUGIN_COORD) {
        return Err(format!(
            "{} does not pin {KOTLIN_PLUGIN_COORD}",
            root_gradle.display()
        ));
    }

    let build_src_gradle = project.join("buildSrc/build.gradle.kts");
    let build_src_text = crate::read_text_lf(&build_src_gradle)
        .map_err(|e| format!("failed to read {}: {e}", build_src_gradle.display()))?;
    if !build_src_text.contains(AGP_COORD) {
        return Err(format!(
            "{} does not pin {AGP_COORD}",
            build_src_gradle.display()
        ));
    }

    let app_gradle = project.join("app/build.gradle.kts");
    let app_gradle_text = crate::read_text_lf(&app_gradle)
        .map_err(|e| format!("failed to read {}: {e}", app_gradle.display()))?;
    for expected in [
        format!("compileSdk = {ANDROID_API_LEVEL}"),
        format!("targetSdk = {ANDROID_API_LEVEL}"),
    ] {
        if !app_gradle_text.contains(&expected) {
            return Err(format!(
                "{} does not pin {expected}",
                app_gradle.display()
            ));
        }
    }

    println!("Verified generated Android Gradle, plugin, Kotlin, and SDK versions.");
    Ok(())
}

#[cfg(test)]
mod sdk_level_tests {
    use super::{check_android_toolchain, patch_android_sdk_levels, patch_gradle_wrapper_checksum};

    #[test]
    fn android_toolchain_check_accepts_pinned_versions_and_rejects_drift() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path();
        std::fs::create_dir_all(project.join("gradle/wrapper")).unwrap();
        std::fs::create_dir_all(project.join("buildSrc")).unwrap();
        std::fs::create_dir_all(project.join("app")).unwrap();
        let wrapper_path = project.join("gradle/wrapper/gradle-wrapper.properties");
        let root_gradle = project.join("build.gradle.kts");
        let build_src_gradle = project.join("buildSrc/build.gradle.kts");
        let app_gradle = project.join("app/build.gradle.kts");

        std::fs::write(
            &wrapper_path,
            format!(
                "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.9.2-bin.zip\ndistributionSha256Sum={}\n",
                super::GRADLE_DISTRIBUTION_SHA256
            ),
        )
        .unwrap();
        std::fs::write(
            &root_gradle,
            "classpath(\"com.android.tools.build:gradle:9.5.2\")\nclasspath(\"org.jetbrains.kotlin:kotlin-gradle-plugin:2.2.10\")\n",
        )
        .unwrap();
        std::fs::write(
            &build_src_gradle,
            "implementation(\"com.android.tools.build:gradle:9.5.2\")\n",
        )
        .unwrap();
        std::fs::write(
            &app_gradle,
            "android {\n    compileSdk = 36\n    defaultConfig { targetSdk = 36 }\n}\n",
        )
        .unwrap();

        check_android_toolchain(project).unwrap();

        std::fs::write(
            &app_gradle,
            "android {\n    compileSdk = 35\n    defaultConfig { targetSdk = 36 }\n}\n",
        )
        .unwrap();
        assert!(check_android_toolchain(project).is_err());
    }

    #[test]
    fn wrapper_checksum_is_pinned_and_rejects_drift() {
        let input = "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.9.2-bin.zip\n";
        let patched = patch_gradle_wrapper_checksum(input).unwrap();
        assert!(patched.contains(super::GRADLE_DISTRIBUTION_SHA256));
        assert_eq!(patch_gradle_wrapper_checksum(&patched).unwrap(), patched);
        assert!(patch_gradle_wrapper_checksum(&input.replace("9.9.2", "9.9.3")).is_err());
        assert!(patch_gradle_wrapper_checksum(&format!("{input}distributionSha256Sum=bad\n")).is_err());
        assert!(patch_gradle_wrapper_checksum(&format!("{patched}distributionSha256Sum=bad\n")).is_err());
    }

    #[test]
    fn generated_sdk_levels_are_pinned_idempotently_and_drift_is_rejected() {
        let upstream = "android {\n    compileSdk = 37\n    defaultConfig {\n        targetSdk = 37\n    }\n}\n";
        let patched = patch_android_sdk_levels(upstream).unwrap();
        assert!(patched.contains("compileSdk = 36"));
        assert!(patched.contains("targetSdk = 36"));
        assert_eq!(patch_android_sdk_levels(&patched).unwrap(), patched);
        assert!(patch_android_sdk_levels(&upstream.replace("37", "38")).is_err());
        assert!(patch_android_sdk_levels("compileSdk = 37\n").is_err());
    }
}
