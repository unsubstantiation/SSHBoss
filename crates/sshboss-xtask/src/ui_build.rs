//! Shared WebView frontend bundle orchestration and font/HTML policy (`ui-build`, `check-font-policy`).
//!
//! AKST (`UTC-9`) `SOURCE_DATE_EPOCH` stamping, OpenType `InterVariable.ttf`
//! verification, `theme.css` font-family enforcement, and single-file HTML
//! assembly happen here; `esbuild` is used solely as a TypeScript bundler CLI.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;

pub const INTER_4_1_SHA256: &str =
    "4989b125924991b90d05b2d16e0e388c48f7d5bb8b30539bbf9c755278d0ccaf";

const FORBIDDEN_FALLBACK_FONTS: &[&str] = &[
    "Segoe UI",
    "Cascadia Code",
    "Consolas",
    "DejaVu Sans Mono",
    "SFMono-Regular",
    "Menlo",
    "BlinkMacSystemFont",
    "-apple-system",
    "system-ui",
    "ui-monospace",
    "sans-serif",
    "monospace",
];

const PAGE_SCRIPT_ANCHOR: &str = "  <script>\n  // Catalog data is generated";
const APP_SCRIPT_ANCHOR: &str = "  /* END GENERATED GUI CATALOGS */\n  </script>";

/// Format a positive Unix epoch timestamp as the in-app Alaska Standard Time
/// (`UTC-9`, fixed year-round) stamp `YY-MM-DD-HH`.
pub fn build_stamp_from_epoch(seconds: i64) -> Result<String, String> {
    if seconds <= 0 {
        return Err(format!(
            "SOURCE_DATE_EPOCH must be a positive whole number of seconds, got: {seconds}"
        ));
    }
    Ok(sshboss_types::date::build_stamp(seconds))
}

pub fn resolve_build_stamp(configured: Option<&str>) -> Result<String, String> {
    let seconds = match configured {
        None => sshboss_types::date::unix_now() as i64,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "SOURCE_DATE_EPOCH must be a positive whole number of seconds, got: {raw}"
                ));
            }
            let parsed = trimmed.parse::<i64>().map_err(|_| {
                format!("SOURCE_DATE_EPOCH must be a positive whole number of seconds, got: {raw}")
            })?;
            if parsed <= 0 {
                return Err(format!(
                    "SOURCE_DATE_EPOCH must be a positive whole number of seconds, got: {raw}"
                ));
            }
            parsed
        }
    };
    build_stamp_from_epoch(seconds)
}

fn read_u16_be(buf: &[u8], off: usize) -> Result<u16, String> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| format!("OpenType buffer truncated at offset {off}"))?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32, String> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| format!("OpenType buffer truncated at offset {off}"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Extract Windows (`platformId == 3`, UTF-16BE) OpenType `name` records by `nameId`.
pub fn read_opentype_windows_names(buf: &[u8]) -> Result<BTreeMap<u16, String>, String> {
    if buf.get(0..4) != Some(&[0x00, 0x01, 0x00, 0x00]) {
        return Err("expected TrueType sfnt magic 00010000".to_string());
    }
    let num_tables = usize::from(read_u16_be(buf, 4)?);
    let mut name_offset: Option<usize> = None;
    for i in 0..num_tables {
        let off = 12 + i * 16;
        let tag = buf
            .get(off..off + 4)
            .ok_or_else(|| "OpenType table directory truncated".to_string())?;
        if tag == b"name" {
            name_offset = Some(read_u32_be(buf, off + 8)? as usize);
            break;
        }
    }
    let name_offset = name_offset.ok_or_else(|| "OpenType name table missing".to_string())?;
    let count = usize::from(read_u16_be(buf, name_offset + 2)?);
    let str_base = name_offset + usize::from(read_u16_be(buf, name_offset + 4)?);
    let mut names = BTreeMap::new();
    for i in 0..count {
        let rec = name_offset + 6 + i * 12;
        let platform_id = read_u16_be(buf, rec)?;
        let name_id = read_u16_be(buf, rec + 6)?;
        let len = usize::from(read_u16_be(buf, rec + 8)?);
        let off = usize::from(read_u16_be(buf, rec + 10)?);
        if platform_id == 3 && !names.contains_key(&name_id) {
            let raw = buf
                .get(str_base + off..str_base + off + len)
                .ok_or_else(|| format!("OpenType name string {name_id} out of bounds"))?;
            let mut units = Vec::with_capacity(raw.len() / 2);
            let mut j = 0usize;
            while j + 1 < raw.len() {
                units.push(u16::from_be_bytes([raw[j], raw[j + 1]]));
                j += 2;
            }
            names.insert(name_id, String::from_utf16_lossy(&units));
        }
    }
    Ok(names)
}

pub fn verify_theme_css_policy(css: &str) -> Result<(), String> {
    let face_re = Regex::new(
        r#"(?s)@font-face\s*\{[^}]*font-family:\s*"InterVariable"[^}]*src:\s*url\("\./InterVariable\.ttf"\)\s*format\("truetype"\)"#,
    )
    .expect("valid font-face regex");
    if !face_re.is_match(css) {
        return Err("theme.css missing @font-face rule for ./InterVariable.ttf".to_string());
    }
    let family_re = Regex::new(r#"--font-family:\s*"InterVariable"\s*;"#).unwrap();
    if !family_re.is_match(css) {
        return Err("theme.css missing --font-family: \"InterVariable\";".to_string());
    }
    let mono_re = Regex::new(r#"--font-mono:\s*"InterVariable"\s*;"#).unwrap();
    if !mono_re.is_match(css) {
        return Err("theme.css missing --font-mono: \"InterVariable\";".to_string());
    }
    let code_re =
        Regex::new(r"code,\s*pre,\s*kbd,\s*samp\s*\{\s*font-family:\s*var\(--font-family\)\s*;\s*\}")
            .unwrap();
    if !code_re.is_match(css) {
        return Err(
            "theme.css missing code, pre, kbd, samp { font-family: var(--font-family); }".to_string(),
        );
    }
    for forbidden in FORBIDDEN_FALLBACK_FONTS {
        if css.contains(forbidden) {
            return Err(format!("theme.css must not reference fallback font {forbidden}"));
        }
    }
    Ok(())
}

/// Verify bundled `InterVariable.ttf` 4.1 digest + OpenType metadata and `theme.css` font policy.
pub fn check_font_policy(root: &Path, require_dist: bool) -> Result<(), String> {
    let src_font_path = root.join("ui/web/InterVariable.ttf");
    let src_font = std::fs::read(&src_font_path)
        .map_err(|e| format!("failed to read {}: {e}", src_font_path.display()))?;
    let digest = sshboss_crypto::digests::sha256_hex(&src_font);
    if digest != INTER_4_1_SHA256 {
        return Err(format!(
            "InterVariable.ttf SHA-256 mismatch: expected {INTER_4_1_SHA256}, got {digest}"
        ));
    }
    let names = read_opentype_windows_names(&src_font)?;
    if names.get(&6).map(String::as_str) != Some("InterVariable") {
        return Err(format!(
            "expected OpenType PostScript name 'InterVariable', got {:?}",
            names.get(&6)
        ));
    }
    let version = names.get(&5).map(String::as_str).unwrap_or("");
    if !version.starts_with("Version 4.001") {
        return Err(format!(
            "expected OpenType version starting with 'Version 4.001', got {version:?}"
        ));
    }

    let src_css_path = root.join("ui/web/theme.css");
    let src_css = crate::read_text_lf(&src_css_path)
        .map_err(|e| format!("failed to read {}: {e}", src_css_path.display()))?;
    verify_theme_css_policy(&src_css)?;

    if require_dist {
        let dist_font_path = root.join("ui/dist/InterVariable.ttf");
        let dist_font = std::fs::read(&dist_font_path)
            .map_err(|e| format!("failed to read {}: {e}", dist_font_path.display()))?;
        if src_font != dist_font {
            return Err("ui/dist/InterVariable.ttf does not match ui/web/InterVariable.ttf".to_string());
        }
        let dist_css_path = root.join("ui/dist/theme.css");
        let dist_css = crate::read_text_lf(&dist_css_path)
            .map_err(|e| format!("failed to read {}: {e}", dist_css_path.display()))?;
        if src_css != dist_css {
            return Err("ui/dist/theme.css does not match ui/web/theme.css".to_string());
        }
    }
    Ok(())
}

/// The assembled distribution page plus the two generated scripts it loads.
pub struct AssembledDistPage {
    pub page: String,
    /// globalThis compat shim and build-version stamp; must run first.
    pub boot_js: String,
    /// `const GUI_CATALOGS = {...};` extracted from the localized page.
    pub catalogs_js: String,
}

/// Externalize the page scripts.
///
/// The packaged content security policy allows no inline script, so the
/// bundles esbuild already wrote to `ui/dist` are referenced with `src`
/// tags instead of being inlined into the page, and the generated catalogs
/// move to their own file. Load order is unchanged: boot shim, core,
/// editor, catalogs, app.
pub fn assemble_dist_html(raw_html: &str, build_stamp: &str) -> Result<AssembledDistPage, String> {
    let normalized = raw_html.replace("\r\n", "\n");
    if normalized.matches(PAGE_SCRIPT_ANCHOR).count() != 1 {
        return Err("Expected exactly one page script anchor".to_string());
    }
    if normalized.matches(APP_SCRIPT_ANCHOR).count() != 1 {
        return Err("Expected exactly one app script anchor".to_string());
    }
    let start = normalized.find(PAGE_SCRIPT_ANCHOR).unwrap();
    let end = normalized.find(APP_SCRIPT_ANCHOR).unwrap() + APP_SCRIPT_ANCHOR.len();
    if end <= start {
        return Err("Page script anchors are out of order".to_string());
    }
    let catalogs_js = extract_gui_catalogs(&normalized[start..end])?;
    let stamp_json = serde_json::to_string(build_stamp)
        .map_err(|e| format!("failed to encode build stamp: {e}"))?;
    let build_version_line = format!("window.SSHBossBuildVersion = {stamp_json};");
    // Chromium 69 (Android API 26's WebView) predates the globalThis binding.
    // esbuild lowers syntax, not built-in globals, so provide it before any
    // bundled module evaluates default parameters that reference globalThis.
    let global_this_compat = r#"if (typeof globalThis === "undefined") Object.defineProperty(window, "globalThis", { value: window, writable: true, configurable: true });"#;
    let boot_js = format!("{global_this_compat}\n{build_version_line}\n");
    let page = format!(
        "{before}  <script src=\"/sshboss-boot.js\"></script>\n  <script src=\"/sshboss-core.iife.js\"></script>\n  <script src=\"/sshboss-editor.iife.js\"></script>\n  <script src=\"/catalogs.js\"></script>\n  <script src=\"/sshboss-app.iife.js\"></script>{after}",
        before = &normalized[..start],
        after = &normalized[end..],
    );
    Ok(AssembledDistPage { page, boot_js, catalogs_js })
}

/// The catalog assignment between the generated markers, as a standalone
/// script. `gui_page` html-escapes the JSON, which is equally valid JS.
fn extract_gui_catalogs(block: &str) -> Result<String, String> {
    let (_, rest) = block
        .split_once(crate::translations::BEGIN_GUI)
        .ok_or_else(|| "GUI catalog begin marker is missing".to_string())?;
    let (catalogs, _) = rest
        .split_once(crate::translations::END_GUI)
        .ok_or_else(|| "GUI catalog end marker is missing".to_string())?;
    let catalogs = catalogs.trim();
    if !catalogs.starts_with("const GUI_CATALOGS = ") {
        return Err("GUI catalog block does not hold the catalog assignment".to_string());
    }
    Ok(format!("{catalogs}\n"))
}

/// Resolve the pinned Tauri CLI script inside `ui/node_modules` and the
/// `crates/sshboss-tauri` crate directory so callers do not need a duplicate
/// `crates/sshboss-tauri/package.json` manifest.
pub fn resolve_tauri_cli_paths(root: &Path) -> Result<(PathBuf, PathBuf), String> {
    let tauri_js = root.join("ui/node_modules/@tauri-apps/cli/tauri.js");
    if !tauri_js.is_file() {
        return Err(format!(
            "Tauri CLI not found at {} (run `npm --prefix ui ci` first)",
            tauri_js.display()
        ));
    }
    let tauri_dir = root.join("crates/sshboss-tauri");
    if !tauri_dir.is_dir() {
        return Err(format!(
            "Tauri crate directory not found at {}",
            tauri_dir.display()
        ));
    }
    Ok((tauri_js, tauri_dir))
}

pub fn run_tauri_cli(root: &Path, args: &[String]) -> Result<(), String> {
    let (tauri_js, tauri_dir) = resolve_tauri_cli_paths(root)?;
    if args.first().map(String::as_str) == Some("android")
        && args.get(1).map(String::as_str) == Some("build")
    {
        install_android_launcher_icons(root)?;
    }
    let status = Command::new("node")
        .arg(&tauri_js)
        .args(args)
        .current_dir(&tauri_dir)
        .status()
        .map_err(|e| format!("failed to launch node for {}: {e}", tauri_js.display()))?;
    if !status.success() {
        return Err(format!("tauri CLI exited with {status}"));
    }
    if args.first().map(String::as_str) == Some("android")
        && args.get(1).map(String::as_str) == Some("init")
    {
        crate::android_project::patch_android_build_task(root)?;
        install_android_launcher_icons(root)?;
    }
    Ok(())
}

// Tauri regenerates the Android project on init. Restore our checked-in launcher
// resources after init and before each build so stale generated projects cannot
// replace the app icon.
fn install_android_launcher_icons(root: &Path) -> Result<(), String> {
    let source = root.join("crates/sshboss-tauri/icons/android");
    let android_main = root.join("crates/sshboss-tauri/gen/android/app/src/main");
    if !android_main.join("AndroidManifest.xml").is_file() {
        return Err("Android project is missing; run cargo xtask tauri android init first".to_string());
    }
    let destination = android_main.join("res");
    let mut files = vec![
        ("mipmap-anydpi-v26", "ic_launcher.xml"),
        ("values", "ic_launcher_background.xml"),
    ];
    for density in ["mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"] {
        let folder = match density {
            "mdpi" => "mipmap-mdpi",
            "hdpi" => "mipmap-hdpi",
            "xhdpi" => "mipmap-xhdpi",
            "xxhdpi" => "mipmap-xxhdpi",
            _ => "mipmap-xxxhdpi",
        };
        for name in ["ic_launcher.png", "ic_launcher_round.png", "ic_launcher_foreground.png"] {
            files.push((folder, name));
        }
    }
    for (folder, name) in files {
        let dir = destination.join(folder);
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
        let from = source.join(folder).join(name);
        let to = dir.join(name);
        std::fs::copy(&from, &to)
            .map_err(|e| format!("failed to copy {} to {}: {e}", from.display(), to.display()))?;
    }
    Ok(())
}

fn run_esbuild(ui_root: &Path, args: &[String]) -> Result<(), String> {
    let cli = ui_root.join("node_modules/esbuild/bin/esbuild");
    if !cli.is_file() {
        return Err(format!(
            "esbuild CLI not found at {} (run `npm --prefix ui ci` first)",
            cli.display()
        ));
    }
    let head = std::fs::read(&cli)
        .map_err(|e| format!("failed to inspect {}: {e}", cli.display()))?;
    let is_node_script = head.starts_with(b"#!");
    let output = if is_node_script {
        Command::new("node")
            .arg(&cli)
            .args(args)
            .current_dir(ui_root)
            .output()
            .map_err(|e| format!("failed to launch node for esbuild: {e}"))?
    } else {
        Command::new(&cli)
            .args(args)
            .current_dir(ui_root)
            .output()
            .map_err(|e| format!("failed to launch esbuild binary {}: {e}", cli.display()))?
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "esbuild exited with {}: {}{}",
            output.status, stdout, stderr
        ));
    }
    Ok(())
}

// Android API 26's bundled WebView is Chromium 69; lower all three browser
// bundles to its syntax level. TypeScript's `target` remains modern for type
// checking only (`noEmit`), and esbuild handles syntax lowering (not API polyfills).
const UI_JS_TARGET: &str = "chrome69";

pub fn run_ui_build(root: &Path) -> Result<(), String> {
    let configured_epoch = std::env::var("SOURCE_DATE_EPOCH").ok();
    let build_stamp = resolve_build_stamp(configured_epoch.as_deref())?;

    let ui_root = root.join("ui");
    let dist_dir = ui_root.join("dist");
    let web_dir = ui_root.join("web");

    if dist_dir.exists() {
        std::fs::remove_dir_all(&dist_dir)
            .map_err(|e| format!("failed to clean {}: {e}", dist_dir.display()))?;
    }
    std::fs::create_dir_all(&dist_dir)
        .map_err(|e| format!("failed to create {}: {e}", dist_dir.display()))?;

    let index_entry = ui_root.join("src/index.ts");
    let editor_entry = ui_root.join("src/editor.ts");
    let app_entry = ui_root.join("src/app.ts");
    let core_esm_out = dist_dir.join("sshboss-core.mjs");
    let core_iife_out = dist_dir.join("sshboss-core.iife.js");
    let editor_iife_out = dist_dir.join("sshboss-editor.iife.js");
    let app_iife_out = dist_dir.join("sshboss-app.iife.js");

    run_esbuild(
        &ui_root,
        &[
            index_entry.to_string_lossy().into_owned(),
            format!("--outfile={}", core_esm_out.display()),
            "--bundle".to_string(),
            "--format=esm".to_string(),
            "--platform=browser".to_string(),
            format!("--target={UI_JS_TARGET}"),
        ],
    )?;

    run_esbuild(
        &ui_root,
        &[
            index_entry.to_string_lossy().into_owned(),
            format!("--outfile={}", core_iife_out.display()),
            "--bundle".to_string(),
            "--format=iife".to_string(),
            "--global-name=SSHBossCore".to_string(),
            "--footer:js=if(typeof window!==\"undefined\")SSHBossCore=SSHBossCore.installWindowGlobals(window,SSHBossCore);".to_string(),
            "--platform=browser".to_string(),
            format!("--target={UI_JS_TARGET}"),
        ],
    )?;

    run_esbuild(
        &ui_root,
        &[
            editor_entry.to_string_lossy().into_owned(),
            format!("--outfile={}", editor_iife_out.display()),
            "--bundle".to_string(),
            "--format=iife".to_string(),
            "--global-name=SSHBossEditor".to_string(),
            "--platform=browser".to_string(),
            format!("--target={UI_JS_TARGET}"),
            "--minify".to_string(),
        ],
    )?;

    run_esbuild(
        &ui_root,
        &[
            app_entry.to_string_lossy().into_owned(),
            format!("--outfile={}", app_iife_out.display()),
            "--bundle".to_string(),
            "--format=iife".to_string(),
            "--global-name=SSHBossApp".to_string(),
            "--platform=browser".to_string(),
            format!("--target={UI_JS_TARGET}"),
        ],
    )?;

    for asset in ["theme.css", "icon.svg", "favicon.png", "InterVariable.ttf"] {
        let src = web_dir.join(asset);
        let dst = dist_dir.join(asset);
        std::fs::copy(&src, &dst).map_err(|e| {
            format!("failed to copy {} -> {}: {e}", src.display(), dst.display())
        })?;
    }

    check_font_policy(root, true)?;

    let raw_html = std::fs::read_to_string(web_dir.join("index.html"))
        .map_err(|e| format!("failed to read ui/web/index.html: {e}"))?;
    let gui_catalogs = crate::translations::load_gui_catalogs(root)?;
    let localized_html = crate::translations::gui_page(&gui_catalogs, &raw_html)?;

    // The bundles above stay as files; assembly only rewires the page to
    // load them (plus the generated boot shim and catalogs) via `src`, so
    // the packaged page needs no inline script.
    let assembled = assemble_dist_html(&localized_html, &build_stamp)?;
    std::fs::write(dist_dir.join("index.html"), &assembled.page)
        .map_err(|e| format!("failed to write ui/dist/index.html: {e}"))?;
    std::fs::write(dist_dir.join("sshboss-boot.js"), &assembled.boot_js)
        .map_err(|e| format!("failed to write ui/dist/sshboss-boot.js: {e}"))?;
    std::fs::write(dist_dir.join("catalogs.js"), &assembled.catalogs_js)
        .map_err(|e| format!("failed to write ui/dist/catalogs.js: {e}"))?;

    println!(
        "Built ui/dist (sshboss-core.mjs, sshboss-core.iife.js, sshboss-editor.iife.js, sshboss-app.iife.js, sshboss-boot.js, catalogs.js, index.html, theme.css, icon.svg, favicon.png, InterVariable.ttf). Version: {build_stamp}"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_root;

    #[test]
    fn android_launcher_resources_are_restored_after_init() {
        let tmp = tempfile::tempdir().unwrap();
        let source = repo_root().join("crates/sshboss-tauri/icons/android");
        let fixture = tmp.path().join("crates/sshboss-tauri/icons/android");
        for folder in ["mipmap-anydpi-v26", "values", "mipmap-mdpi", "mipmap-hdpi",
            "mipmap-xhdpi", "mipmap-xxhdpi", "mipmap-xxxhdpi"] {
            std::fs::create_dir_all(fixture.join(folder)).unwrap();
            for entry in std::fs::read_dir(source.join(folder)).unwrap() {
                let entry = entry.unwrap();
                std::fs::copy(entry.path(), fixture.join(folder).join(entry.file_name())).unwrap();
            }
        }
        let android_main = tmp.path().join("crates/sshboss-tauri/gen/android/app/src/main");
        std::fs::create_dir_all(&android_main).unwrap();
        std::fs::write(android_main.join("AndroidManifest.xml"), "<manifest/>").unwrap();
        install_android_launcher_icons(tmp.path()).unwrap();
        let dest = tmp.path().join("crates/sshboss-tauri/gen/android/app/src/main/res");
        for folder in ["mipmap-anydpi-v26", "values", "mipmap-mdpi", "mipmap-hdpi",
            "mipmap-xhdpi", "mipmap-xxhdpi", "mipmap-xxxhdpi"] {
            for entry in std::fs::read_dir(source.join(folder)).unwrap() {
                let entry = entry.unwrap();
                assert_eq!(std::fs::read(entry.path()).unwrap(),
                    std::fs::read(dest.join(folder).join(entry.file_name())).unwrap());
            }
        }
        std::fs::remove_file(fixture.join("mipmap-mdpi/ic_launcher.png")).unwrap();
        assert!(install_android_launcher_icons(tmp.path()).is_err());
    }

    #[test]
    fn akst_build_stamp_matches_utc_minus_nine_and_rejects_bad_epochs() {
        // 1970-01-01T09:00:00Z == 1970-01-01T00:00 AKST
        assert_eq!(
            resolve_build_stamp(Some("32400")).unwrap(),
            "70-01-01-00"
        );
        // 1970-01-01T00:00:01Z == 1969-12-31T15:00 AKST
        assert_eq!(resolve_build_stamp(Some("1")).unwrap(), "69-12-31-15");
        // Leap day: 2024-03-01T05:30:00Z (1709271000) == 2024-02-29T20:30 AKST
        assert_eq!(
            resolve_build_stamp(Some("1709271000")).unwrap(),
            "24-02-29-20"
        );
        // 2026-11-15T18:45:00Z (1794768300) == 2026-11-15T09:45 AKST
        assert_eq!(
            resolve_build_stamp(Some("1794768300")).unwrap(),
            "26-11-15-09"
        );
        for bad in ["", "0", "-5", "17.5", "17x", "+100"] {
            assert!(
                resolve_build_stamp(Some(bad)).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
        assert_eq!(resolve_build_stamp(Some("1794765600")).unwrap(), resolve_build_stamp(Some("1794769199")).unwrap());
        assert_ne!(resolve_build_stamp(Some("1794769199")).unwrap(), resolve_build_stamp(Some("1794769200")).unwrap());
        assert_eq!(resolve_build_stamp(None).unwrap().len(), 11);
    }

    #[test]
    fn javascript_target_supports_the_minimum_android_webview() {
        let config = std::fs::read_to_string(repo_root().join("ui/tsconfig.json")).unwrap();
        let config: serde_json::Value = serde_json::from_str(&config).unwrap();
        let options = &config["compilerOptions"];
        assert_eq!(UI_JS_TARGET, "chrome69");
        // TypeScript runs with noEmit; its modern target/lib govern source
        // checking, while esbuild lowers emitted browser code to Chrome 69.
        assert_eq!(options["target"].as_str(), Some("ES2025"));
        assert!(options["lib"].as_array().unwrap().iter().any(|lib| {
            lib.as_str().is_some_and(|name| name.eq_ignore_ascii_case("ES2025"))
        }));
    }

    #[test]
    fn bundled_inter_variable_font_and_theme_css_satisfy_policy() {
        let root = repo_root();
        check_font_policy(&root, false).expect("source font and theme.css must satisfy policy");

        assert!(read_opentype_windows_names(&[0, 0, 0, 0]).is_err());
        let real_css = crate::read_text_lf(root.join("ui/web/theme.css")).unwrap();
        let polluted = format!("{real_css}\nbody {{ font-family: sans-serif; }}\n");
        assert!(verify_theme_css_policy(&polluted).is_err());
    }

    #[test]
    fn assemble_dist_html_externalizes_bundles_catalogs_and_boot() {
        let root = repo_root();
        let raw_html = std::fs::read_to_string(root.join("ui/web/index.html")).unwrap();
        assert!(!root.join("ui/web/key-session.js").exists());
        assert!(!raw_html.contains("key-session.js"));
        let gui_catalogs = crate::translations::load_gui_catalogs(&root).unwrap();
        let localized_html = crate::translations::gui_page(&gui_catalogs, &raw_html).unwrap();
        let assembled = assemble_dist_html(&localized_html, "26-12-06-00")
            .expect("real source page must assemble");

        // No inline script may survive into the shipped page: the packaged
        // CSP allows none, so bundles and catalogs load as files.
        assert_eq!(assembled.page.matches("<script").count(), 5);
        assert!(!assembled.page.contains("<script>\n"));
        assert!(!assembled.page.contains("const GUI_CATALOGS"));
        assert!(!assembled.page.contains("SSHBossBuildVersion"));
        let scripts = [
            "/sshboss-boot.js",
            "/sshboss-core.iife.js",
            "/sshboss-editor.iife.js",
            "/catalogs.js",
            "/sshboss-app.iife.js",
        ];
        let mut previous = 0;
        for script in scripts {
            let at = assembled.page.find(script).unwrap();
            assert!(at > previous, "{script} must load in bundle order");
            previous = at;
        }

        // The boot shim keeps its internal order: the globalThis compat
        // first, because bundled modules evaluate default parameters that
        // reference globalThis at load time.
        let compat = assembled
            .boot_js
            .find("Object.defineProperty(window, \"globalThis\"")
            .unwrap();
        let stamp = assembled
            .boot_js
            .find("window.SSHBossBuildVersion = \"26-12-06-00\";")
            .unwrap();
        assert!(compat < stamp);

        assert!(assembled.catalogs_js.starts_with("const GUI_CATALOGS = "));
        assert!(assembled.catalogs_js.contains("\"Site Manager\""));
    }

    #[test]
    fn tauri_cli_resolves_single_ui_node_modules_and_retires_duplicate_package_json() {
        let root = repo_root();
        assert!(root.join("ui/package.json").is_file());
        assert!(
            !root.join("crates/sshboss-tauri/package.json").exists(),
            "crates/sshboss-tauri/package.json must stay retired; use `cargo xtask tauri`"
        );

        let tmp = tempfile::tempdir().unwrap();
        assert!(resolve_tauri_cli_paths(tmp.path()).is_err());
        let tauri_js = tmp.path().join("ui/node_modules/@tauri-apps/cli/tauri.js");
        let tauri_dir = tmp.path().join("crates/sshboss-tauri");
        std::fs::create_dir_all(tauri_js.parent().unwrap()).unwrap();
        std::fs::write(&tauri_js, "// stub\n").unwrap();
        assert!(resolve_tauri_cli_paths(tmp.path()).is_err());
        std::fs::create_dir_all(&tauri_dir).unwrap();
        let (resolved_js, resolved_dir) = resolve_tauri_cli_paths(tmp.path()).unwrap();
        assert_eq!(resolved_js, tauri_js);
        assert_eq!(resolved_dir, tauri_dir);
    }
}
