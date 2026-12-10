//! Shared WebView frontend bundle orchestration and font/HTML policy (`ui-build`, `check-font-policy`).
//!
//! Replaces the retired `ui/scripts/build.mjs` Node script so deterministic
//! AKST (`UTC-9`) `SOURCE_DATE_EPOCH` stamping, OpenType `InterVariable.ttf`
//! verification, `theme.css` font-family enforcement, and single-file HTML
//! assembly all live in `sshboss-xtask` Rust, invoking `esbuild` solely as a
//! TypeScript bundler CLI.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use sha2::{Digest, Sha256};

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

const KEY_SESSION_TAG: &str = r#"<script src="key-session.js"></script>"#;
const API_ANCHOR: &str = "  async function api(url, options) {\n    options = options || {};";
const PAGE_SCRIPT_ANCHOR: &str = "  <script>\n  // Catalog data is generated";

const NATIVE_SHIM: &str = r#"  window.SSHBossTransport = window.SSHBossCore
    ? window.SSHBossCore.createTransport({ host: window })
    : null;

  // The local root switcher is a real component with behaviour (SAF picker,
  // root matching, empty-list handling), so it is not re-implemented in the
  // page. The page only borrows an instance and owns the DOM element.
  window.SSHBossCore.localRootSwitcher = function (options) {
    return new window.SSHBossCore.LocalRootSwitcher(options);
  };
  window.SSHBossCore.requestAndroidFolder = function () {
    return window.SSHBossCore.requestSafTree();
  };

  // The touch shell (bottom navigation, swipe, long-press selection and the
  // terminal extra-key row) is one component with real behaviour, so it lives
  // in the shared bundle as well. The page owns the elements and the actions;
  // every host - the desktop window and the Android app - mounts this same
  // object, which is why the narrow layout behaves the same in both.
  window.SSHBossCore.mountAppShell = function (options) {
    return new window.SSHBossCore.AppShell(options);
  };

  // A terminal window ("terminal-term-1") and the Android app show one
  // terminal and nothing else. Which one is inside the window's own label,
  // because the window was opened for exactly one terminal and a window that
  // guessed would be able to attach to a shell nobody asked it to show.
  //
  // The label comes from the shell's own window metadata rather than from a
  // guess about the URL: the page is the same document in every window, so the
  // window is the only thing that says which terminal this one is for.
  window.SSHBossCore.terminalWindowLabel = function () {
    try {
      const internals = window.__TAURI_INTERNALS__;
      const label = internals && internals.metadata && internals.metadata.currentWindow
        ? internals.metadata.currentWindow.label
        : null;
      return typeof label === 'string' && label ? label : null;
    } catch (error) {
      return null;
    }
  };
  window.SSHBossCore.terminalWindow = function (options) {
    return new window.SSHBossCore.TerminalWindow(options);
  };

  async function api(url, options) {
    options = options || {};"#;

/// Format a positive Unix epoch timestamp as the in-app Alaska Standard Time
/// (`UTC-9`, fixed year-round) stamp `VYYYY-MM-DD-HH-MM`.
pub fn build_stamp_from_epoch(seconds: i64) -> Result<String, String> {
    if seconds <= 0 {
        return Err(format!(
            "SOURCE_DATE_EPOCH must be a positive whole number of seconds, got: {seconds}"
        ));
    }
    let akst_secs = seconds - 9 * 3600;
    let days = akst_secs.div_euclid(86_400);
    let sec_of_day = akst_secs.rem_euclid(86_400);
    let hour = sec_of_day / 3600;
    let minute = (sec_of_day % 3600) / 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's proleptic Gregorian algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    Ok(format!("V{year:04}-{month:02}-{day:02}-{hour:02}-{minute:02}"))
}

pub fn resolve_build_stamp(configured: Option<&str>) -> Result<String, String> {
    let seconds = match configured {
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("system clock predates UNIX_EPOCH: {e}"))?
            .as_secs() as i64,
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

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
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
    let src_font_path = root.join("source/gui/web/InterVariable.ttf");
    let src_font = std::fs::read(&src_font_path)
        .map_err(|e| format!("failed to read {}: {e}", src_font_path.display()))?;
    let digest = sha256_hex(&src_font);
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

    let src_css_path = root.join("source/gui/web/theme.css");
    let src_css = crate::read_text_lf(&src_css_path)
        .map_err(|e| format!("failed to read {}: {e}", src_css_path.display()))?;
    verify_theme_css_policy(&src_css)?;

    if require_dist {
        let dist_font_path = root.join("ui/dist/InterVariable.ttf");
        let dist_font = std::fs::read(&dist_font_path)
            .map_err(|e| format!("failed to read {}: {e}", dist_font_path.display()))?;
        if src_font != dist_font {
            return Err(
                "ui/dist/InterVariable.ttf does not match source/gui/web/InterVariable.ttf"
                    .to_string(),
            );
        }
        let dist_css_path = root.join("ui/dist/theme.css");
        let dist_css = crate::read_text_lf(&dist_css_path)
            .map_err(|e| format!("failed to read {}: {e}", dist_css_path.display()))?;
        if src_css != dist_css {
            return Err("ui/dist/theme.css does not match source/gui/web/theme.css".to_string());
        }
    }
    Ok(())
}

fn contains_script_terminator(code: &str) -> bool {
    code.to_ascii_lowercase().contains("</script")
}

/// Inline `key-session.js`, `SSHBossBuildVersion`, `SSHBossCore`, `SSHBossEditor`,
/// and the native Tauri shim into `source/gui/web/index.html`.
pub fn assemble_dist_html(
    raw_html: &str,
    key_session_code: &str,
    build_stamp: &str,
    iife_code: &str,
    editor_iife_code: &str,
) -> Result<String, String> {
    let normalized = raw_html.replace("\r\n", "\n");
    if normalized.matches(KEY_SESSION_TAG).count() != 1 {
        return Err("Expected exactly one key-session.js script in the source page".to_string());
    }
    if contains_script_terminator(key_session_code) {
        return Err("key-session.js cannot contain an HTML script terminator".to_string());
    }
    if !normalized.contains(API_ANCHOR) {
        return Err("Expected api(url, options) entrypoint in source/gui/web/index.html".to_string());
    }
    if normalized.matches(PAGE_SCRIPT_ANCHOR).count() != 1 {
        return Err("Expected exactly one page script anchor".to_string());
    }

    let stamp_json = serde_json::to_string(build_stamp)
        .map_err(|e| format!("failed to encode build stamp: {e}"))?;
    let build_version_line = format!("window.SSHBossBuildVersion = {stamp_json};");

    let with_key = normalized.replacen(
        KEY_SESSION_TAG,
        &format!("<script>\n{key_session_code}\n</script>"),
        1,
    );
    let with_bundles = with_key.replacen(
        PAGE_SCRIPT_ANCHOR,
        &format!(
            "  <script>\n{build_version_line}\n{iife_code}\n{editor_iife_code}</script>\n<script>\n  // Catalog data is generated"
        ),
        1,
    );
    let dist_html = with_bundles.replacen(API_ANCHOR, NATIVE_SHIM, 1);
    Ok(dist_html)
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

pub fn run_ui_build(root: &Path) -> Result<(), String> {
    let configured_epoch = std::env::var("SOURCE_DATE_EPOCH").ok();
    let build_stamp = resolve_build_stamp(configured_epoch.as_deref())?;

    let ui_root = root.join("ui");
    let dist_dir = ui_root.join("dist");
    let legacy_web_dir = root.join("source/gui/web");

    if dist_dir.exists() {
        std::fs::remove_dir_all(&dist_dir)
            .map_err(|e| format!("failed to clean {}: {e}", dist_dir.display()))?;
    }
    std::fs::create_dir_all(&dist_dir)
        .map_err(|e| format!("failed to create {}: {e}", dist_dir.display()))?;

    let index_entry = ui_root.join("src/index.ts");
    let editor_entry = ui_root.join("src/editor.ts");
    let core_esm_out = dist_dir.join("sshboss-core.mjs");
    let core_iife_out = dist_dir.join("sshboss-core.iife.js");
    let editor_iife_out = dist_dir.join("sshboss-editor.iife.js");

    run_esbuild(
        &ui_root,
        &[
            index_entry.to_string_lossy().into_owned(),
            format!("--outfile={}", core_esm_out.display()),
            "--bundle".to_string(),
            "--format=esm".to_string(),
            "--platform=browser".to_string(),
            "--target=es2022".to_string(),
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
            "--platform=browser".to_string(),
            "--target=es2022".to_string(),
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
            "--target=es2022".to_string(),
            "--minify".to_string(),
        ],
    )?;

    for asset in ["theme.css", "icon.svg", "InterVariable.ttf"] {
        let src = legacy_web_dir.join(asset);
        let dst = dist_dir.join(asset);
        std::fs::copy(&src, &dst).map_err(|e| {
            format!("failed to copy {} -> {}: {e}", src.display(), dst.display())
        })?;
    }

    check_font_policy(root, true)?;

    let iife_code = std::fs::read_to_string(&core_iife_out)
        .map_err(|e| format!("failed to read {}: {e}", core_iife_out.display()))?;
    let editor_iife_code = std::fs::read_to_string(&editor_iife_out)
        .map_err(|e| format!("failed to read {}: {e}", editor_iife_out.display()))?;
    let raw_html = std::fs::read_to_string(legacy_web_dir.join("index.html"))
        .map_err(|e| format!("failed to read source/gui/web/index.html: {e}"))?;
    let key_session_code = std::fs::read_to_string(legacy_web_dir.join("key-session.js"))
        .map_err(|e| format!("failed to read source/gui/web/key-session.js: {e}"))?;

    let dist_html = assemble_dist_html(
        &raw_html,
        &key_session_code,
        &build_stamp,
        &iife_code,
        &editor_iife_code,
    )?;
    std::fs::write(dist_dir.join("index.html"), dist_html)
        .map_err(|e| format!("failed to write ui/dist/index.html: {e}"))?;

    println!(
        "Built ui/dist (sshboss-core.mjs, sshboss-core.iife.js, sshboss-editor.iife.js, index.html, theme.css, InterVariable.ttf). Version: {build_stamp}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_root;

    #[test]
    fn akst_build_stamp_matches_utc_minus_nine_and_rejects_bad_epochs() {
        // 1970-01-01T09:00:00Z == 1970-01-01T00:00 AKST
        assert_eq!(
            resolve_build_stamp(Some("32400")).unwrap(),
            "V1970-01-01-00-00"
        );
        // 1970-01-01T00:00:01Z == 1969-12-31T15:00 AKST
        assert_eq!(resolve_build_stamp(Some("1")).unwrap(), "V1969-12-31-15-00");
        // Leap day: 2024-03-01T05:30:00Z (1709271000) == 2024-02-29T20:30 AKST
        assert_eq!(
            resolve_build_stamp(Some("1709271000")).unwrap(),
            "V2024-02-29-20-30"
        );
        // 2026-11-15T18:45:00Z (1794768300) == 2026-11-15T09:45 AKST
        assert_eq!(
            resolve_build_stamp(Some("1794768300")).unwrap(),
            "V2026-11-15-09-45"
        );
        for bad in ["", "0", "-5", "17.5", "17x", "+100"] {
            assert!(
                resolve_build_stamp(Some(bad)).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
        assert!(resolve_build_stamp(None).unwrap().starts_with("V20"));
    }

    #[test]
    fn bundled_inter_variable_font_and_theme_css_satisfy_policy() {
        let root = repo_root();
        check_font_policy(&root, false).expect("source font and theme.css must satisfy policy");

        assert!(read_opentype_windows_names(&[0, 0, 0, 0]).is_err());
        let real_css = crate::read_text_lf(root.join("source/gui/web/theme.css")).unwrap();
        let polluted = format!("{real_css}\nbody {{ font-family: sans-serif; }}\n");
        assert!(verify_theme_css_policy(&polluted).is_err());
    }

    #[test]
    fn assemble_dist_html_inlines_key_session_verbatim_and_rejects_script_terminator() {
        let root = repo_root();
        let raw_html =
            std::fs::read_to_string(root.join("source/gui/web/index.html")).unwrap();
        let key_session =
            std::fs::read_to_string(root.join("source/gui/web/key-session.js")).unwrap();
        let assembled = assemble_dist_html(
            &raw_html,
            &key_session,
            "V2026-12-06-00-00",
            "window.SSHBossCore = {};",
            "window.SSHBossEditor = {};",
        )
        .expect("real source page must assemble");

        assert!(assembled.contains(&key_session));
        assert!(!assembled.contains(KEY_SESSION_TAG));
        assert_eq!(assembled.matches("window.SSHBossKeySession = {").count(), 1);
        assert!(assembled.contains("window.SSHBossBuildVersion = \"V2026-12-06-00-00\";"));
        assert!(assembled.contains("window.SSHBossCore.terminalWindowLabel = function ()"));

        assert!(assemble_dist_html(
            &raw_html,
            "const bad = '</ScRiPt>';",
            "V2026-12-06-00-00",
            "",
            "",
        )
        .is_err());
    }
}
