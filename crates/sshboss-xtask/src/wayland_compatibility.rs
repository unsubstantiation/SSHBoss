//! Check that SSHBoss works on a Wayland desktop, not only under X11 (`check-wayland-compatibility`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use regex::Regex;

use crate::repo_hygiene::{rel_posix, walk_all_files, Finding};

const SCAN_ROOTS: &[&str] = &[
    "source/linux",
    "ui",
    "crates/sshboss-platform",
    "automation",
    "debian",
    "docs",
    "tools",
    ".github",
];
const SCAN_FILES: &[&str] = &["readme.md"];
const FIXTURE_DIRECTORIES: &[&str] = &["tests", "fixtures"];
const TEXT_SUFFIXES: &[&str] = &[
    "c", "h", "cpp", "rs", "py", "psm1", "md", "txt", "json", "yml", "yaml", "mk", "in", "desktop",
    "rules", "1",
];
const EXTRA_TEXT_FILES: &[&str] = &["rules", "sshboss-gui", "sshboss.desktop"];
pub const SESSION_VARIABLES: &[&str] = &["DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"];
pub const DEFAULT_WAYLAND_SOCKET: &str = "wayland-0";
pub const DESKTOP_ENTRY: &str = "debian/sshboss.desktop";
pub const SESSION_DETECTORS: &[&str] = &[
    "crates/sshboss-platform/src/linux.rs",
    "crates/sshboss-platform/src/terminal.rs",
];
pub const DISPLAY_WINDOW: usize = 400;
const TERMINAL_OPTION: &str = "SSHBOSS_TERMINAL";

pub fn scanned_files(root: &Path) -> Vec<PathBuf> {
    let mut files = BTreeSet::new();
    for name in SCAN_FILES {
        let p = root.join(name);
        if p.is_file() {
            files.insert(p);
        }
    }
    for name in SCAN_ROOTS {
        let base = root.join(name);
        if !base.is_dir() {
            continue;
        }
        for path in walk_all_files(&base, root) {
            let ext_match = path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| TEXT_SUFFIXES.contains(&ext));
            let name_match = path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| EXTRA_TEXT_FILES.contains(&n));
            if ext_match || name_match {
                files.insert(path);
            }
        }
    }
    files.into_iter().collect()
}

pub fn is_fixture(path: &Path, root: &Path) -> bool {
    crate::smoke_support::relative_path_has_component(path, root, FIXTURE_DIRECTORIES)
}

pub fn rule_scope(scope: &str, path: &Path, root: &Path) -> bool {
    let relative = rel_posix(path, root);
    match scope {
        "code" => {
            relative.starts_with("source/")
                || relative.starts_with("crates/sshboss-platform/")
                || relative.starts_with("automation/")
        }
        "packaging" => relative.starts_with("debian/") || relative.starts_with(".github/"),
        "docs" => relative.starts_with("docs/") || relative == "readme.md",
        _ => false,
    }
}

fn blank_preserving_newlines(text: &str, re: &Regex) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for m in re.find_iter(text) {
        out.push_str(&text[last..m.start()]);
        let newlines = m.as_str().bytes().filter(|&b| b == b'\n').count();
        for _ in 0..newlines {
            out.push('\n');
        }
        last = m.end();
    }
    out.push_str(&text[last..]);
    out
}

pub fn strip_comments(path: &Path, text: &str) -> String {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(ext, "c" | "h" | "cpp" | "rs") {
        static LINE_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        static BLOCK_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let line_re = LINE_RE.get_or_init(|| Regex::new(r"//[^\n]*").unwrap());
        let block_re = BLOCK_RE.get_or_init(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());
        let no_line = line_re.replace_all(text, "");
        return blank_preserving_newlines(&no_line, &block_re);
    }
    if matches!(ext, "py" | "psm1") {
        static HASH_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        static DOC_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let hash_re = HASH_RE.get_or_init(|| Regex::new(r"(?m)^[ \t]*#[^\n]*$").unwrap());
        let doc_re = DOC_RE.get_or_init(|| Regex::new(r#"(?s)""".*?""""#).unwrap());
        let no_hash = hash_re.replace_all(text, "");
        return blank_preserving_newlines(&no_hash, &doc_re);
    }
    if matches!(ext, "desktop" | "sh")
        || matches!(fname, "sshboss-gui" | "rules" | "Makefile" | "CMakeLists.txt")
    {
        static HASH_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let hash_re = HASH_RE.get_or_init(|| Regex::new(r"(?m)^[ \t]*#[^\n]*$").unwrap());
        return hash_re.replace_all(text, "").into_owned();
    }
    text.to_string()
}

pub fn find_constructs(path: &Path, text: &str, root: &Path) -> Vec<Finding> {
    if !rule_scope("code", path, root) || is_fixture(path, root) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let simple_rules: &[(&str, &str, &str)] = &[
        (
            "x11-only-tool",
            r#"(?m)["'](?:/usr/bin/)?(?:xclip|xsel|xdotool|wmctrl|xrandr|xwininfo|xlsclients|xprop|xset|setxkbmap|xinput|scrot)\s*["']|\b(?:xclip|xsel|xdotool|wmctrl|xrandr|scrot)\s+-[a-z]"#,
            "a tool only an X server answers; under Wayland this needs the compositor's own protocol or the desktop portal",
        ),
        (
            "wayland-only-tool",
            r#"(?m)["'](?:/usr/bin/)?(?:grim|slurp|wlr-randr|swaymsg|ydotool|wf-recorder)[\s"']"#,
            "a tool only a wlroots-based compositor answers; SSHBoss runs on any desktop, so this needs a fallback or the desktop portal",
        ),
        (
            "terminal-backend-missing",
            r#"(?m)\{\s*"[a-z0-9._-]+"\s*,\s*\{[^{}]*\}\s*\}"#,
            "a terminal candidate with no display server named: the table is how this client knows not to start a Wayland-only terminal under X11",
        ),
        (
            "terminal-backend-missing",
            r#"(?m)\(\s*"[a-z0-9._-]+"\s*,\s*&\[[^\]]*\]\s*\)"#,
            "a terminal candidate with no display server named: the table is how this client knows not to start a Wayland-only terminal under X11",
        ),
    ];

    for &(name, pat, desc) in simple_rules {
        let re = Regex::new(pat).unwrap();
        for m in re.find_iter(text) {
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            let collapsed = m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
            findings.push((
                path.to_path_buf(),
                line,
                name.to_string(),
                desc.to_string(),
                collapsed,
            ));
        }
    }

    let unknown_desc = "a terminal candidate whose display server is none of '', 'wayland' or 'x11', so no session can be matched against it";
    let cpp_unknown =
        Regex::new(r#"(?m)\{\s*"[a-z0-9._-]+"\s*,\s*\{[^{}]*\}\s*,\s*"([a-z0-9_-]+)"\s*\}"#)
            .unwrap();
    let rust_unknown =
        Regex::new(r#"(?m)\(\s*"[a-z0-9._-]+"\s*,\s*&\[[^\]]*\]\s*,\s*"([a-z0-9_-]+)"\s*\)"#)
            .unwrap();
    for re in [&cpp_unknown, &rust_unknown] {
        for caps in re.captures_iter(text) {
            let backend = &caps[1];
            if backend == "wayland" || backend == "x11" {
                continue;
            }
            let m = caps.get(0).unwrap();
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            let collapsed = m.as_str().split_whitespace().collect::<Vec<_>>().join(" ");
            findings.push((
                path.to_path_buf(),
                line,
                "terminal-backend-unknown".to_string(),
                unknown_desc.to_string(),
                collapsed,
            ));
        }
    }
    findings
}

fn char_window_around_byte(text: &str, byte_pos: usize, radius_chars: usize) -> String {
    let before: Vec<char> = text[..byte_pos].chars().collect();
    let after: Vec<char> = text[byte_pos..].chars().take(radius_chars).collect();
    let start = before.len().saturating_sub(radius_chars);
    before[start..].iter().chain(after.iter()).collect()
}

pub fn check_display_reads(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let display_re = Regex::new(r#"["']DISPLAY["']|\$DISPLAY"#).unwrap();
    for path in scanned_files(root) {
        let relative = rel_posix(&path, root);
        if !(relative.starts_with("source/")
            || relative.starts_with("crates/sshboss-platform/")
            || relative.starts_with("automation/"))
        {
            continue;
        }
        if is_fixture(&path, root) {
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(ext, "c" | "cpp" | "h" | "rs" | "py" | "psm1") {
            continue;
        }
        let Ok(raw) = crate::read_text_lf(&path) else {
            continue;
        };
        let text = strip_comments(&path, &raw);
        for m in display_re.find_iter(&text) {
            let window = char_window_around_byte(&text, m.start(), DISPLAY_WINDOW);
            if window.contains("WAYLAND_DISPLAY") {
                continue;
            }
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push((
                path.clone(),
                line,
                "display-server-detection".to_string(),
                "the display server is decided from $DISPLAY alone: a Wayland session exports WAYLAND_DISPLAY and may export no DISPLAY at all".to_string(),
                "DISPLAY".to_string(),
            ));
        }
    }
    findings
}

pub fn check_detectors_agree(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut texts: Vec<(&str, String)> = Vec::new();
    for &relative in SESSION_DETECTORS {
        let path = root.join(relative);
        if !path.is_file() {
            findings.push((
                path,
                0,
                "session-detection-parity".to_string(),
                "the display-session detection is missing".to_string(),
                relative.to_string(),
            ));
            continue;
        }
        if let Ok(raw) = crate::read_text_lf(&path) {
            texts.push((relative, strip_comments(&path, &raw)));
        }
    }
    if texts.len() != SESSION_DETECTORS.len() {
        return findings;
    }
    for &variable in SESSION_VARIABLES {
        for (name, text) in &texts {
            if !text.contains(variable) {
                if variable == "XDG_RUNTIME_DIR" && !name.starts_with("source/") {
                    continue;
                }
                findings.push((
                    root.join(name),
                    0,
                    "session-detection-parity".to_string(),
                    format!(
                        "its detection does not read {variable}, which the other one does, so the two disagree about what this session is"
                    ),
                    variable.to_string(),
                ));
            }
        }
    }
    for (name, text) in &texts {
        if name.starts_with("source/") && !text.contains(DEFAULT_WAYLAND_SOCKET) {
            findings.push((
                root.join(name),
                0,
                "session-detection-parity".to_string(),
                format!(
                    "does not know the default compositor socket {DEFAULT_WAYLAND_SOCKET}, so it cannot find a session that exports no WAYLAND_DISPLAY"
                ),
                DEFAULT_WAYLAND_SOCKET.to_string(),
            ));
        }
    }
    findings
}

pub fn check_terminal_docs(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let wayland_re = Regex::new(r"\b[Ww]ayland\b").unwrap();
    for path in scanned_files(root) {
        let relative = rel_posix(&path, root);
        if !(relative.starts_with("docs/") || relative == "readme.md") {
            continue;
        }
        let Ok(text) = crate::read_text_lf(&path) else {
            continue;
        };
        let Some(pos) = text.find(TERMINAL_OPTION) else {
            continue;
        };
        if wayland_re.is_match(&text) {
            continue;
        }
        let line = text[..pos].bytes().filter(|&b| b == b'\n').count() + 1;
        findings.push((
            path,
            line,
            "docs-display-server".to_string(),
            format!(
                "documents {TERMINAL_OPTION} without saying what a Wayland session does: which terminal fits depends on the display server the session runs on"
            ),
            TERMINAL_OPTION.to_string(),
        ));
    }
    findings
}

pub fn check_desktop_entry(root: &Path) -> Vec<Finding> {
    let path = root.join(DESKTOP_ENTRY);
    if !path.is_file() {
        return vec![(
            path,
            0,
            "desktop-entry".to_string(),
            "the desktop entry is missing".to_string(),
            DESKTOP_ENTRY.to_string(),
        )];
    }
    let Ok(text) = crate::read_text_lf(&path) else {
        return Vec::new();
    };
    let hash_re = Regex::new(r"(?m)^[ \t]*#[^\n]*$").unwrap();
    let body = hash_re.replace_all(&text, "");
    let startup_notify_re = Regex::new(r"(?m)^StartupNotify\s*=\s*(.+)$").unwrap();
    let startup_wm_re = Regex::new(r"(?m)^StartupWMClass\s*=").unwrap();
    let exec_re = Regex::new(r"(?m)^Exec\s*=\s*(.+)$").unwrap();

    let mut findings = Vec::new();
    if let Some(caps) = startup_notify_re.captures(&body) {
        if caps[1].trim() == "true" && !startup_wm_re.is_match(&body) {
            findings.push((
                path.clone(),
                0,
                "desktop-entry".to_string(),
                "StartupNotify=true without StartupWMClass: a Wayland compositor ends the notification when the window announces it, which an entry that starts a server can never do".to_string(),
                "StartupNotify=true".to_string(),
            ));
        }
    }
    match exec_re.captures(&body) {
        None => findings.push((
            path,
            0,
            "desktop-entry".to_string(),
            "no Exec line".to_string(),
            DESKTOP_ENTRY.to_string(),
        )),
        Some(caps) => {
            if let Some(program) = caps[1].split_whitespace().next() {
                if program == "sh" || program.ends_with(".sh") {
                    findings.push((
                        path,
                        0,
                        "desktop-entry".to_string(),
                        "Exec runs a shell script, so the desktop cannot check it exists before launching it".to_string(),
                        program.to_string(),
                    ));
                }
            }
        }
    }
    findings
}

pub fn collect(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in scanned_files(root) {
        if let Ok(text) = crate::read_text_lf(&path) {
            findings.extend(find_constructs(&path, &strip_comments(&path, &text), root));
        }
    }
    findings.extend(check_display_reads(root));
    findings.extend(check_detectors_agree(root));
    findings.extend(check_desktop_entry(root));
    findings.extend(check_terminal_docs(root));
    findings.sort_by(|a, b| {
        a.0.to_string_lossy()
            .cmp(&b.0.to_string_lossy())
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    findings
}

pub fn run_cli(root: &Path, args: &[String]) -> i32 {
    let mut list_only = false;
    for arg in args {
        match arg.as_str() {
            "--list" => list_only = true,
            "-h" | "--help" => {
                println!("Usage: cargo xtask check-wayland-compatibility [--list]");
                return 0;
            }
            other => {
                eprintln!("unknown check-wayland-compatibility option: {other}");
                return 2;
            }
        }
    }
    if list_only {
        for path in scanned_files(root) {
            println!("{}", rel_posix(&path, root));
        }
        return 0;
    }
    let findings = collect(root);
    if findings.is_empty() {
        println!(
            "Wayland compatibility is unbroken: {} files read, no X11-only display assumption and no desktop entry a compositor cannot act on.",
            scanned_files(root).len()
        );
        return 0;
    }
    for (path, line, name, description, text) in &findings {
        let rel = rel_posix(path, root);
        let where_str = if *line > 0 {
            format!("{rel}:{line}")
        } else {
            rel
        };
        println!("{where_str}: {name}: {description} ({text})");
    }
    println!("{} problem(s) found.", findings.len());
    1
}
