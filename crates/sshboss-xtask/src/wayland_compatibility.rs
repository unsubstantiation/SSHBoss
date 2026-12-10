//! Check that SSHBoss works on a Wayland desktop, not only under X11 (`check-wayland-compatibility`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use regex::Regex;

use crate::platform_conversion::{rel_posix, walk_all_files, Finding};

const SCAN_ROOTS: &[&str] = &[
    "source/linux",
    "source/gui",
    "crates/sshboss-platform",
    "automation",
    "debian",
    "docs",
    "tools",
    ".github",
];
const SCAN_FILES: &[&str] = &["CMakeLists.txt", "readme.md"];
const FIXTURE_DIRECTORIES: &[&str] = &["tests", "fixtures"];
const TEXT_SUFFIXES: &[&str] = &[
    "c", "h", "cpp", "rs", "py", "psm1", "md", "txt", "json", "yml", "yaml", "mk", "in", "desktop",
    "rules", "1",
];
const EXTRA_TEXT_FILES: &[&str] = &[
    "Makefile",
    "CMakeLists.txt",
    "rules",
    "sshboss-gui",
    "sshboss.desktop",
];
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
    let Ok(rel) = path.strip_prefix(root) else {
        return false;
    };
    rel.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        FIXTURE_DIRECTORIES.contains(&s.as_ref())
    })
}

pub fn rule_scope(scope: &str, path: &Path, root: &Path) -> bool {
    let relative = rel_posix(path, root);
    match scope {
        "code" => {
            relative.starts_with("source/")
                || relative.starts_with("crates/sshboss-platform/")
                || relative.starts_with("automation/")
        }
        "packaging" => {
            relative.starts_with("debian/")
                || relative.starts_with(".github/")
                || relative == "CMakeLists.txt"
                || relative == "source/linux/Makefile"
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_root;

    const TERMINAL_TABLE: &str = "crates/sshboss-platform/src/terminal.rs";
    const GUI_LAUNCHER: &str = "crates/sshboss-platform/src/linux.rs";

    struct Fixture {
        _tmp: tempfile::TempDir,
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().to_path_buf();
            for d in [
                "source/linux",
                "source/gui",
                "crates/sshboss-platform/src",
                "automation",
                "debian",
                "docs",
                "tools",
                ".github",
            ] {
                std::fs::create_dir_all(root.join(d)).unwrap();
            }
            Self { _tmp: tmp, root }
        }

        fn write(&self, rel: &str, text: &str) -> PathBuf {
            let path = self.root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            path
        }

        fn constructs_in(&self, rel: &str, text: &str) -> Vec<Finding> {
            let path = self.write(rel, text);
            let raw = crate::read_text_lf(&path).unwrap();
            find_constructs(&path, &strip_comments(&path, &raw), &self.root)
        }

        fn display_findings_in(&self, text: &str, rel: &str) -> Vec<Finding> {
            self.write(rel, text);
            check_display_reads(&self.root)
        }
    }

    fn names(findings: &[Finding]) -> Vec<String> {
        let mut out: Vec<String> = findings.iter().map(|f| f.2.clone()).collect();
        out.sort();
        out
    }

    fn terminal_rows(text: &str) -> Vec<(String, String, Option<String>)> {
        let mut rows = Vec::new();
        let cpp_re = Regex::new(
            r#"\{\s*"([a-z0-9._-]+)"\s*,\s*\{([^{}]*)\}\s*(?:,\s*"([a-z0-9_-]*)")?\s*\}"#,
        )
        .unwrap();
        for caps in cpp_re.captures_iter(text) {
            rows.push((
                caps[1].to_string(),
                caps[2].trim().to_string(),
                caps.get(3).map(|m| m.as_str().to_string()),
            ));
        }
        let rust_re = Regex::new(
            r#"\(\s*"([a-z0-9._-]+)"\s*,\s*&\[[^\]]*\]\s*(?:,\s*"([a-z0-9_-]*)")?\s*\)"#,
        )
        .unwrap();
        for caps in rust_re.captures_iter(text) {
            rows.push((
                caps[1].to_string(),
                String::new(),
                caps.get(2).map(|m| m.as_str().to_string()),
            ));
        }
        rows
    }

    #[test]
    fn test_the_real_tree_needs_no_x11() {
        assert_eq!(collect(&repo_root()), Vec::new());
    }

    #[test]
    fn test_the_real_desktop_entry_is_one_a_launcher_can_use() {
        let text = crate::read_text_lf(repo_root().join(DESKTOP_ENTRY)).unwrap();
        assert!(text.contains("StartupNotify=false"));
        assert!(text.contains("TryExec=sshboss-gui"));
        assert!(text.contains("Exec=sshboss-gui\n"));
        assert!(!text.contains("--open-browser"));
    }

    #[test]
    fn test_the_real_detection_reads_both_display_servers() {
        let root = repo_root();
        for &relative in SESSION_DETECTORS {
            let text = crate::read_text_lf(root.join(relative)).unwrap();
            for &variable in SESSION_VARIABLES {
                if relative.starts_with("crates/") && variable == "XDG_RUNTIME_DIR" {
                    continue;
                }
                assert!(text.contains(variable), "{relative}: {variable}");
            }
            if relative.starts_with("source/") {
                assert!(text.contains(DEFAULT_WAYLAND_SOCKET), "{relative}");
            }
        }
    }

    #[test]
    fn test_the_real_terminal_table_classifies_every_program() {
        let text = crate::read_text_lf(repo_root().join(TERMINAL_TABLE)).unwrap();
        let rows = terminal_rows(&text);
        assert!(rows.len() >= 13);
        let mut backends = BTreeSet::new();
        for (name, _, backend) in rows {
            let b = backend.expect(&name);
            assert!(matches!(b.as_str(), "" | "wayland" | "x11"), "{name}: {b}");
            backends.insert(b);
        }
        let expected: BTreeSet<String> =
            ["", "wayland", "x11"].into_iter().map(String::from).collect();
        assert_eq!(backends, expected);
    }

    #[test]
    fn test_an_x11_only_display_test_is_found() {
        let fx = Fixture::new();
        let findings = fx.display_findings_in(
            "void choose() {\n    if (getenv(\"DISPLAY\") == NULL) { return no_session(); }\n}\n",
            TERMINAL_TABLE,
        );
        assert!(names(&findings).iter().any(|n| n == "display-server-detection"));
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn test_a_display_test_that_asks_wayland_too_is_clean() {
        let fx = Fixture::new();
        assert!(fx
            .display_findings_in(
                "void choose() {\n    if (getenv(\"DISPLAY\") == NULL &&\n        getenv(\"WAYLAND_DISPLAY\") == NULL) { return; }\n}\n",
                TERMINAL_TABLE,
            )
            .is_empty());
    }

    #[test]
    fn test_a_shell_launcher_reading_two_variables_is_clean() {
        let fx = Fixture::new();
        assert!(fx
            .display_findings_in(
                "if [ -n \"$DISPLAY\" ] || [ -n \"$WAYLAND_DISPLAY\" ]; then open; fi\n",
                GUI_LAUNCHER,
            )
            .is_empty());
    }

    #[test]
    fn test_a_wayland_variable_far_from_the_test_is_no_answer() {
        let fx = Fixture::new();
        let mut far = String::new();
        for i in 0..24 {
            far.push_str(&format!("int unrelated_{i}(int value) {{ return value + {i}; }}\n"));
        }
        assert!(far.len() > DISPLAY_WINDOW);
        let findings = fx.display_findings_in(
            &format!(
                "static const char * kNames[] = {{\"WAYLAND_DISPLAY\",\n    \"XDG_RUNTIME_DIR\", \"SSHBOSS_TERMINAL\"}};\n{far}void choose() {{\n    if (getenv(\"DISPLAY\") == NULL) {{ return no_session(); }}\n}}\n"
            ),
            TERMINAL_TABLE,
        );
        assert!(names(&findings).iter().any(|n| n == "display-server-detection"));
    }

    #[test]
    fn test_a_comment_about_the_display_variable_is_not_a_finding() {
        let fx = Fixture::new();
        assert!(fx
            .display_findings_in(
                "/* No $DISPLAY test here: this program draws no window. */\nint answer() { return 42; }\n",
                TERMINAL_TABLE,
            )
            .is_empty());
    }

    #[test]
    fn test_an_x11_only_helper_is_found() {
        let fx = Fixture::new();
        let f1 = fx.constructs_in(GUI_LAUNCHER, "subprocess.run([\"xclip\", \"-o\"])\n");
        assert!(names(&f1).iter().any(|n| n == "x11-only-tool"));
        let f2 = fx.constructs_in(TERMINAL_TABLE, "  execlp(\"/usr/bin/wmctrl\", NULL);\n");
        assert!(names(&f2).iter().any(|n| n == "x11-only-tool"));
    }

    #[test]
    fn test_a_wayland_only_helper_is_found() {
        let fx = Fixture::new();
        let findings = fx.constructs_in(TERMINAL_TABLE, "  run(\"grim\", \"out.png\");\n");
        assert!(names(&findings).iter().any(|n| n == "wayland-only-tool"));
    }

    #[test]
    fn test_a_helper_named_in_a_comment_is_not_a_finding() {
        let fx = Fixture::new();
        assert!(fx
            .constructs_in(
                TERMINAL_TABLE,
                "/* No xclip here: a Wayland session does not answer it. */\n// xdotool would work under X11 only.\n",
            )
            .is_empty());
    }

    #[test]
    fn test_a_terminal_row_without_a_display_server_is_found() {
        let fx = Fixture::new();
        let findings = fx.constructs_in(
            TERMINAL_TABLE,
            "const TerminalProgram kTable[] = {\n    {\"foot\", {NULL}},\n};\n",
        );
        assert!(names(&findings).iter().any(|n| n == "terminal-backend-missing"));
    }

    #[test]
    fn test_a_terminal_row_with_an_unknown_display_server_is_found() {
        let fx = Fixture::new();
        let findings = fx.constructs_in(
            TERMINAL_TABLE,
            "const TerminalProgram kTable[] = {\n    {\"foot\", {NULL}, \"drm\"},\n};\n",
        );
        assert!(names(&findings).iter().any(|n| n == "terminal-backend-unknown"));
    }

    #[test]
    fn test_a_terminal_row_that_says_what_it_draws_on_is_clean() {
        let fx = Fixture::new();
        assert!(fx
            .constructs_in(
                TERMINAL_TABLE,
                "const TerminalProgram kTable[] = {\n    {\"foot\", {NULL}, \"wayland\"},\n    {\"xterm\", {\"-e\", NULL}, \"x11\"},\n    {\"konsole\", {\"-e\", NULL}, \"\"},\n};\n",
            )
            .is_empty());
    }

    #[test]
    fn test_startup_notification_nobody_can_complete_is_found() {
        let fx = Fixture::new();
        fx.write(
            DESKTOP_ENTRY,
            "[Desktop Entry]\nType=Application\nExec=sshboss-gui %u\nStartupNotify=true\n",
        );
        assert!(names(&check_desktop_entry(&fx.root))
            .iter()
            .any(|n| n == "desktop-entry"));
    }

    #[test]
    fn test_startup_notification_with_a_window_class_is_not_a_finding() {
        let fx = Fixture::new();
        fx.write(
            DESKTOP_ENTRY,
            "[Desktop Entry]\nType=Application\nExec=sshboss %u\nStartupNotify=true\nStartupWMClass=sshboss\n",
        );
        assert!(check_desktop_entry(&fx.root).is_empty());
    }

    #[test]
    fn test_an_entry_that_maps_no_window_says_so() {
        let fx = Fixture::new();
        fx.write(
            DESKTOP_ENTRY,
            "[Desktop Entry]\nType=Application\nExec=sshboss-gui --open-browser %u\nTryExec=sshboss-gui\nStartupNotify=false\n",
        );
        assert!(check_desktop_entry(&fx.root).is_empty());
    }

    #[test]
    fn test_a_comment_about_the_entry_is_not_its_setting() {
        let fx = Fixture::new();
        fx.write(
            DESKTOP_ENTRY,
            "[Desktop Entry]\nType=Application\nExec=sshboss-gui %u\n# StartupNotify=true would be wrong here\n",
        );
        assert!(check_desktop_entry(&fx.root).is_empty());
    }

    #[test]
    fn test_an_entry_without_an_exec_is_found() {
        let fx = Fixture::new();
        fx.write(DESKTOP_ENTRY, "[Desktop Entry]\nType=Application\n");
        assert!(names(&check_desktop_entry(&fx.root))
            .iter()
            .any(|n| n == "desktop-entry"));
    }

    #[test]
    fn test_a_missing_desktop_entry_is_found() {
        let fx = Fixture::new();
        assert!(names(&check_desktop_entry(&fx.root))
            .iter()
            .any(|n| n == "desktop-entry"));
    }

    #[test]
    fn test_detectors_that_disagree_are_found() {
        let fx = Fixture::new();
        fx.write(TERMINAL_TABLE, "getenv(\"DISPLAY\");\n");
        fx.write(GUI_LAUNCHER, "environment.get(\"WAYLAND_DISPLAY\")\n");
        let findings = check_detectors_agree(&fx.root);
        assert!(!findings.is_empty());
        assert!(findings.iter().all(|f| f.2 == "session-detection-parity"));
        let reported: String = findings.iter().map(|f| f.4.as_str()).collect::<Vec<_>>().join(" ");
        assert!(reported.contains("DISPLAY") || reported.contains("WAYLAND_DISPLAY"));
    }

    #[test]
    fn test_detectors_that_read_the_same_thing_agree() {
        let fx = Fixture::new();
        for &relative in SESSION_DETECTORS {
            fx.write(
                relative,
                "DISPLAY WAYLAND_DISPLAY XDG_RUNTIME_DIR wayland-0\n",
            );
        }
        assert!(check_detectors_agree(&fx.root).is_empty());
    }

    #[test]
    fn test_a_missing_detection_is_found() {
        let fx = Fixture::new();
        fx.write(
            TERMINAL_TABLE,
            "DISPLAY WAYLAND_DISPLAY XDG_RUNTIME_DIR wayland-0\n",
        );
        assert!(names(&check_detectors_agree(&fx.root))
            .iter()
            .any(|n| n == "session-detection-parity"));
    }

    #[test]
    fn test_documentation_of_the_terminal_without_the_display_server() {
        let fx = Fixture::new();
        fx.write(
            "docs/debian.md",
            "The program is taken from SSHBOSS_TERMINAL or the first\ninstalled terminal.\n",
        );
        assert!(names(&check_terminal_docs(&fx.root))
            .iter()
            .any(|n| n == "docs-display-server"));
    }

    #[test]
    fn test_documentation_that_names_the_session_is_clean() {
        let fx = Fixture::new();
        fx.write(
            "docs/debian.md",
            "The program is taken from SSHBOSS_TERMINAL, or from the\ninstalled one that draws on Wayland or on X11.\n",
        );
        assert!(check_terminal_docs(&fx.root).is_empty());
    }
}
