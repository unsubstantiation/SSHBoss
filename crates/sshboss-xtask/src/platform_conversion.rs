//! Check selected legacy Linux source and packaging conversion invariants (`check-platform-conversion`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use regex::Regex;

pub type Finding = (PathBuf, usize, String, String, String);

const SCAN_ROOTS: &[&str] = &[
    "source/linux",
    "source/gui",
    "crates",
    "ui",
    "automation",
    "debian",
    "docs",
    "tools",
    ".github",
];
const SCAN_FILES: &[&str] = &["CMakeLists.txt", "readme.md"];
const SKIP_DIRECTORIES: &[&str] = &[
    "build",
    "node_modules",
    "__pycache__",
    ".git",
    ".venv",
    "venv",
    "vendor",
    "target",
    "dist",
];
const CROSS_PLATFORM_WORKFLOWS: &[&str] = &[".github/workflows/rust-cross-platform.yml"];
const FIXTURE_DIRECTORIES: &[&str] = &["tests", "fixtures"];
const TEXT_SUFFIXES: &[&str] = &[
    "c", "h", "cpp", "py", "psm1", "md", "txt", "json", "yml", "yaml", "mk", "in", "desktop",
    "svg", "rules",
];
const EXTRA_TEXT_FILES: &[&str] = &["Makefile", "CMakeLists.txt", "rules", "sshboss-gui"];
const WINDOWS_FILE_SUFFIXES: &[&str] = &[
    "bat", "cmd", "sln", "vcxproj", "vcproj", "dsp", "dsw", "manifest",
];
const REMOVED_ARTEFACTS: &[(&str, &str)] = &[
    (
        "source/linux/libsshboss.h",
        "the C ABI header of the Windows automation API; it declared a library that no build produces",
    ),
    (
        "debian/sshboss-nautilus.py",
        "the half-translated Nautilus extension; it ran no session, so it uploaded nothing",
    ),
];
pub const INSTALLED_FILES: &[&str] = &[
    "debian/sshboss.desktop",
    "debian/sshboss.png",
    "debian/sshboss.svg",
];
pub const INSTALLERS: &[(&str, &str)] = &[
    ("make", "source/linux/Makefile"),
    ("cmake", "CMakeLists.txt"),
    ("debian", "debian/rules"),
];
const PREPOSITIONS: &[&str] = &["of", "to", "for", "on", "in", "at", "from", "with", "into"];

fn upstream_product() -> String {
    ["win", "scp"].concat()
}

fn former_product() -> String {
    ["lin", "scp"].concat()
}

fn former_short() -> String {
    ["ls", "cp"].concat()
}

fn former_short_fragment() -> String {
    ["TF", "ND"].concat()
}

pub fn rel_posix(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn should_skip_rel(path: &Path, root: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(root) else {
        return false;
    };
    rel.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        SKIP_DIRECTORIES.contains(&s.as_ref())
    })
}

pub fn walk_all_files(base: &Path, root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn visit(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for p in paths {
            if should_skip_rel(&p, root) {
                continue;
            }
            if p.is_dir() {
                visit(&p, root, out);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    visit(base, root, &mut out);
    out.sort();
    out
}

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

fn rules() -> Vec<(&'static str, &'static str, Regex, &'static str)> {
    let up = upstream_product();
    let doc_pat = format!(
        r"(?m)\b(?:{}\.exe|{}\.com|regedit\.exe|C:\\Program Files(?: \(x86\))?)\b",
        regex::escape(&up),
        regex::escape(&up)
    );
    vec![
        (
            "win32-api",
            "code",
            Regex::new(
                r"(?m)\b(?:CreateFile[AW]?|CreateDirectory[AW]?|DeleteFile[AW]?|MoveFile[AW]?|CopyFile[AW]?|GetWindowsDirectory|GetSystemDirectory|GetTempPath[AW]?|GetTempFileName|SHGetFolderPath|SHGetKnownFolderPath|SHGetSpecialFolderPath|Reg(?:Open|Query|Set|Create|Delete|Close)Key(?:Ex)?|HKEY_|MessageBox[AW]?|FindFirstFile[AW]?|FindNextFile[AW]?|GetFileAttributes[AW]?|SetFileAttributes[AW]?|ShellExecute[AW]?|WinExec|CreateProcess[AW]?|GetModuleFileName[AW]?|GetCurrentProcess|SetConsoleTextAttribute|WriteConsole[AW]?|CoInitialize(?:Ex)?|WSAStartup|closesocket|_beginthreadex|CreateThread|WaitForSingleObject)\s*\(",
            )
            .unwrap(),
            "a Windows API call",
        ),
        (
            "win32-headers",
            "code",
            Regex::new(
                r#"(?m)#\s*include\s*[<"](?:windows|winsock2|ws2tcpip|direct|io|process|objbase|shlobj|commctrl|windowsx|afxwin|vcl|System|Registry|Winapi)\.h[>"]"#,
            )
            .unwrap(),
            "a Windows header",
        ),
        (
            "win32-macros",
            "code",
            Regex::new(
                r"(?m)^\s*#\s*(?:if|ifdef|ifndef|elif)\s+(?:defined\s*\()?\s*(?:_WIN32|_WIN64|WIN32_LEAN_AND_MEAN|_MSC_VER|__MINGW32__|_WIN32_WINNT)\b",
            )
            .unwrap(),
            "a Windows-only compilation branch",
        ),
        (
            "win32-underscore-api",
            "code",
            Regex::new(
                r"(?m)\b_(?:getcwd|chdir|mkdir|rmdir|unlink|stat|stati64|putenv|putwenv|chmod|open|close|read|write|fileno|isatty|lseek|strdup|stricmp|strnicmp|sprintf_s|strcpy_s|strncpy_s|vsnprintf|snprintf)\s*\(",
            )
            .unwrap(),
            "a Windows-flavoured C runtime function",
        ),
        (
            "win32-env",
            "code",
            Regex::new(
                r"(?m)\b(?:APPDATA|LOCALAPPDATA|USERPROFILE|SystemRoot|SystemDrive|windir|ProgramFiles|ProgramData|CommonProgramFiles|HOMEDRIVE|HOMEPATH|COMSPEC)\b",
            )
            .unwrap(),
            "a Windows environment variable",
        ),
        (
            "win32-exe",
            "code",
            Regex::new(r"(?m)\b(?:cmd|notepad|explorer|powershell|rundll32|regedit|mmc|wscript|cscript)\.exe\b")
                .unwrap(),
            "a Windows executable",
        ),
        (
            "win32-drive-letter",
            "code",
            Regex::new(r#"(?m)["'][A-Za-z]:[\\/]"#).unwrap(),
            "a Windows drive letter",
        ),
        (
            "win32-toolchain",
            "packaging",
            Regex::new(r"(?m)\b(?:msvc|mingw|msbuild|nmake|Visual Studio|cl\.exe|vcvars(?:32|64)?\.bat)\b")
                .unwrap(),
            "a Windows toolchain",
        ),
        (
            "win32-project",
            "packaging",
            Regex::new(r"(?m)\.(?:sln|vcxproj|vcproj|dsp|dsw)\b").unwrap(),
            "a Windows project file",
        ),
        (
            "win32-doc-instruction",
            "docs",
            Regex::new(&doc_pat).unwrap(),
            "an instruction to use a Windows program",
        ),
    ]
}

pub fn rule_scope(scope_name: &str, path: &Path, root: &Path) -> bool {
    if scope_name == "any" {
        return true;
    }
    let relative = rel_posix(path, root);
    match scope_name {
        "code" => {
            if relative.starts_with("crates/sshboss-platform/")
                || relative.starts_with("crates/sshboss-tauri/")
            {
                return false;
            }
            relative.starts_with("source/")
                || relative.starts_with("automation/")
                || relative.starts_with("crates/")
                || relative.starts_with("ui/")
        }
        "packaging" => {
            if CROSS_PLATFORM_WORKFLOWS.contains(&relative.as_str()) {
                return false;
            }
            relative.starts_with("debian/")
                || relative.starts_with(".github/")
                || INSTALLERS.iter().any(|(_, v)| *v == relative)
                || relative == "CMakeLists.txt"
        }
        "docs" => relative.starts_with("docs/") || relative == "readme.md",
        _ => false,
    }
}

pub fn strip_comments(path: &Path, text: &str) -> String {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(ext, "c" | "h" | "cpp") {
        let mut directives = Vec::new();
        let mut rest = Vec::new();
        for line in text.split('\n') {
            if line.trim_start().starts_with('#') {
                directives.push(line);
            } else {
                rest.push(line);
            }
        }
        static LINE_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        static BLOCK_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let line_re = LINE_RE.get_or_init(|| Regex::new(r"//[^\n]*").unwrap());
        let block_re = BLOCK_RE.get_or_init(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());
        let rest_joined = rest.join("\n");
        let no_line = line_re.replace_all(&rest_joined, "");
        let no_block = block_re.replace_all(&no_line, "");
        return format!("{}\n{}", directives.join("\n"), no_block);
    }
    if matches!(ext, "py" | "psm1") {
        static HASH_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        let hash_re = HASH_RE.get_or_init(|| Regex::new(r"(?m)^[ \t]*#[^\n]*$").unwrap());
        return hash_re.replace_all(text, "").into_owned();
    }
    text.to_string()
}

pub fn find_windows_constructs(path: &Path, text: &str, root: &Path) -> Vec<Finding> {
    let rel = rel_posix(path, root);
    if rel.starts_with("crates/sshboss-platform/src/windows")
        || rel.starts_with("crates/sshboss-platform/src/android")
        || rel.contains("crates/sshboss-tauri")
    {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for (name, scope, re, description) in rules() {
        if !rule_scope(scope, path, root) {
            continue;
        }
        if scope == "code" && is_fixture(path, root) {
            continue;
        }
        for m in re.find_iter(text) {
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push((
                path.to_path_buf(),
                line,
                name.to_string(),
                description.to_string(),
                m.as_str().trim().to_string(),
            ));
        }
    }
    findings
}

pub fn check_windows_files(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in walk_all_files(root, root) {
        let rel = rel_posix(&path, root);
        if rel == "crates/sshboss-tauri/gen/android/gradlew.bat" {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if WINDOWS_FILE_SUFFIXES.contains(&ext.as_str()) {
            let fname = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            findings.push((
                path,
                0,
                "windows-file".to_string(),
                "a file of another platform".to_string(),
                fname,
            ));
        }
    }
    findings
}

pub fn check_removed_artefacts(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for &(name, reason) in REMOVED_ARTEFACTS {
        let path = root.join(name);
        if path.exists() {
            findings.push((
                path,
                0,
                "windows-artefact".to_string(),
                format!("a leftover of the Windows port: {reason}"),
                name.to_string(),
            ));
        }
    }
    findings
}

pub fn check_installed_files(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut texts: Vec<(&str, String)> = Vec::new();
    for &(name, relative) in INSTALLERS {
        let path = root.join(relative);
        if !path.is_file() {
            findings.push((
                path,
                0,
                "install-layout".to_string(),
                format!("the {name} installer is missing"),
                relative.to_string(),
            ));
            continue;
        }
        match crate::read_text_lf(&path) {
            Ok(text) => texts.push((name, text)),
            Err(_) => findings.push((
                path,
                0,
                "unreadable-source".to_string(),
                "installer could not be read as UTF-8".to_string(),
                "UnicodeDecodeError".to_string(),
            )),
        }
    }
    for &source in INSTALLED_FILES {
        for (name, text) in &texts {
            let needle = if *name == "make" {
                format!("$(TOP)/{source}")
            } else {
                source.to_string()
            };
            if !text.contains(&needle) {
                let rel = INSTALLERS
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| *v)
                    .unwrap_or("");
                findings.push((
                    root.join(rel),
                    0,
                    "install-layout".to_string(),
                    format!(
                        "the {name} installer does not install {source}, which the other installers ship"
                    ),
                    source.to_string(),
                ));
            }
        }
    }
    findings
}

pub fn check_error_templates(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let dir = root.join("source/linux");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return findings;
    };
    let mut cpp_files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("cpp"))
        .collect();
    cpp_files.sort();
    let re = Regex::new(r#"Texts::LocalError\(\s*"([^"]+)""#).unwrap();
    for path in cpp_files {
        let Ok(text) = crate::read_text_lf(&path) else {
            findings.push((
                path,
                0,
                "unreadable-source".to_string(),
                "source could not be read as UTF-8".to_string(),
                "UnicodeDecodeError".to_string(),
            ));
            continue;
        };
        for caps in re.captures_iter(&text) {
            let m = caps.get(0).unwrap();
            let phrase = &caps[1];
            let last = phrase
                .rsplit(' ')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if PREPOSITIONS.contains(&last.as_str()) {
                let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
                findings.push((
                    path.clone(),
                    line,
                    "error-template".to_string(),
                    format!(
                        "the operation phrase ends in \"{last}\", which the template \"Local {{operation}} of '{{path}}' failed.\" would say twice"
                    ),
                    phrase.to_string(),
                ));
            }
        }
    }
    findings
}

pub fn check_brand_references(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let up = upstream_product();
    let brand_re = Regex::new(&format!("(?i){}", regex::escape(&up))).unwrap();
    let allow_1 = Regex::new(&format!(
        "(?i){}",
        regex::escape(&format!("SSHBoss began as a fork of {up}."))
    ))
    .unwrap();
    let allow_2 = Regex::new(&format!(
        "(?i){}",
        regex::escape(&format!("https://github.com/{up}/{up}/tree/"))
    ))
    .unwrap();

    for path in walk_all_files(root, root) {
        let Ok(text) = crate::read_text_lf(&path) else {
            continue;
        };
        if !brand_re.is_match(&text) {
            continue;
        }
        let mut allowed = Vec::new();
        for span in allow_1.find_iter(&text) {
            allowed.push((span.start(), span.end()));
        }
        for span in allow_2.find_iter(&text) {
            allowed.push((span.start(), span.end()));
        }
        for m in brand_re.find_iter(&text) {
            if allowed
                .iter()
                .any(|&(start, end)| start <= m.start() && m.end() <= end)
            {
                continue;
            }
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push((
                path.clone(),
                line,
                "brand-reference".to_string(),
                "an upstream name outside the allowlist".to_string(),
                m.as_str().to_string(),
            ));
        }
    }
    findings
}

pub fn check_former_name_absent(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let long_re = Regex::new(&format!("(?i){}", regex::escape(&former_product()))).unwrap();
    let short_re = Regex::new(&format!("(?i){}", regex::escape(&former_short()))).unwrap();
    let frag_re = Regex::new(&regex::escape(&former_short_fragment())).unwrap();

    for path in walk_all_files(root, root) {
        let Ok(text) = crate::read_text_lf(&path) else {
            continue;
        };
        for m in long_re.find_iter(&text) {
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push((
                path.clone(),
                line,
                "former-name".to_string(),
                "the retired program name".to_string(),
                m.as_str().to_string(),
            ));
        }
        let bytes = text.as_bytes();
        for m in short_re.find_iter(&text) {
            if matches!(bytes.get(m.end()), Some(b'u' | b'U')) {
                continue;
            }
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push((
                path.clone(),
                line,
                "former-name".to_string(),
                "the retired short form".to_string(),
                m.as_str().to_string(),
            ));
        }
        for m in frag_re.find_iter(&text) {
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push((
                path.clone(),
                line,
                "former-name".to_string(),
                "base64 of the retired header".to_string(),
                m.as_str().to_string(),
            ));
        }
    }
    findings
}

pub fn collect(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in scanned_files(root) {
        match crate::read_text_lf(&path) {
            Ok(text) => {
                let stripped = strip_comments(&path, &text);
                findings.extend(find_windows_constructs(&path, &stripped, root));
            }
            Err(_) => {
                findings.push((
                    path,
                    0,
                    "unreadable-source".to_string(),
                    "selected source could not be read as UTF-8".to_string(),
                    "UnicodeDecodeError".to_string(),
                ));
            }
        }
    }
    findings.extend(check_windows_files(root));
    findings.extend(check_removed_artefacts(root));
    findings.extend(check_installed_files(root));
    findings.extend(check_error_templates(root));
    findings.extend(check_brand_references(root));
    findings.extend(check_former_name_absent(root));
    findings
}

pub fn run_cli(root: &Path, args: &[String]) -> i32 {
    let mut list_only = false;
    for arg in args {
        match arg.as_str() {
            "--list" => list_only = true,
            "-h" | "--help" => {
                println!("Usage: cargo xtask check-platform-conversion [--list]");
                return 0;
            }
            other => {
                eprintln!("unknown check-platform-conversion option: {other}");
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
            "Selected legacy conversion checks passed: {} text files scanned; platform-specific exclusions apply.",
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
    }

    fn names(findings: &[Finding]) -> Vec<String> {
        let mut out: Vec<String> = findings.iter().map(|f| f.2.clone()).collect();
        out.sort();
        out
    }

    fn base64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn test_the_real_tree_has_no_windows_construct() {
        assert_eq!(collect(&repo_root()), Vec::new());
    }

    #[test]
    fn test_unreadable_utf8_source_is_reported_not_silently_skipped() {
        let fx = Fixture::new();
        let path = fx.root.join("source/linux/Bad.cpp");
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        let findings = collect(&fx.root);
        assert!(findings
            .iter()
            .any(|(p, _, n, _, _)| p == &path && n == "unreadable-source"));
    }

    #[test]
    fn test_platform_host_exclusions_are_explicit() {
        let fx = Fixture::new();
        for name in [
            "crates/sshboss-platform/src/windows.rs",
            "crates/sshboss-platform/src/android.rs",
            "crates/sshboss-tauri/src/windows.rs",
        ] {
            let path = fx.write(name, "int f() { return CreateFile(); }");
            let text = crate::read_text_lf(&path).unwrap();
            assert!(find_windows_constructs(&path, &text, &fx.root).is_empty());
        }
    }

    #[test]
    fn test_the_retired_product_name_is_found() {
        let fx = Fixture::new();
        let retired = ["lin", "scp"].concat();
        fx.write("docs/brand.md", &format!("This program was renamed from {retired}.\n"));
        let findings = check_former_name_absent(&fx.root);
        assert!(names(&findings).iter().any(|n| n == "former-name"));
    }

    #[test]
    fn test_the_checker_does_not_spell_the_name_it_retired() {
        let source = crate::read_text_lf(
            repo_root().join("crates/sshboss-xtask/src/platform_conversion.rs"),
        )
        .unwrap();
        assert!(!source.to_lowercase().contains(&["lin", "scp"].concat()));
    }

    #[test]
    fn test_the_retired_short_form_is_found_but_lscpu_is_not() {
        let fx = Fixture::new();
        let short = ["ls", "cp"].concat();
        fx.write("docs/short.md", &format!("the {short}1$ token\n"));
        fx.write("docs/probe.md", "run lscpu and read the topology\n");
        let findings = check_former_name_absent(&fx.root);
        let fnames: Vec<String> = findings
            .iter()
            .map(|f| f.0.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(fnames, vec!["short.md"]);
    }

    #[test]
    fn test_a_base64_header_of_the_retired_name_is_found() {
        let fx = Fixture::new();
        let raw = ["LS", "CP", "BAK1\x01"].concat();
        let encoded = base64_encode(raw.as_bytes());
        fx.write("docs/stub.md", &format!("'data_base64': '{encoded}'\n"));
        let findings = check_former_name_absent(&fx.root);
        assert!(names(&findings).iter().any(|n| n == "former-name"));
    }

    #[test]
    fn test_the_real_tree_has_no_retired_product_name() {
        assert_eq!(check_former_name_absent(&repo_root()), Vec::new());
    }

    #[test]
    fn test_a_stale_upstream_product_reference_is_found() {
        let fx = Fixture::new();
        let stale = ["Win", "SCP-style interface"].concat();
        fx.write("docs/brand.md", &format!("{stale}\n"));
        let findings = check_brand_references(&fx.root);
        assert!(names(&findings).iter().any(|n| n == "brand-reference"));
    }

    #[test]
    fn test_the_acknowledgement_is_the_one_allowed_reference() {
        let fx = Fixture::new();
        let product = ["Win", "SCP"].concat();
        let lower = product.to_lowercase();
        let notice = format!(
            "SSHBoss began as a fork of {product}.\nProvenance: https://github.com/{lower}/{lower}/tree/246bbd42342c4443bd9ff806e91dc0bca9f83869\n"
        );
        fx.write("NOTICE", &notice);
        assert_eq!(check_brand_references(&fx.root), Vec::new());
    }

    #[test]
    fn test_an_inherited_identifier_outside_the_acknowledgement_is_a_finding() {
        let fx = Fixture::new();
        let up = ["win", "scp"].concat();
        let xmlns = format!("http://{up}.net/schema/session/1.0");
        fx.write("docs/brand.md", &format!("The log namespace is {xmlns}.\n"));
        let findings = check_brand_references(&fx.root);
        assert!(names(&findings).iter().any(|n| n == "brand-reference"));
        assert!(findings
            .iter()
            .any(|f| f.4.to_lowercase().contains(&up)));
    }

    #[test]
    fn test_a_windows_api_call_is_found() {
        let fx = Fixture::new();
        let path = fx.write(
            "source/linux/Platform.cpp",
            "int f() { return (int)GetTempPath(MAX_PATH, buf); }\n",
        );
        let text = crate::read_text_lf(&path).unwrap();
        let findings = find_windows_constructs(&path, &strip_comments(&path, &text), &fx.root);
        assert!(names(&findings).iter().any(|n| n == "win32-api"));
    }

    #[test]
    fn test_a_windows_header_is_found() {
        let fx = Fixture::new();
        let path = fx.write("source/linux/Platform.cpp", "#include <windows.h>\n");
        let text = crate::read_text_lf(&path).unwrap();
        let findings = find_windows_constructs(&path, &strip_comments(&path, &text), &fx.root);
        assert!(names(&findings).iter().any(|n| n == "win32-headers"));
    }

    #[test]
    fn test_a_windows_only_branch_is_found() {
        let fx = Fixture::new();
        let path = fx.write(
            "source/linux/Platform.cpp",
            "#ifdef _WIN32\nint f() { return 1; }\n#endif\n",
        );
        let text = crate::read_text_lf(&path).unwrap();
        let findings = find_windows_constructs(&path, &strip_comments(&path, &text), &fx.root);
        assert!(names(&findings).iter().any(|n| n == "win32-macros"));
    }

    #[test]
    fn test_a_windows_environment_variable_is_found() {
        let fx = Fixture::new();
        let path = fx.write("source/gui/sshboss_gui.py", "root = os.environ[\"APPDATA\"]\n");
        let text = crate::read_text_lf(&path).unwrap();
        let findings = find_windows_constructs(&path, &strip_comments(&path, &text), &fx.root);
        assert!(names(&findings).iter().any(|n| n == "win32-env"));
    }

    #[test]
    fn test_a_windows_drive_letter_is_found() {
        let fx = Fixture::new();
        let path = fx.write(
            "source/linux/PathUtil.cpp",
            "const char * p = \"C:\\\\Users\";\n",
        );
        let text = crate::read_text_lf(&path).unwrap();
        let findings = find_windows_constructs(&path, &strip_comments(&path, &text), &fx.root);
        assert!(names(&findings).iter().any(|n| n == "win32-drive-letter"));
    }

    #[test]
    fn test_a_comment_naming_a_windows_path_is_not_a_finding() {
        let fx = Fixture::new();
        let path = fx.write(
            "source/linux/PathUtil.cpp",
            "// a path like \"C:\\\\Users\" keeps its backslashes\n/* and so does \"D:\\\\Data\" */\n",
        );
        let text = crate::read_text_lf(&path).unwrap();
        let findings = find_windows_constructs(&path, &strip_comments(&path, &text), &fx.root);
        assert!(findings.is_empty());
    }

    #[test]
    fn test_a_test_fixture_may_hold_a_windows_path() {
        let fx = Fixture::new();
        let path = fx.write(
            "source/linux/tests/UnitTest.cpp",
            "const char * p = \"C:\\\\Users\";\n",
        );
        let text = crate::read_text_lf(&path).unwrap();
        let findings = find_windows_constructs(&path, &strip_comments(&path, &text), &fx.root);
        assert!(findings.is_empty());
    }

    #[test]
    fn test_a_windows_file_in_the_tree_is_found() {
        let fx = Fixture::new();
        fx.write("debian/install.bat", "@echo off\n");
        let findings = check_windows_files(&fx.root);
        assert!(names(&findings).iter().any(|n| n == "windows-file"));
    }

    #[test]
    fn test_a_removed_artefact_is_found() {
        let fx = Fixture::new();
        fx.write("source/linux/libsshboss.h", "/* the Windows C ABI */\n");
        let findings = check_removed_artefacts(&fx.root);
        assert!(names(&findings).iter().any(|n| n == "windows-artefact"));
    }

    #[test]
    fn test_an_installer_that_misses_a_file_is_found() {
        let fx = Fixture::new();
        for &(_, relative) in INSTALLERS {
            fx.write(relative, "\n");
        }
        let findings = check_installed_files(&fx.root);
        assert!(names(&findings).iter().any(|n| n == "install-layout"));
        assert_eq!(findings.len(), INSTALLED_FILES.len() * 3);
    }

    #[test]
    fn test_an_operation_phrase_ending_in_a_preposition_is_found() {
        let fx = Fixture::new();
        fx.write(
            "source/linux/Script.cpp",
            "Texts::LocalError(\"expansion of\", path, error);\n",
        );
        let findings = check_error_templates(&fx.root);
        assert!(names(&findings).iter().any(|n| n == "error-template"));
    }

    #[test]
    fn test_an_operation_phrase_that_fits_is_not_a_finding() {
        let fx = Fixture::new();
        fx.write(
            "source/linux/Script.cpp",
            "Texts::LocalError(\"expand the file name\", path, error);\n",
        );
        assert!(check_error_templates(&fx.root).is_empty());
    }
}
