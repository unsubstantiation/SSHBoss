#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(target_os = "linux")]
use sshboss_xtask::desktop_entry;
use sshboss_xtask::{read_text_lf, repo_root};

#[cfg(target_os = "linux")]
fn stubs() -> BTreeMap<&'static str, &'static str> {
    BTreeMap::from([
        ("xvfb-run", "#!/bin/sh\nshift\nexec \"$@\"\n"),
        ("openbox", "#!/bin/sh\nexec sleep 300\n"),
        ("xprop", "#!/bin/sh\nexit 0\n"),
        (
            "desktop-file-validate",
            "#!/bin/sh\n[ \"${STUB_VALIDATE_FAIL:-}\" = 1 ] && { echo \"stub: refused $1\" >&2; exit 1; }\nexit 0\n",
        ),
        (
            "update-desktop-database",
            "#!/bin/sh\ndir=${1:?}\nscheme=${STUB_CACHE_SCHEME:-x-scheme-handler/sftp}\nprintf '[MIME Cache]\\n%s=sshboss.desktop;\\n' \"$scheme\" > \"$dir/mimeinfo.cache\"\n",
        ),
        (
            "xdg-mime",
            r#"#!/bin/sh
list="$XDG_CONFIG_HOME/mimeapps.list"
case $1 in
  default)
    [ "${STUB_MIME_REFUSE:-}" = 1 ] && { echo "stub: refused" >&2; exit 1; }
    [ "${STUB_MIME_NO_LIST:-}" = 1 ] && exit 0
    printf '[Default Applications]\n%s=%s\n' "$3" "$2" > "$list"
    ;;
  query)
    if [ "${STUB_MIME_EMPTY:-}" = 1 ]; then exit 0; fi
    if [ -n "${STUB_MIME_SELECTED:-}" ]; then printf '%s\n' "$STUB_MIME_SELECTED"; exit 0; fi
    [ -f "$list" ] || exit 1
    sed -n "s|^$3=||p" "$list"
    ;;
esac
"#,
        ),
        (
            "gio",
            r#"#!/bin/sh
state=${STUB_STATE_DIR:?}
resolve() {
  entry=$1
  saved=$IFS
  IFS=:
  for dir in $XDG_DATA_DIRS; do
    if [ -f "$dir/applications/$entry" ]; then
      IFS=$saved
      sed -n 's/^Exec=//p' "$dir/applications/$entry"
      return 0
    fi
  done
  IFS=$saved
  return 1
}
default_for() {
  if [ -n "${STUB_GIO_DEFAULT+x}" ]; then printf '%s' "$STUB_GIO_DEFAULT"; return 0; fi
  sed -n "s|^$1=||p" "${XDG_CONFIG_HOME}/mimeapps.list" 2>/dev/null | head -n 1
}
case $1 in
  version) echo "stub gio 2.0"; exit 0 ;;
  mime)
    answer=$(default_for "$2")
    printf 'Default application for “%s”: %s\n' "$2" "$answer"
    echo "Registered applications:"
    if [ -n "$answer" ]; then printf '\t%s\n' "$answer"; fi
    exit 0
    ;;
  launch)
    line=$(resolve "$(basename "$2")") || { echo "stub: no such entry" >&2; exit 1; }
    ;;
  open)
    scheme=x-scheme-handler/${2%%://*}
    default=$(default_for "$scheme")
    [ -n "$default" ] || { echo "stub: no default" >&2; exit 1; }
    line=$(resolve "$default") || { echo "stub: no such entry" >&2; exit 1; }
    ;;
  *) echo "stub: unsupported gio $1" >&2; exit 1 ;;
esac
exe=${STUB_LAUNCH_EXE:-$(printf '%s' "$line" | sed -e 's/^"//' -e 's/".*//')}
[ -x "$exe" ] || { echo "stub: $exe is not executable" >&2; exit 1; }
[ "${STUB_NO_WINDOW:-}" = 1 ] && { echo "stub: started nothing" >&2; exit 0; }
"$exe" 300 >/dev/null 2>&1 &
echo $! > "$state/pid"
"#,
        ),
        (
            "xdotool",
            r#"#!/bin/sh
state=${STUB_STATE_DIR:?}
alive() {
  [ -f "$state/pid" ] || return 1
  pid=$(cat "$state/pid")
  kill -0 "$pid" 2>/dev/null || return 1
  printf '%s' "$pid"
}
case "$1 $2" in
  'search --onlyvisible')
    pid=$(alive) || exit 1
    echo 4242
    ;;
  'search --name')
    pid=$(alive) || { echo "stub: no windows"; exit 1; }
    echo "SSHBoss"
    ;;
  'getwindowpid '*)
    pid=$(alive) || exit 1
    echo "$pid"
    ;;
  *) echo "stub: unsupported xdotool $*" >&2; exit 1 ;;
esac
"#,
        ),
    ])
}

#[cfg(target_os = "linux")]
struct UriFixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    stub_dir: PathBuf,
    state: PathBuf,
}

#[cfg(target_os = "linux")]
fn find_sleep_bin() -> PathBuf {
    for cand in ["/bin/sleep", "/usr/bin/sleep"] {
        let p = Path::new(cand);
        if p.exists() {
            return p.to_path_buf();
        }
    }
    panic!("could not find sleep binary");
}

#[cfg(target_os = "linux")]
impl UriFixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let stub_dir = root.join("stub");
        let state = root.join("state");
        std::fs::create_dir_all(&stub_dir).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        for (name, body) in stubs() {
            let p = stub_dir.join(name);
            std::fs::write(&p, body).unwrap();
            sshboss_platform::terminal::set_local_permissions(&p, 0o755).unwrap();
        }
        Self {
            _tmp: tmp,
            root,
            stub_dir,
            state,
        }
    }

    fn prefix(&self, entry: Option<&str>) -> PathBuf {
        let prefix = self.root.join("prefix with spaces");
        std::fs::create_dir_all(prefix.join("bin")).unwrap();
        std::fs::create_dir_all(prefix.join("share/applications")).unwrap();
        let gui_dst = prefix.join("bin/sshboss-gui");
        std::fs::copy(find_sleep_bin(), &gui_dst).unwrap();
        sshboss_platform::terminal::set_local_permissions(&gui_dst, 0o755).unwrap();
        if let Some(custom_entry) = entry {
            std::fs::write(prefix.join("share/applications/sshboss.desktop"), custom_entry)
                .unwrap();
        } else {
            desktop_entry::install_desktop_entry(
                &repo_root().join("debian/sshboss.desktop"),
                &prefix.to_string_lossy(),
                "",
            )
            .unwrap();
        }
        prefix
    }

    fn run_smoke(
        &self,
        prefix: &Path,
        label: &str,
        extra_env: &[(&str, &str)],
        budget: u32,
    ) -> (i32, String, String) {
        let orig_path = std::env::var("PATH").unwrap_or_default();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sshboss-xtask"));
        cmd.arg("desktop-uri-smoke")
            .arg(prefix)
            .arg(label)
            .current_dir(&self.root)
            .env("PATH", format!("{}:{orig_path}", self.stub_dir.display()))
            .env("STUB_STATE_DIR", &self.state)
            .env("SSHBOSS_URI_SMOKE_BUDGET", budget.to_string())
            .env("SSHBOSS_URI_SMOKE_WM_BUDGET", "2");
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

#[cfg(target_os = "linux")]
impl Drop for UriFixture {
    fn drop(&mut self) {
        if let Ok(raw) = std::fs::read_to_string(self.state.join("pid")) {
            let pid = raw.trim();
            if !pid.is_empty() {
                let _ = Command::new("kill").arg(pid).status();
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_custom_prefix_is_discovered_selected_and_delivered() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, stdout, stderr) = fx.run_smoke(&prefix, "make", &[], 4);
    assert_eq!(rc, 0, "{stdout}{stderr}");
    assert!(stdout.contains("discovered and selected for x-scheme-handler/sftp"));
    assert!(stdout.contains("the named entry delivered"));
    assert!(stdout.contains("the database's selection delivered"));
    let expected_exe = prefix.join("bin/sshboss-gui").display().to_string();
    assert_eq!(stdout.matches(&expected_exe).count(), 2, "{stdout}");
    let cache = prefix.join("share/applications/mimeinfo.cache");
    assert!(cache.is_file());
    assert!(read_text_lf(&cache)
        .unwrap()
        .contains("x-scheme-handler/sftp=sshboss.desktop;"));
}

#[cfg(target_os = "linux")]
#[test]
fn test_an_entry_that_relies_on_path_is_refused_before_any_launch() {
    let fx = UriFixture::new();
    let template = read_text_lf(repo_root().join("debian/sshboss.desktop")).unwrap();
    let prefix = fx.prefix(Some(&template));
    let (rc, _, stderr) = fx.run_smoke(&prefix, "stub", &[], 4);
    assert_ne!(rc, 0);
    assert!(stderr.contains("Exec does not name the prefix executable"), "{stderr}");
    assert!(!fx.state.join("pid").exists(), "nothing may be launched");
}

#[cfg(target_os = "linux")]
#[test]
fn test_an_entry_that_cannot_take_a_url_is_refused() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let entry = prefix.join("share/applications/sshboss.desktop");
    let text = read_text_lf(&entry).unwrap().replace(" %u\n", "\n");
    std::fs::write(&entry, text).unwrap();
    let (rc, _, stderr) = fx.run_smoke(&prefix, "stub", &[], 4);
    assert_ne!(rc, 0);
    assert!(stderr.contains("Exec takes no URL argument"), "{stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn test_an_entry_that_does_not_advertise_the_scheme_is_refused() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let entry = prefix.join("share/applications/sshboss.desktop");
    let text = read_text_lf(&entry)
        .unwrap()
        .replace("x-scheme-handler/sftp;", "");
    std::fs::write(&entry, text).unwrap();
    let (rc, _, stderr) = fx.run_smoke(&prefix, "stub", &[], 4);
    assert_ne!(rc, 0);
    assert!(
        stderr.contains("does not advertise x-scheme-handler/sftp"),
        "{stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_staging_path_leaked_into_exec_is_refused() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let entry = prefix.join("share/applications/sshboss.desktop");
    let text = read_text_lf(&entry).unwrap().replace(
        &prefix.display().to_string(),
        &format!("{}/debian/sshboss/usr", fx.root.display()),
    );
    std::fs::write(&entry, text).unwrap();
    let (rc, _, stderr) = fx.run_smoke(&prefix, "stub", &[], 4);
    assert_ne!(rc, 0);
    assert!(
        stderr.contains("Exec leaked a packaging or staging path")
            || stderr.contains("Exec does not name the prefix executable"),
        "{stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_database_that_selects_something_else_is_not_the_claim() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, stdout, stderr) =
        fx.run_smoke(&prefix, "stub", &[("STUB_MIME_SELECTED", "other.desktop")], 4);
    assert_eq!(rc, 0, "{stdout}{stderr}");
    assert!(stdout.contains("xdg-mime query default answered 'other.desktop'"));
    assert!(stdout.contains("names sshboss.desktop and gio resolves it"));
    assert!(stdout.contains("discovered and selected for x-scheme-handler/sftp"));
    assert!(fx.state.join("pid").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn test_an_empty_query_is_reported_beside_the_facts_that_carried_the_claim() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, stdout, stderr) = fx.run_smoke(&prefix, "stub", &[("STUB_MIME_EMPTY", "1")], 4);
    assert_eq!(rc, 0, "{stdout}{stderr}");
    let notices: String = stdout
        .lines()
        .filter(|l| l.starts_with("::notice::"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(notices.contains("xdg-mime query default answered ''"), "{notices}");
    assert!(notices.contains("the delivery below goes through gio"), "{notices}");
    assert!(fx.state.join("pid").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_resolver_that_names_another_entry_is_not_the_claim() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, stdout, stderr) =
        fx.run_smoke(&prefix, "stub", &[("STUB_GIO_DEFAULT", "other.desktop")], 4);
    assert_ne!(rc, 0);
    assert!(
        stderr.contains("the desktop resolved 'other.desktop' for x-scheme-handler/sftp"),
        "{stderr}"
    );
    assert!(!fx.state.join("pid").exists());
    let notices: String = stdout
        .lines()
        .filter(|l| l.starts_with("::notice::"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(notices.contains("mimeapps.list: x-scheme-handler/sftp=sshboss.desktop"));
    assert!(notices.contains("gio mime x-scheme-handler/sftp ->"));
    assert!(
        notices.contains("xdg-mime query default x-scheme-handler/sftp -> 'sshboss.desktop'")
    );
    assert!(notices.contains("mimeinfo.cache"));
    assert!(notices.contains("XDG_DATA_DIRS="));
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_registration_that_exits_zero_without_writing_is_reported() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, _, stderr) = fx.run_smoke(&prefix, "stub", &[("STUB_MIME_NO_LIST", "1")], 4);
    assert_ne!(rc, 0);
    assert!(stderr.contains("accepted the registration but wrote no"), "{stderr}");
    assert!(stderr.contains("mimeapps.list"), "{stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_resolver_that_answers_nothing_is_not_the_claim() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, _, stderr) = fx.run_smoke(&prefix, "stub", &[("STUB_GIO_DEFAULT", "")], 4);
    assert_ne!(rc, 0);
    assert!(
        stderr.contains("the desktop resolved '' for x-scheme-handler/sftp"),
        "{stderr}"
    );
    assert!(!fx.state.join("pid").exists());
}

#[test]
fn test_gio_is_required_before_anything_is_asserted_on_it() {
    let src =
        read_text_lf(repo_root().join("crates/sshboss-xtask/src/desktop_uri_smoke.rs")).unwrap();
    let outer = &src[src.find("pub fn run_desktop_uri_smoke").unwrap()..];
    let need_pos = outer
        .find("require_tool(label, tool)")
        .expect("missing require_tool loop");
    let mime_pos = outer
        .find("\"mime\", &scheme")
        .expect("missing gio mime");
    assert!(
        need_pos < mime_pos,
        "gio must be required before the claim rests on it"
    );
    assert!(sshboss_xtask::desktop_uri_smoke::REQUIRED_TOOLS.contains(&"gio"));
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_refused_default_registration_is_reported() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, _, stderr) = fx.run_smoke(&prefix, "stub", &[("STUB_MIME_REFUSE", "1")], 4);
    assert_ne!(rc, 0);
    assert!(
        stderr.contains("refused to make sshboss.desktop the default"),
        "{stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_cache_that_omits_the_scheme_is_reported() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, _, stderr) = fx.run_smoke(
        &prefix,
        "stub",
        &[("STUB_CACHE_SCHEME", "x-scheme-handler/other")],
        4,
    );
    assert_ne!(rc, 0);
    assert!(
        stderr.contains("does not list sshboss.desktop for x-scheme-handler/sftp"),
        "{stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_window_owned_by_another_executable_is_not_the_prefix_install() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let elsewhere = fx.root.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let other_exe = elsewhere.join("sshboss-gui");
    std::fs::copy(find_sleep_bin(), &other_exe).unwrap();
    sshboss_platform::terminal::set_local_permissions(&other_exe, 0o755).unwrap();
    let other_str = other_exe.display().to_string();
    let (rc, _, stderr) =
        fx.run_smoke(&prefix, "stub", &[("STUB_LAUNCH_EXE", &other_str)], 4);
    assert_ne!(rc, 0);
    assert!(stderr.contains("the window belongs to"), "{stderr}");
    assert!(stderr.contains("not the prefix executable"), "{stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_window_that_never_appears_names_what_was_on_the_display() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, _, stderr) = fx.run_smoke(&prefix, "stub", &[("STUB_NO_WINDOW", "1")], 2);
    assert_ne!(rc, 0);
    assert!(stderr.contains("no SSHBoss window within 2 seconds"), "{stderr}");
    assert!(stderr.contains("no process from"), "{stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn test_a_missing_desktop_tool_is_a_refusal_not_a_silent_pass() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, stdout, stderr) = fx.run_smoke(
        &prefix,
        "stub",
        &[("STUB_CACHE_SCHEME", "x-scheme-handler/sftp")],
        4,
    );
    assert_eq!(rc, 0, "{stdout}{stderr}");
    let real_exists = std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths)
                .any(|dir| dir.join("update-desktop-database").is_file())
        })
        .unwrap_or(false);
    if real_exists {
        return;
    }
    std::fs::remove_file(fx.stub_dir.join("update-desktop-database")).unwrap();
    let (rc2, _, stderr2) = fx.run_smoke(&prefix, "stub", &[], 4);
    assert_ne!(rc2, 0);
    assert!(
        stderr2.contains("update-desktop-database is not installed"),
        "{stderr2}"
    );
}

#[test]
fn test_every_tool_the_smoke_requires_has_a_stub_of_its_own() {
    let needed = sshboss_xtask::desktop_uri_smoke::REQUIRED_TOOLS;
    assert!(needed.contains(&"gio"));
    let stub_map = stubs();
    for &tool in needed {
        assert!(
            stub_map.contains_key(tool),
            "{tool} is required but has no stub"
        );
    }
}

#[test]
fn test_the_debian_job_runs_the_ctest_entries_cmake_registers() {
    let root = repo_root();
    let cmake = read_text_lf(root.join("CMakeLists.txt")).unwrap();
    for name in ["rust-tests", "ui-tests"] {
        assert!(cmake.contains(&format!("add_test(NAME {name} ")));
    }
    let workflow = read_text_lf(root.join(".github/workflows/debian-build.yml")).unwrap();
    assert!(
        workflow.contains("cargo xtask check-cmake-ctest"),
        "no Debian step runs check-cmake-ctest"
    );
    let harness = read_text_lf(root.join("crates/sshboss-xtask/src/packaging_smokes.rs")).unwrap();
    assert!(harness.contains("ctest.args([\"--test-dir\", &build_s, \"--output-on-failure\"])"));
    assert!(harness.contains("\"-DCARGO={}\""));
    assert!(harness.contains("\"-DNPM={}\""));
    assert!(harness.contains("\"test --locked --workspace --all-targets\""));
    assert!(harness.contains("\"--prefix ui test\""));
}

#[test]
fn test_the_debian_smokes_report_which_of_their_causes_happened() {
    let root = repo_root();
    let workflow = read_text_lf(root.join(".github/workflows/debian-build.yml")).unwrap();
    let smokes = read_text_lf(root.join("crates/sshboss-xtask/src/desktop_smokes.rs")).unwrap();
    let packaging =
        read_text_lf(root.join("crates/sshboss-xtask/src/packaging_smokes.rs")).unwrap();
    assert!(smokes.contains("try_wait()"));
    assert!(smokes.contains("sshboss-gui exited with status {code} before opening a window"));
    assert!(smokes.contains("\"-root\", \"_NET_SUPPORTED\""));
    for fact in [
        "::notice::process {app_pid}:",
        "::notice::windows on the display:",
        "::notice::viewable windows named SSHBoss and their pids:",
        "::notice::memory:",
        "::notice::gui.log tail:",
    ] {
        assert!(smokes.contains(fact), "{fact} never reaches an annotation");
    }
    assert!(smokes.contains("replace('%', \"%25\")"));
    assert!(workflow.contains(
        "cargo xtask run-cargo-ci xvfb-run -a cargo xtask desktop-x11-window-smoke"
    ));
    assert!(workflow.contains("cargo xtask desktop-prefix-smoke make"));
    assert!(workflow.contains("cargo xtask desktop-prefix-smoke cmake"));
    assert!(packaging.contains("\"desktop-uri-smoke\""));
    assert!(!workflow.contains("gio launch"));
}

#[test]
fn test_the_window_claim_asks_whose_window_it_is_and_whether_it_is_viewable() {
    let smokes =
        read_text_lf(repo_root().join("crates/sshboss-xtask/src/desktop_smokes.rs")).unwrap();
    let x11_section = &smokes[smokes
        .find("// desktop-x11-window-smoke")
        .expect("desktop-x11-window-smoke section")..];
    assert!(!x11_section.contains("\"search\", \"--onlyvisible\""));
    assert!(x11_section.contains("\"search\", \"--all\", \"--onlyvisible\", \"--pid\""));
    assert!(x11_section.contains("no viewable window belonged to sshboss-gui"));
    assert!(x11_section.contains("starts_with(\"SSHBoss\")"));
    assert!(x11_section.contains("if last_windows.is_empty()"));
    assert!(x11_section.contains("it opened and never took its title"));
    for fact in ["getwindowpid", "Map State:", "getwindowname"] {
        assert!(x11_section.contains(fact), "the window dump omits {fact}");
    }
}

#[test]
fn test_the_wayland_smoke_is_a_script_that_names_its_own_cause() {
    let src_path = repo_root().join("crates/sshboss-xtask/src/desktop_smokes.rs");
    assert!(src_path.exists());
    let text = read_text_lf(&src_path).unwrap();
    for cause in [
        "::error::headless Weston exited before opening",
        "::error::headless Weston never opened",
        "exited with status {code} before a Wayland toplevel was configured",
        "::error::no configured and committed SSHBoss toplevel",
    ] {
        assert!(text.contains(cause), "{cause} never reaches an annotation");
    }
    assert!(text.matches("::error::").count() >= 4);
    for request in ["set_title", "ack_configure", "wl_surface@[0-9]+\\.commit"] {
        assert!(text.contains(request), "missing {request}");
    }
    assert!(text.contains(
        "wayland requests seen: set_title={title} ack_configure={ack} commit={commit}"
    ));
    let workflow =
        read_text_lf(repo_root().join(".github/workflows/debian-build.yml")).unwrap();
    assert!(workflow.contains(
        "cargo xtask run-cargo-ci cargo xtask desktop-wayland-smoke"
    ));
}

#[test]
fn test_both_prefix_smokes_run_whatever_happened_before_them() {
    let workflow =
        read_text_lf(repo_root().join(".github/workflows/debian-build.yml")).unwrap();
    for twin in ["Make", "CMake"] {
        let step = format!("- name: Build and smoke test a custom-prefix {twin} install");
        let idx = workflow.find(&step).unwrap();
        let following = workflow[idx..].lines().nth(1).unwrap();
        assert!(
            following.contains("if: ${{ always() }}"),
            "the {twin} prefix smoke can still be skipped behind an earlier failure"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn test_an_invalid_entry_is_refused_by_the_validator_when_one_exists() {
    let fx = UriFixture::new();
    let prefix = fx.prefix(None);
    let (rc, _, stderr) = fx.run_smoke(&prefix, "stub", &[("STUB_VALIDATE_FAIL", "1")], 4);
    assert_ne!(rc, 0);
    assert!(stderr.contains("desktop-file-validate refused"), "{stderr}");
}
