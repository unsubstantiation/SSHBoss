//! Disposable Android emulator UIAutomator drivers (`android-select-saf-folder`,
//! `android-enroll-emulator-fingerprint`, and `android-confirm-emulator-biometric`).

use std::collections::BTreeMap;
use std::io::Write;
use std::time::{Duration, Instant};

use regex::Regex;

use crate::smoke_support::run_checked_captured;

pub const ANR_TEXT: &str = "isn't responding";
pub const PICKER_POLLS: usize = 45;
pub const ANR_ANSWERS: usize = 90;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UiNode {
    pub text: String,
    pub content_desc: String,
    pub enabled: String,
    pub bounds: String,
}

impl UiNode {
    pub fn label(&self) -> &str {
        if !self.text.is_empty() {
            &self.text
        } else {
            &self.content_desc
        }
    }
}

pub fn parse_ui_nodes(xml: &str) -> Result<Vec<UiNode>, String> {
    let doc =
        roxmltree::Document::parse(xml).map_err(|e| format!("invalid uiautomator XML: {e}"))?;
    Ok(doc
        .descendants()
        .filter(|n| n.is_element() && n.has_tag_name("node"))
        .map(|n| UiNode {
            text: n.attribute("text").unwrap_or("").to_string(),
            content_desc: n.attribute("content-desc").unwrap_or("").to_string(),
            enabled: n.attribute("enabled").unwrap_or("").to_string(),
            bounds: n.attribute("bounds").unwrap_or("").to_string(),
        })
        .collect())
}

pub fn tap_coordinates(bounds: &str) -> Result<(i64, i64), String> {
    let re = Regex::new(r"\A\[(\d+),(\d+)\]\[(\d+),(\d+)\]\z").unwrap();
    let Some(caps) = re.captures(bounds) else {
        return Err("Picker control has invalid bounds".to_string());
    };
    let x1: i64 = caps[1].parse().map_err(|_| "Picker control has invalid bounds")?;
    let y1: i64 = caps[2].parse().map_err(|_| "Picker control has invalid bounds")?;
    let x2: i64 = caps[3].parse().map_err(|_| "Picker control has invalid bounds")?;
    let y2: i64 = caps[4].parse().map_err(|_| "Picker control has invalid bounds")?;
    Ok(((x1 + x2) / 2, (y1 + y2) / 2))
}

pub trait AdbDriver {
    fn adb(&mut self, args: &[&str]) -> Result<String, String>;
    fn dump(&mut self) -> Result<String, String> {
        self.adb(&["shell", "uiautomator", "dump", "/sdcard/sshboss-ui.xml"])?;
        self.adb(&["exec-out", "cat", "/sdcard/sshboss-ui.xml"])
    }
    fn click(&mut self, node: &UiNode) -> Result<(), String> {
        let (x, y) = tap_coordinates(&node.bounds)?;
        let xs = x.to_string();
        let ys = y.to_string();
        self.adb(&["shell", "input", "tap", &xs, &ys])?;
        Ok(())
    }
    fn sleep(&mut self, duration: Duration);
}

pub struct ProcessAdbDriver;

impl AdbDriver for ProcessAdbDriver {
    fn adb(&mut self, args: &[&str]) -> Result<String, String> {
        let out = run_checked_captured(
            "adb",
            args,
            |_| {},
            |error| format!("failed to execute adb: {error}"),
            |out| {
                let stderr = String::from_utf8_lossy(&out.stderr);
                format!(
                    "adb {:?} exited with {}: {}",
                    args,
                    out.status,
                    stderr.trim()
                )
            },
        )?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

pub fn anr_dialog(nodes: &[UiNode]) -> Option<(String, UiNode)> {
    for node in nodes {
        let label = node.label();
        if label.ends_with(ANR_TEXT) {
            return Some((label.to_string(), node.clone()));
        }
    }
    None
}

pub fn wanted_next(visited_folder: bool, used: bool) -> &'static str {
    if !visited_folder {
        "the route to the fixture folder: 'SSHBoss-Ungranted-Smoke', or 'Documents', or 'Internal storage', or the navigation drawer"
    } else if !used {
        "an enabled 'Use this folder'"
    } else {
        "'Allow', which is what grants the fixture folder"
    }
}

pub fn describe_screen(entries: &[(String, String)]) -> Vec<String> {
    if entries.is_empty() {
        return vec!["    (nothing on that screen had a label at all)".to_string()];
    }
    entries
        .iter()
        .map(|(text, bounds)| {
            if bounds.is_empty() {
                format!("    {text}")
            } else {
                format!("    {text} at {bounds}")
            }
        })
        .collect()
}

pub fn trailing_repeats(history: &[Vec<(String, String)>]) -> usize {
    let Some(last) = history.last() else {
        return 0;
    };
    let mut repeats = 1usize;
    for earlier in history[..history.len() - 1].iter().rev() {
        if earlier != last {
            break;
        }
        repeats += 1;
    }
    repeats
}

fn matching<'a>(nodes: &'a [UiNode], labels: &[&str]) -> Option<&'a UiNode> {
    nodes.iter().find(|n| {
        labels.contains(&n.text.as_str()) || labels.contains(&n.content_desc.as_str())
    })
}

pub fn select_saf_folder_with<D: AdbDriver, W1: Write, W2: Write>(
    driver: &mut D,
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    let mut visited_folder = false;
    let mut used = false;
    let mut history: Vec<Vec<(String, String)>> = Vec::new();
    let mut system_waits = 0usize;
    let mut other_anr: BTreeMap<String, usize> = BTreeMap::new();
    let mut unanswerable: Option<(String, Vec<String>)> = None;
    let mut screens = 0usize;
    let mut polls = 0usize;
    let mut answers = 0usize;
    let mut gave_up_on_dialog: Option<(String, usize)> = None;
    let started = Instant::now();

    while polls < PICKER_POLLS {
        driver.sleep(Duration::from_secs(1));
        let nodes = match driver.dump().and_then(|raw| parse_ui_nodes(&raw)) {
            Ok(n) => n,
            Err(_) => {
                polls += 1;
                continue;
            }
        };
        screens += 1;
        history.push(
            nodes
                .iter()
                .filter(|n| !n.label().is_empty())
                .map(|n| (n.label().to_string(), n.bounds.clone()))
                .collect(),
        );

        if let Some((label, _dialog)) = anr_dialog(&nodes) {
            if let Some(wait) = matching(&nodes, &["Wait", "WAIT"]) {
                if answers < ANR_ANSWERS {
                    if let Err(e) = driver.click(wait) {
                        let _ = writeln!(stderr, "{e}");
                        return 1;
                    }
                    answers += 1;
                    if label == "Process system isn't responding" {
                        system_waits += 1;
                    } else {
                        *other_anr.entry(label).or_insert(0) += 1;
                    }
                    continue;
                }
                gave_up_on_dialog = Some((label, answers));
                break;
            }
            let buttons: Vec<String> = nodes
                .iter()
                .filter(|n| !n.label().is_empty())
                .map(|n| n.label().to_string())
                .collect();
            unanswerable = Some((label, buttons));
        }

        if used {
            if let Some(allow) = matching(&nodes, &["Allow", "ALLOW"]) {
                if let Err(e) = driver.click(allow) {
                    let _ = writeln!(stderr, "{e}");
                    return 1;
                }
                let _ = writeln!(stdout, "Granted fixture folder via Android DocumentsUI");
                return 0;
            }
        }
        if visited_folder {
            if let Some(use_btn) = matching(&nodes, &["Use this folder", "USE THIS FOLDER"]) {
                if use_btn.enabled == "true" {
                    if let Err(e) = driver.click(use_btn) {
                        let _ = writeln!(stderr, "{e}");
                        return 1;
                    }
                    used = true;
                    continue;
                }
            }
        }
        if let Some(folder) = matching(&nodes, &["SSHBoss-Ungranted-Smoke"]) {
            if let Err(e) = driver.click(folder) {
                let _ = writeln!(stderr, "{e}");
                return 1;
            }
            visited_folder = true;
            continue;
        }
        if let Some(docs) = matching(&nodes, &["Documents"]) {
            if let Err(e) = driver.click(docs) {
                let _ = writeln!(stderr, "{e}");
                return 1;
            }
            continue;
        }
        if let Some(storage) = matching(
            &nodes,
            &["Internal storage", "sdk_gphone64_x86_64", "sdk_gphone64_arm64"],
        ) {
            if let Err(e) = driver.click(storage) {
                let _ = writeln!(stderr, "{e}");
                return 1;
            }
            continue;
        }
        if let Some(menu) = matching(&nodes, &["Show roots", "Open navigation drawer", "Browse"]) {
            if let Err(e) = driver.click(menu) {
                let _ = writeln!(stderr, "{e}");
                return 1;
            }
            continue;
        }
        polls += 1;
    }

    let waited = started.elapsed().as_secs_f64();
    let dumps_note = if screens != polls {
        format!(" ({screens} dumps)")
    } else {
        String::new()
    };
    let _ = writeln!(
        stderr,
        "Could not select the test SAF folder: {polls} picker screens{dumps_note} in {waited:.0}s, still waiting for {}.",
        wanted_next(visited_folder, used)
    );
    let reached = if visited_folder {
        "the fixture folder"
    } else {
        "the picker root"
    };
    let confirmed = if used { " and confirmed the folder" } else { "" };
    let _ = writeln!(stderr, "  reached: {reached}{confirmed}");
    if system_waits > 0 || !other_anr.is_empty() {
        let mut answered = Vec::new();
        if system_waits > 0 {
            answered.push(format!("{system_waits} system ANR"));
        }
        for (label, count) in &other_anr {
            answered.push(format!("{count} x {label}"));
        }
        let _ = writeln!(stderr, "  answered with Wait: {}", answered.join(", "));
    }
    if let Some((label, answered)) = gave_up_on_dialog {
        let _ = writeln!(
            stderr,
            "  the emulator was still showing '{label}' after {answered} answers with Wait, so it was the emulator that ended the run, not the picker: this driver never taps Close app"
        );
    }
    if let Some((label, buttons)) = unanswerable {
        let _ = writeln!(
            stderr,
            "  the screen is showing '{label}' with {buttons:?}, which this driver has no answer for: it taps Wait and never Close app, so an emulator that stops offering Wait ends the run rather than the picker"
        );
    }
    let repeats = trailing_repeats(&history);
    if repeats > 1 {
        let _ = writeln!(
            stderr,
            "  the last screen had already been seen {repeats} times unchanged, so nothing was arriving"
        );
    }
    let _ = writeln!(stderr, "  the last screen showed:");
    let last_entries = history.last().map(Vec::as_slice).unwrap_or(&[]);
    for line in describe_screen(last_entries) {
        let _ = writeln!(stderr, "{line}");
    }
    1
}

pub fn run_select_saf_folder() -> i32 {
    let mut driver = ProcessAdbDriver;
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    select_saf_folder_with(&mut driver, &mut out, &mut err)
}

fn find_enabled<'a>(nodes: &'a [UiNode], words: &[&str]) -> Option<&'a UiNode> {
    nodes.iter().find(|n| {
        let up = n.label().to_ascii_uppercase();
        n.enabled == "true" && words.contains(&up.as_str())
    })
}

pub fn enroll_emulator_fingerprint_with<D: AdbDriver, W: Write>(
    driver: &mut D,
    additional: bool,
    stdout: &mut W,
) -> Result<(), String> {
    driver.adb(&["shell", "settings", "put", "system", "screen_off_timeout", "1800000"])?;
    driver.adb(&["shell", "svc", "power", "stayon", "true"])?;
    if !additional {
        driver.adb(&["shell", "locksettings", "set-pin", "1234"])?;
    }
    driver.sleep(Duration::from_secs(3));
    driver.adb(&["shell", "input", "keyevent", "224"])?;
    driver.adb(&["shell", "input", "swipe", "160", "550", "160", "100", "300"])?;
    driver.sleep(Duration::from_secs(2));
    driver.adb(&["shell", "input", "text", "1234"])?;
    driver.adb(&["shell", "input", "keyevent", "66"])?;
    driver.sleep(Duration::from_secs(3));
    driver.adb(&["shell", "am", "start", "-a", "android.settings.FINGERPRINT_ENROLL"])?;

    let mut history: Vec<Vec<String>> = Vec::new();
    let mut polls = 0usize;
    let mut anr_answers = 0usize;
    while polls < 65 {
        driver.sleep(Duration::from_secs(1));
        let Ok(nodes) = driver.dump().and_then(|raw| parse_ui_nodes(&raw)) else {
            polls += 1;
            continue;
        };
        let labels: Vec<String> = nodes
            .iter()
            .map(|n| n.label())
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        history.push(labels.clone());

        if labels
            .iter()
            .any(|l| l.to_ascii_lowercase().contains(ANR_TEXT))
            && anr_answers < ANR_ANSWERS
        {
            if let Some(wait_btn) = matching(&nodes, &["Wait", "WAIT"]) {
                driver.click(wait_btn)?;
                anr_answers += 1;
                continue;
            }
        }
        polls += 1;

        if labels.iter().any(|l| {
            l.contains("Re-enter your PIN") || l.contains("Enter your PIN") || l == "Enter PIN"
        }) {
            driver.adb(&["shell", "input", "text", "1234"])?;
            driver.adb(&["shell", "input", "keyevent", "66"])?;
            continue;
        }
        if let Some(done) = find_enabled(&nodes, &["DONE"]) {
            driver.click(done)?;
            let _ = writeln!(stdout, "Enrolled emulator fingerprint");
            return Ok(());
        }
        if let Some(button) = find_enabled(
            &nodes,
            &[
                "MORE",
                "I AGREE",
                "AGREE",
                "CONTINUE",
                "NEXT",
                "GOT IT",
                "ADD FINGERPRINT",
                "ADD ANOTHER",
            ],
        ) {
            driver.click(button)?;
            continue;
        }
        if labels.iter().any(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("finger") || low.contains("sensor")
        }) {
            driver.adb(&["emu", "finger", "touch", if additional { "2" } else { "1" }])?;
            continue;
        }
    }
    let tail_start = history.len().saturating_sub(12);
    Err(format!(
        "Could not enroll emulator fingerprint; recent screens: {:?}",
        &history[tail_start..]
    ))
}

pub fn run_enroll_emulator_fingerprint(args: &[String]) -> Result<(), String> {
    let mut additional = false;
    for arg in args {
        match arg.as_str() {
            "--additional" => additional = true,
            other => return Err(format!("unknown android-enroll-emulator-fingerprint flag: {other}")),
        }
    }
    let mut driver = ProcessAdbDriver;
    let mut out = std::io::stdout();
    enroll_emulator_fingerprint_with(&mut driver, additional, &mut out)
}

pub fn confirm_emulator_biometric_with<D: AdbDriver, W: Write>(
    driver: &mut D,
    fingerprint: &str,
    stdout: &mut W,
) -> Result<(), String> {
    if !matches!(fingerprint, "1" | "2") {
        return Err(format!(
            "fingerprint must be '1' or '2', got {fingerprint:?}"
        ));
    }
    let mut history: Vec<Vec<String>> = Vec::new();
    let mut polls = 0usize;
    let mut anr_answers = 0usize;
    while polls < 45 {
        let Ok(nodes) = driver.dump().and_then(|raw| parse_ui_nodes(&raw)) else {
            polls += 1;
            driver.sleep(Duration::from_secs(1));
            continue;
        };
        let labels: Vec<String> = nodes
            .iter()
            .map(|n| n.label())
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        history.push(labels.clone());

        if labels
            .iter()
            .any(|l| l.to_ascii_lowercase().contains(ANR_TEXT))
            && anr_answers < ANR_ANSWERS
        {
            if let Some(wait_btn) = matching(&nodes, &["Wait", "WAIT"]) {
                driver.click(wait_btn)?;
                anr_answers += 1;
                driver.sleep(Duration::from_millis(500));
                continue;
            }
        }
        polls += 1;
        if let Some(got_it) = nodes
            .iter()
            .find(|n| n.text.to_ascii_lowercase() == "got it")
        {
            driver.click(got_it)?;
            continue;
        }
        if labels
            .iter()
            .any(|l| l.to_ascii_lowercase() == "use password")
        {
            driver.adb(&["emu", "finger", "touch", fingerprint])?;
            let _ = writeln!(stdout, "Sent emulator fingerprint to the native prompt");
            return Ok(());
        }
        driver.sleep(Duration::from_secs(1));
    }
    let tail_start = history.len().saturating_sub(5);
    Err(format!(
        "Biometric prompt did not appear: {:?}",
        &history[tail_start..]
    ))
}

pub fn run_confirm_emulator_biometric(args: &[String]) -> Result<(), String> {
    if args.len() != 1 {
        return Err("Usage: sshboss-xtask android-confirm-emulator-biometric <1|2>".to_string());
    }
    let mut driver = ProcessAdbDriver;
    let mut out = std::io::stdout();
    confirm_emulator_biometric_with(&mut driver, &args[0], &mut out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo_root;

    struct MockAdb {
        screens: Vec<String>,
        calls: Vec<Vec<String>>,
        clicks: Vec<String>,
    }

    impl MockAdb {
        fn new(screens: Vec<String>) -> Self {
            Self {
                screens,
                calls: Vec::new(),
                clicks: Vec::new(),
            }
        }
    }

    impl AdbDriver for MockAdb {
        fn adb(&mut self, args: &[&str]) -> Result<String, String> {
            self.calls
                .push(args.iter().map(|s| (*s).to_string()).collect());
            Ok(String::new())
        }

        fn dump(&mut self) -> Result<String, String> {
            if self.screens.is_empty() {
                return Err("no more mock screens".to_string());
            }
            if self.screens.len() > 1 {
                Ok(self.screens.remove(0))
            } else {
                Ok(self.screens[0].clone())
            }
        }

        fn click(&mut self, node: &UiNode) -> Result<(), String> {
            let _ = tap_coordinates(&node.bounds)?;
            self.clicks.push(node.text.clone());
            Ok(())
        }

        fn sleep(&mut self, _duration: Duration) {}
    }

    fn screen(label: &str, enabled: &str) -> String {
        format!(
            "<hierarchy><node text=\"{label}\" enabled=\"{enabled}\" bounds=\"[0,0][100,100]\" /></hierarchy>"
        )
    }

    fn multi_screen(labels: &[&str]) -> String {
        let mut s = String::from("<hierarchy>");
        for label in labels {
            s.push_str(&format!(
                "<node text=\"{label}\" enabled=\"true\" bounds=\"[0,0][100,100]\" />"
            ));
        }
        s.push_str("</hierarchy>");
        s
    }

    fn anr(what: &str, buttons: &[&str]) -> String {
        let mut s = format!("<hierarchy><node text=\"{what} isn't responding\" />");
        for label in buttons {
            s.push_str(&format!(
                "<node text=\"{label}\" bounds=\"[40,246][280,292]\" />"
            ));
        }
        s.push_str("</hierarchy>");
        s
    }

    fn give_up(screens: Vec<String>) -> (String, Vec<String>) {
        let mut driver = MockAdb::new(screens);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = select_saf_folder_with(&mut driver, &mut out, &mut err);
        assert_eq!(code, 1);
        (String::from_utf8(err).unwrap(), driver.clicks)
    }

    #[test]
    fn test_navigates_leaf_controls_and_accepts_uppercase_confirmation() {
        let mut driver = MockAdb::new(vec![
            screen("Documents", "true"),
            screen("SSHBoss-Ungranted-Smoke", "true"),
            screen("USE THIS FOLDER", "true"),
            screen("ALLOW", "true"),
        ]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(select_saf_folder_with(&mut driver, &mut out, &mut err), 0);
        assert_eq!(
            driver.clicks,
            vec!["Documents", "SSHBoss-Ungranted-Smoke", "USE THIS FOLDER", "ALLOW"]
        );
    }

    #[test]
    fn test_waits_for_transient_android_system_anr_before_navigating() {
        let anr_xml = "<hierarchy><node text=\"Process system isn't responding\" /><node text=\"Wait\" bounds=\"[0,0][100,100]\" /></hierarchy>".to_string();
        let mut driver = MockAdb::new(vec![
            anr_xml,
            screen("Documents", "true"),
            screen("SSHBoss-Ungranted-Smoke", "true"),
            screen("USE THIS FOLDER", "true"),
            screen("ALLOW", "true"),
        ]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(select_saf_folder_with(&mut driver, &mut out, &mut err), 0);
        assert_eq!(
            driver.clicks,
            vec![
                "Wait",
                "Documents",
                "SSHBoss-Ungranted-Smoke",
                "USE THIS FOLDER",
                "ALLOW"
            ]
        );
    }

    #[test]
    fn test_giving_up_names_the_screen_that_never_arrived() {
        let (report, selected) = give_up(vec![anr("Pixel Launcher", &["Wait"])]);
        assert!(report.contains("still waiting for the route to the fixture folder"));
        assert!(report.contains("'SSHBoss-Ungranted-Smoke'"));
        assert!(selected.iter().all(|s| s == "Wait") && !selected.is_empty());
        assert!(report.contains("Pixel Launcher isn't responding"));
        assert!(report.contains("answered with Wait:"));
        assert!(report.contains("x Pixel Launcher isn't responding"));
        assert!(report.contains("already been seen"));
        assert!(report.contains("the last screen showed"));
        assert!(report.contains("0 picker screens ("));
        assert!(
            report.contains("still showing 'Pixel Launcher isn't responding' after 90 answers")
        );
    }

    #[test]
    fn test_a_launcher_anr_that_outlasts_the_picker_budget_does_not_spend_it() {
        let mut screens = vec![anr("Pixel Launcher", &["Wait"]); 60];
        screens.extend([
            screen("Documents", "true"),
            screen("SSHBoss-Ungranted-Smoke", "true"),
            screen("USE THIS FOLDER", "true"),
            screen("ALLOW", "true"),
        ]);
        let mut driver = MockAdb::new(screens);
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(select_saf_folder_with(&mut driver, &mut out, &mut err), 0);
        assert_eq!(
            driver.clicks.iter().filter(|s| s.as_str() == "Wait").count(),
            60
        );
        assert_eq!(
            &driver.clicks[driver.clicks.len() - 4..],
            &["Documents", "SSHBoss-Ungranted-Smoke", "USE THIS FOLDER", "ALLOW"]
        );
    }

    #[test]
    fn test_answering_dialogs_forever_is_still_bounded() {
        let (report, selected) = give_up(vec![anr("Pixel Launcher", &["Wait"])]);
        assert_eq!(selected.len(), ANR_ANSWERS);
        assert!(report.contains("it was the emulator that ended the run, not the picker"));
    }

    #[test]
    fn test_a_dialog_with_no_wait_button_is_named_as_what_ended_the_run() {
        let (report, selected) = give_up(vec![anr("Pixel Launcher", &["Close app"])]);
        assert!(selected.is_empty(), "Close app kills the launcher; it is never tapped");
        assert!(report.contains("which this driver has no answer for"));
        assert!(report.contains("Close app"));
        assert!(report.contains("still waiting for the route to the fixture folder"));
    }

    #[test]
    fn test_giving_up_after_the_folder_names_the_confirmation_it_never_got() {
        let (report, selected) = give_up(vec![
            screen("Documents", "true"),
            screen("SSHBoss-Ungranted-Smoke", "true"),
            screen("USE THIS FOLDER", "false"),
        ]);
        assert_eq!(selected, vec!["Documents", "SSHBoss-Ungranted-Smoke"]);
        assert!(report.contains("still waiting for an enabled 'Use this folder'"));
        assert!(report.contains("reached: the fixture folder"));
    }

    #[test]
    fn test_giving_up_after_confirming_names_the_grant_it_never_got() {
        let (report, selected) = give_up(vec![
            screen("Documents", "true"),
            screen("SSHBoss-Ungranted-Smoke", "true"),
            screen("USE THIS FOLDER", "true"),
            screen("Something else entirely", "true"),
        ]);
        assert_eq!(
            selected,
            vec!["Documents", "SSHBoss-Ungranted-Smoke", "USE THIS FOLDER"]
        );
        assert!(report.contains("still waiting for 'Allow', which is what grants the fixture folder"));
        assert!(report.contains("and confirmed the folder"));
    }

    #[test]
    fn test_the_system_anr_is_counted_separately_from_any_other() {
        let (report, selected) = give_up(vec![
            anr("Process system", &["Wait"]),
            anr("Pixel Launcher", &["Wait"]),
        ]);
        assert!(selected.iter().all(|s| s == "Wait") && !selected.is_empty());
        assert!(report.contains("answered with Wait: 1 system ANR"));
        assert!(report.contains("x Pixel Launcher isn't responding"));
    }

    #[test]
    fn test_emulator_enrollment_drives_leaf_buttons_and_fingerprint() {
        let mut driver = MockAdb::new(vec![
            multi_screen(&["Re-enter your PIN"]),
            multi_screen(&["MORE"]),
            multi_screen(&["Touch the sensor"]),
            multi_screen(&["DONE"]),
        ]);
        let mut out = Vec::new();
        enroll_emulator_fingerprint_with(&mut driver, false, &mut out).unwrap();
        assert_eq!(driver.clicks, vec!["MORE", "DONE"]);
        assert!(driver
            .calls
            .contains(&vec!["emu".into(), "finger".into(), "touch".into(), "1".into()]));
    }

    #[test]
    fn test_additional_enrollment_keeps_existing_pin_and_uses_new_fingerprint() {
        let mut driver = MockAdb::new(vec![
            multi_screen(&["Enter PIN"]),
            multi_screen(&["Touch the sensor"]),
            multi_screen(&["DONE"]),
        ]);
        let mut out = Vec::new();
        enroll_emulator_fingerprint_with(&mut driver, true, &mut out).unwrap();
        assert!(driver
            .calls
            .contains(&vec!["emu".into(), "finger".into(), "touch".into(), "2".into()]));
        assert!(!driver.calls.contains(&vec![
            "shell".into(),
            "locksettings".into(),
            "set-pin".into(),
            "1234".into()
        ]));
    }

    #[test]
    fn test_confirm_emulator_biometric_dismisses_got_it_and_touches_sensor() {
        let mut driver = MockAdb::new(vec![
            multi_screen(&["SSHBoss isn't responding", "Close app", "Wait"]),
            multi_screen(&["Got it"]),
            multi_screen(&["Verify identity", "Use password"]),
        ]);
        let mut out = Vec::new();
        confirm_emulator_biometric_with(&mut driver, "1", &mut out).unwrap();
        assert_eq!(driver.clicks, vec!["Wait", "Got it"]);
        assert!(driver
            .calls
            .contains(&vec!["emu".into(), "finger".into(), "touch".into(), "1".into()]));
    }

    #[test]
    fn test_repeated_anr_waits_do_not_exhaust_biometric_or_enroll_polls() {
        let mut screens = Vec::new();
        for _ in 0..35 {
            screens.push(multi_screen(&["SSHBoss isn't responding", "Close app", "Wait"]));
        }
        screens.push(multi_screen(&["Verify identity", "Use password"]));
        let mut bio_driver = MockAdb::new(screens);
        let mut bio_out = Vec::new();
        confirm_emulator_biometric_with(&mut bio_driver, "2", &mut bio_out).unwrap();
        assert_eq!(bio_driver.clicks.len(), 35);
        assert!(bio_driver
            .calls
            .contains(&vec!["emu".into(), "finger".into(), "touch".into(), "2".into()]));

        let mut enroll_screens = vec![
            multi_screen(&["System UI isn't responding", "Close app", "Wait"]),
            multi_screen(&["Touch the sensor"]),
            multi_screen(&["DONE"]),
        ];
        let mut enroll_driver = MockAdb::new(std::mem::take(&mut enroll_screens));
        let mut enroll_out = Vec::new();
        enroll_emulator_fingerprint_with(&mut enroll_driver, false, &mut enroll_out).unwrap();
        assert_eq!(enroll_driver.clicks, vec!["Wait", "DONE"]);
    }

    #[test]
    fn test_android_biometrics_use_per_operation_keystore_crypto_and_no_backup() {
        let root = repo_root();
        let kotlin = crate::read_text_lf(
            root.join("crates/sshboss-tauri/android/SSHBossAndroidPlugin.kt"),
        )
        .unwrap();
        for fragment in [
            "setUserAuthenticationRequired(true)",
            "AUTH_BIOMETRIC_STRONG",
            "setInvalidatedByBiometricEnrollment(true)",
            "BiometricPrompt.CryptoObject(cipher)",
            "activity.noBackupFilesDir",
        ] {
            assert!(kotlin.contains(fragment), "missing {fragment}");
        }
        let bio_start = kotlin.find("fun biometricCipher(").unwrap();
        // The biometric section used to end at the vault keystore lock;
        // #334 removed the device-bound vault keystore, so the next
        // command after `biometricCipher` is now `readClipboard`.
        let bio_end = kotlin.find("fun readClipboard(invoke: Invoke)").unwrap();
        let biometric = &kotlin[bio_start..bio_end];
        assert!(
            biometric.find("authenticated.updateAAD(biometricAad)").unwrap()
                > biometric.find("onAuthenticationSucceeded").unwrap()
        );
        let rust_host =
            crate::read_text_lf(root.join("crates/sshboss-platform/src/android_host.rs")).unwrap();
        for fragment in [
            "no_backup_dir.join(\"biometric-vault-v1\")",
            "write_durable_private_file(&self.credential_file, &envelope)",
        ] {
            assert!(rust_host.contains(fragment), "rust biometric store missing {fragment}");
        }
        let host = crate::read_text_lf(root.join("crates/sshboss-tauri/src/lib.rs")).unwrap();
        let unlock_start = host.find("pub async fn sshboss_biometric_unlock").unwrap();
        let unlock_end = host.find("pub async fn sshboss_biometric_disable").unwrap();
        let unlock = &host[unlock_start..unlock_end];
        assert!(unlock.contains("if !vault_is(&app, \"locked\")"));
        assert!(unlock.contains("unlock_vault(&app, &password)"));
        assert!(!unlock.contains("\"password\": password"));
    }
}
