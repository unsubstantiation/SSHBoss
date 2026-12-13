//! Desktop `.desktop` launcher generation and staged installation (`DESTDIR` + `PREFIX`).

use std::path::Path;

/// Render a `.desktop` entry pointing at `prefix/bin/sshboss-gui` (never `DESTDIR`).
pub fn render_desktop_entry(template: &str, prefix: &str) -> Result<String, String> {
    if !prefix.starts_with('/')
        || prefix
            .chars()
            .any(|c| (c as u32) < 32 || (c as u32) == 127)
    {
        return Err(
            "installation prefix must be absolute and contain no control characters".to_string(),
        );
    }
    let executable = format!("{}/bin/sshboss-gui", prefix.trim_end_matches('/'));
    // Exec values have two escaping layers: desktop-entry string escaping and
    // the quoted command-line grammar. Percent signs must not become field codes.
    let mut quoted = String::new();
    for ch in executable.chars() {
        match ch {
            '\\' | '"' | '`' | '$' => {
                quoted.push('\\');
                quoted.push(ch);
            }
            '%' => quoted.push_str("%%"),
            other => quoted.push(other),
        }
    }
    let mut exec_value = format!("\"{quoted}\"").replace('\\', "\\\\");
    // GIO checks the first Exec word for existence before expanding %%; a
    // literal percent in that word therefore makes a valid entry disappear.
    // env receives the absolute executable as an argument (never a PATH lookup).
    if executable.contains('%') {
        exec_value = format!("/usr/bin/env {exec_value}");
    }
    let try_exec = executable.replace('\\', "\\\\");
    if template.matches("\nExec=sshboss-gui %u\n").count() != 1
        || template.matches("\nTryExec=sshboss-gui\n").count() != 1
    {
        return Err("desktop entry template has unexpected launcher fields".to_string());
    }
    let result = template.replace(
        "\nExec=sshboss-gui %u\n",
        &format!("\nExec={exec_value} %u\n"),
    );
    Ok(result.replace("\nTryExec=sshboss-gui\n", &format!("\nTryExec={try_exec}\n")))
}

/// Write `<destdir><prefix>/share/applications/sshboss.desktop` with mode `0644`.
pub fn install_desktop_entry(template: &Path, prefix: &str, destdir: &str) -> Result<(), String> {
    let raw = crate::read_text_lf(template)
        .map_err(|e| format!("failed to read {}: {e}", template.display()))?;
    let content = render_desktop_entry(&raw, prefix)?;
    let destination =
        Path::new(&format!("{destdir}{prefix}")).join("share/applications/sshboss.desktop");
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    std::fs::write(&destination, content)
        .map_err(|e| format!("failed to write {}: {e}", destination.display()))?;
    sshboss_platform::terminal::set_local_permissions(&destination, 0o644)
        .map_err(|e| format!("failed to set permissions on {}: {e}", destination.display()))?;
    Ok(())
}

/// Install `sshboss-gui`, its prefix-bound `.desktop` entry, and Linux icon assets
/// into `<destdir><prefix>` (defaulting `prefix` to `$HOME/.local`).
pub fn install_linux_prefix(
    root: &Path,
    prefix: Option<&str>,
    destdir: &str,
) -> Result<(), String> {
    let default_prefix;
    let effective_prefix = match prefix {
        Some(p) if !p.is_empty() => p,
        _ => {
            let home = std::env::var("HOME")
                .map_err(|_| "HOME is not set; pass --prefix explicitly".to_string())?;
            if home.is_empty() {
                return Err("HOME is empty; pass --prefix explicitly".to_string());
            }
            default_prefix = format!("{}/.local", home.trim_end_matches('/'));
            default_prefix.as_str()
        }
    };

    let stage_root = Path::new(&format!("{destdir}{effective_prefix}")).to_path_buf();
    let src_bin = root.join("target/release/sshboss-gui");
    if !src_bin.is_file() {
        return Err(format!(
            "missing release binary {}; build sshboss-tauri first",
            src_bin.display()
        ));
    }

    let copy_asset = |src: &Path, dst: &Path, mode: u32| -> Result<(), String> {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        std::fs::copy(src, dst).map_err(|e| {
            format!(
                "failed to copy {} -> {}: {e}",
                src.display(),
                dst.display()
            )
        })?;
        sshboss_platform::terminal::set_local_permissions(dst, mode)
            .map_err(|e| format!("failed to set permissions on {}: {e}", dst.display()))?;
        Ok(())
    };

    copy_asset(&src_bin, &stage_root.join("bin/sshboss-gui"), 0o755)?;
    install_desktop_entry(&root.join("debian/sshboss.desktop"), effective_prefix, destdir)?;
    copy_asset(
        &root.join("debian/sshboss.png"),
        &stage_root.join("share/pixmaps/sshboss.png"),
        0o644,
    )?;
    for (src_rel, size_dir) in [
        ("crates/sshboss-tauri/icons/16x16.png", "16x16"),
        ("crates/sshboss-tauri/icons/24x24.png", "24x24"),
        ("crates/sshboss-tauri/icons/32x32.png", "32x32"),
        ("crates/sshboss-tauri/icons/48x48.png", "48x48"),
        ("debian/sshboss.png", "64x64"),
        ("crates/sshboss-tauri/icons/128x128.png", "128x128"),
        ("crates/sshboss-tauri/icons/icon.png", "256x256"),
    ] {
        copy_asset(
            &root.join(src_rel),
            &stage_root.join(format!("share/icons/hicolor/{size_dir}/apps/sshboss.png")),
            0o644,
        )?;
    }
    copy_asset(
        &root.join("debian/sshboss.svg"),
        &stage_root.join("share/icons/hicolor/scalable/apps/sshboss.svg"),
        0o644,
    )?;
    if destdir.is_empty() {
        let hicolor_dir = stage_root.join("share/icons/hicolor");
        let _ = std::process::Command::new("gtk-update-icon-cache")
            .args(["-f", "-t", "-q"])
            .arg(&hicolor_dir)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_entry_rejects_relative_or_control_char_prefixes_and_escapes_specials() {
        let template = "[Desktop Entry]\nName=SSHBoss\nExec=sshboss-gui %u\nTryExec=sshboss-gui\n";
        assert!(render_desktop_entry(template, "relative/prefix").is_err());
        assert!(render_desktop_entry(template, "/opt/bad\nprefix").is_err());

        let special = render_desktop_entry(
            template,
            "/opt/prefix % space \"quote\" $dollar \\backslash",
        )
        .unwrap();
        assert!(special.contains("Exec=/usr/bin/env \""));
        assert!(special.contains("%%"));
        assert!(special.contains(" %u\n"));
        assert!(special.contains(
            "TryExec=/opt/prefix % space \"quote\" $dollar \\\\backslash/bin/sshboss-gui\n"
        ));
    }
}
