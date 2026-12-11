//! Remote file editing workflow (`edit [-force] [-keep] [-binary] [-editor=CMD]
//! [-eol=preserve|lf|crlf] [-encoding=NAME] [-monitor[=PASSES]] <remotefile>`).

use std::path::{Path, PathBuf};

use sshboss_platform::create_private_dir;
use sshboss_platform::terminal::{
    clear_interrupted, install_cli_signal_handlers, is_interrupted, resolve_default_editor,
    restore_default_signal_handlers, spawn_editor_process,
};
use sshboss_proto::RemoteSession;

use crate::text_mode::{
    EolStyle, convert_eol_bytes, decode_to_utf8_strict, encode_from_utf8_strict, is_utf16_label,
    looks_like_text, uses_pure_crlf,
};
use crate::transfer::{TransferFlags, download_single_file, upload_single_file};
use crate::xml_log::SessionLogger;

#[derive(Debug, Clone)]
pub struct EditOptions {
    pub editor: String,
    pub max_size: u64,
    pub force: bool,
    pub keep_temp_file: bool,
    pub allow_binary: bool,
    /// `"preserve"` (default), `"lf"`, or `"crlf"`.
    pub eol: String,
    /// Optional legacy character encoding (`""` / `"utf-8"` default, or e.g. `"iso-8859-1"`).
    pub encoding: String,
    pub monitor: bool,
    pub monitor_passes: u32,
    pub monitor_interval_ms: u64,
    pub confirm_upload: bool,
    /// The user acknowledged the staged SFTP publish for the save (the
    /// console's `option sftpriskypublish on`, the same acknowledgement a
    /// `put` needs). Without it a save over SFTP or FTP of a file that
    /// already exists is refused by the upload guard, exactly as a `put`
    /// would be: the edit's change check reads the time of day, which is
    /// not an ownership proof.
    pub sftp_risky_publish: bool,
    /// The same acknowledgement for FTP(S) sessions, whose uploads have
    /// their own staged mode: the engine refuses the SFTP flag there by
    /// name, so the editor needs one of its own.
    pub ftp_risky_publish: bool,
}

impl Default for EditOptions {
    fn default() -> Self {
        Self {
            editor: String::new(),
            max_size: 16 * 1024 * 1024,
            force: false,
            keep_temp_file: false,
            allow_binary: false,
            eol: "preserve".to_string(),
            encoding: String::new(),
            monitor: false,
            monitor_passes: 0,
            monitor_interval_ms: 50,
            confirm_upload: false,
            sftp_risky_publish: false,
            ftp_risky_publish: false,
        }
    }
}

fn sanitize_for_temp_name(remote_path: &str) -> String {
    let mut out = String::new();
    for c in remote_path.chars() {
        let safe = c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
        out.push(if safe { c } else { '_' });
    }
    if out.len() > 64 {
        out = out[out.len() - 64..].to_string();
    }
    if out.is_empty() || out == "." || out == ".." {
        "file".to_string()
    } else {
        out
    }
}

/// The bytes an edited file uploads with, before any of them leave the machine.
///
/// `-eol=lf|crlf` names the line endings; anything else - `preserve`, an
/// unrecognized value - keeps the endings the remote file arrived with, which is
/// why the caller passes what it downloaded rather than guessing again. A BOM the
/// remote file carried is put back on bytes the editor saved without one, and
/// `-encoding=` re-encodes from UTF-8 into the named legacy encoding. This is the
/// whole pre-upload policy, and it needs no editor, no shell and no server, so it
/// is the part of `edit` every platform can cite: the end-to-end case beside it
/// spawns a real editor, through the platform's editor double, and is
/// `#[cfg(any(unix, windows))]`.
fn encode_edited_bytes(
    raw_local: &[u8],
    eol: &str,
    encoding: &str,
    original_was_crlf: bool,
    had_utf8_bom: bool,
) -> Result<Vec<u8>, String> {
    let target_eol = match eol {
        "lf" => Some(EolStyle::Lf),
        "crlf" => Some(EolStyle::Crlf),
        _ => {
            if original_was_crlf {
                Some(EolStyle::Crlf)
            } else {
                None
            }
        }
    };
    let eol_adjusted = if let Some(style) = target_eol {
        convert_eol_bytes(raw_local, style)
    } else {
        raw_local.to_vec()
    };
    if !encoding.trim().is_empty() {
        let utf8_str = std::str::from_utf8(&eol_adjusted)
            .map_err(|e| format!("Edited file is not valid UTF-8 for re-encoding: {e}"))?;
        encode_from_utf8_strict(utf8_str, encoding.trim(), had_utf8_bom)
    } else if had_utf8_bom && !eol_adjusted.starts_with(b"\xEF\xBB\xBF") {
        let mut with_bom = Vec::with_capacity(3 + eol_adjusted.len());
        with_bom.extend_from_slice(b"\xEF\xBB\xBF");
        with_bom.extend_from_slice(&eol_adjusted);
        Ok(with_bom)
    } else {
        Ok(eol_adjusted)
    }
}

/// Runs the `edit` workflow on `remote_path`, printing status messages via `on_status`.
pub async fn edit_remote_file<F>(
    session: &dyn RemoteSession,
    remote_path: &str,
    opts: &EditOptions,
    logger: &mut SessionLogger,
    mut on_status: F,
) -> Result<(), String>
where
    F: FnMut(&str),
{
    let editor_cmd = resolve_default_editor(&opts.editor)?;
    let info = session
        .stat(remote_path)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Remote file '{remote_path}' does not exist."))?;
    if info.is_dir {
        return Err(format!("'{remote_path}' is a directory and cannot be edited."));
    }
    if !opts.force && opts.max_size > 0 && info.size > opts.max_size {
        return Err(format!(
            "'{remote_path}' is {} bytes, which exceeds 'editmaxsize' ({} bytes); pass '-force' to edit anyway.",
            info.size, opts.max_size
        ));
    }

    let seq = {
        static EDIT_WORK_DIR_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        EDIT_WORK_DIR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    };
    let work_dir = std::env::temp_dir().join(format!(
        "sshboss-edit-{}-{}-{seq}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    create_private_dir(&work_dir).map_err(|e| format!("Cannot create temporary edit dir: {e}"))?;
    let temp_path: PathBuf = work_dir.join(sanitize_for_temp_name(remote_path));

    let dl_flags = TransferFlags {
        preserve_time: false,
        ..TransferFlags::default()
    };
    download_single_file(
        session,
        remote_path,
        Some(&info),
        &temp_path,
        &dl_flags,
        logger,
        None,
    )
    .await?;

    let original_wire_bytes = std::fs::read(&temp_path).map_err(|e| {
        cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
        format!("Cannot read downloaded file '{}': {e}", temp_path.display())
    })?;

    let explicit_encoding = opts.encoding.trim();
    // UTF-16 is the one encoding family in which NUL bytes are the text itself
    // (`\r\n` on the wire is `0D 00 0A 00`), so a raw-byte "has a NUL"
    // heuristic cannot tell its text from binary: given an explicit UTF-16
    // encoding, the strict decode below decides instead - it succeeds and the
    // file is text in that encoding, or it fails and the error names the
    // encoding. Every other explicit encoding keeps the heuristic, because in
    // those a NUL is a NUL (audit 6908e41, M4).
    let utf16_explicit = is_utf16_label(explicit_encoding);
    if !opts.allow_binary && !utf16_explicit && !looks_like_text(&original_wire_bytes) {
        cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
        return Err(format!(
            "'{remote_path}' appears to be a binary file (contains NUL bytes); pass '-binary' to edit anyway."
        ));
    }

    let decoded_explicit = if explicit_encoding.is_empty() {
        None
    } else {
        Some(
            decode_to_utf8_strict(&original_wire_bytes, explicit_encoding)
                .inspect_err(|_| cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file))?,
        )
    };
    // The line-ending style is read from the decoded text whenever there is
    // one and from the bytes otherwise: for an 8-bit encoding the two agree,
    // and for UTF-16 only the text has `\r\n` as two adjacent bytes.
    let original_was_crlf = match &decoded_explicit {
        Some((text, _)) => uses_pure_crlf(text.as_bytes()),
        None => uses_pure_crlf(&original_wire_bytes),
    };
    let mut had_utf8_bom = false;
    let editor_initial_bytes = if let Some((utf8_text, bom)) = &decoded_explicit {
        had_utf8_bom = *bom;
        convert_eol_bytes(utf8_text.as_bytes(), EolStyle::Lf)
    } else if !opts.allow_binary {
        let body = if let Some(rest) = original_wire_bytes.strip_prefix(b"\xEF\xBB\xBF") {
            had_utf8_bom = true;
            rest
        } else {
            original_wire_bytes.as_slice()
        };
        if original_was_crlf {
            convert_eol_bytes(body, EolStyle::Lf)
        } else {
            body.to_vec()
        }
    } else {
        original_wire_bytes.clone()
    };

    if editor_initial_bytes != original_wire_bytes {
        std::fs::write(&temp_path, &editor_initial_bytes)
            .map_err(|e| format!("Cannot prepare editor file '{}': {e}", temp_path.display()))?;
    }

    let mut expected_remote_mtime = info.mtime;
    let mut last_uploaded_wire = original_wire_bytes;

    let mut child = spawn_editor_process(&editor_cmd, &temp_path).inspect_err(|_| {
        cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
    })?;

    if !opts.monitor {
        let status = child
            .wait()
            .map_err(|e| format!("Waiting for editor failed: {e}"))?;
        if !status.success() {
            cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
            return Err(format!(
                "Editor '{editor_cmd}' exited with status {}.",
                status.code().unwrap_or(1)
            ));
        }
    } else {
        // In `-monitor` mode, wait briefly if editor is a one-shot script or poll while running
        let _ = child.try_wait();
    }

    let encode_edited = |raw_local: &[u8]| {
        encode_edited_bytes(
            raw_local,
            &opts.eol,
            &opts.encoding,
            original_was_crlf,
            had_utf8_bom,
        )
    };

    let first_uploaded = upload_edited_if_changed(
        session,
        remote_path,
        &temp_path,
        &work_dir,
        opts.force,
        opts.sftp_risky_publish,
        opts.ftp_risky_publish,
        &encode_edited,
        &mut last_uploaded_wire,
        &mut expected_remote_mtime,
        logger,
    )
    .await?;
    if first_uploaded {
        on_status(&format!("Uploaded '{remote_path}'."));
    }

    if !opts.monitor {
        if !first_uploaded {
            on_status(&format!("No changes to upload; '{remote_path}' is unchanged."));
        }
        cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
        return Ok(());
    }

    struct MonitorSignalGuard;
    impl Drop for MonitorSignalGuard {
        fn drop(&mut self) {
            clear_interrupted();
            // The status channel belongs to the monitor loop that has just
            // ended; a disposition left installed outlives it and would swallow
            // Ctrl+C for the next command in this process.
            for problem in restore_default_signal_handlers() {
                eprintln!("Warning: {problem}");
            }
        }
    }
    // Without a handler the monitor loop polls a flag nothing ever sets, which
    // looks identical to a working monitor until the user presses Ctrl+C.
    for problem in install_cli_signal_handlers() {
        on_status(&format!("Warning: {problem}"));
    }
    clear_interrupted();
    let _sig_guard = MonitorSignalGuard;
    let target_passes = opts.monitor_passes.max(1);
    let mut completed_passes = u32::from(first_uploaded);
    let mut idle_polls = 0u32;
    on_status(&format!("Monitoring '{}' for local saves...", temp_path.display()));

    let mut monitor_err: Option<String> = None;
    while !is_interrupted() && completed_passes < target_passes {
        tokio::time::sleep(std::time::Duration::from_millis(
            opts.monitor_interval_ms.max(25),
        ))
        .await;
        match upload_edited_if_changed(
            session,
            remote_path,
            &temp_path,
            &work_dir,
            opts.force,
            opts.sftp_risky_publish,
            opts.ftp_risky_publish,
            &encode_edited,
            &mut last_uploaded_wire,
            &mut expected_remote_mtime,
            logger,
        )
        .await
        {
            Ok(true) => {
                on_status(&format!("Uploaded '{remote_path}'."));
                completed_passes += 1;
                idle_polls = 0;
            }
            Ok(false) => {
                idle_polls += 1;
                // If editor process already exited and no new saves arrive within ~10s, exit cleanly
                if child.try_wait().ok().flatten().is_some() && idle_polls > 200 {
                    break;
                }
            }
            Err(e) => {
                monitor_err = Some(e);
                break;
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    if let Some(e) = monitor_err {
        return Err(e);
    }
    cleanup_temp(&temp_path, &work_dir, opts.keep_temp_file);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upload_edited_if_changed<E>(
    session: &dyn RemoteSession,
    remote_path: &str,
    temp_path: &Path,
    work_dir: &Path,
    force: bool,
    sftp_risky_publish: bool,
    ftp_risky_publish: bool,
    encode_edited: &E,
    last_wire: &mut Vec<u8>,
    exp_mtime: &mut i64,
    logger: &mut SessionLogger,
) -> Result<bool, String>
where
    E: Fn(&[u8]) -> Result<Vec<u8>, String>,
{
    let cur_local = std::fs::read(temp_path)
        .map_err(|e| format!("Cannot read edited file '{}': {e}", temp_path.display()))?;
    let cur_wire = encode_edited(&cur_local)?;
    if cur_wire == *last_wire {
        return Ok(false);
    }

    let now_stat = session
        .stat(remote_path)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            format!(
                "'{remote_path}' no longer exists; the edited copy is kept at '{}'.",
                temp_path.display()
            )
        })?;
    if !force && *exp_mtime != 0 && now_stat.mtime != 0 && now_stat.mtime != *exp_mtime {
        return Err(format!(
            "'{remote_path}' changed on the server while it was being edited, so it was not overwritten. Your copy is kept at '{}'.",
            temp_path.display()
        ));
    }

    let upload_stage_file = work_dir.join(".sshboss-upload-wire.tmp");
    std::fs::write(&upload_stage_file, &cur_wire)
        .map_err(|e| format!("Cannot stage encoded upload: {e}"))?;
    let up_flags = TransferFlags {
        preserve_time: false,
        sftp_risky_publish,
        ftp_risky_publish,
        ..TransferFlags::default()
    };
    upload_single_file(
        session,
        &upload_stage_file,
        remote_path,
        &up_flags,
        logger,
        None,
    )
    .await
    // A refused save leaves the user's edited copy in the work directory,
    // and the refusal says where, as the two refusals above do.
    .map_err(|e| format!("{e}; the edited copy is kept at '{}'.", temp_path.display()))?;
    let _ = std::fs::remove_file(&upload_stage_file);
    if let Ok(Some(updated)) = session.stat(remote_path).await {
        if updated.mtime != 0 {
            *exp_mtime = updated.mtime;
        }
    }
    *last_wire = cur_wire;
    Ok(true)
}

fn cleanup_temp(temp_path: &PathBuf, work_dir: &PathBuf, keep: bool) {
    if !keep {
        let _ = std::fs::remove_file(temp_path);
        let _ = std::fs::remove_dir_all(work_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_planner::LocalSyncSession;
    use sshboss_platform::NativeLocalFs;
    use std::sync::Arc;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sshboss-edit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        dir.canonicalize().expect("canonical scratch directory")
    }

    /// The remote side of the editor tests is a directory on disk that the
    /// engine's own local session serves. The file's timestamp is fixed, so
    /// "the server changed the file while it was being edited" is a fact the
    /// test creates rather than a race it hopes for.
    fn remote_file(root: &Path, name: &str, content: &[u8]) -> PathBuf {
        let path = root.join(name);
        std::fs::write(&path, content).expect("remote file");
        sshboss_platform::terminal::set_local_file_mtime(&path, 1_600_000_000)
            .expect("fixed timestamp");
        path
    }

    fn session(root: &Path) -> LocalSyncSession {
        LocalSyncSession::new(
            root.to_string_lossy().into_owned(),
            Arc::new(NativeLocalFs::new()),
        )
    }

    /// The editor double of the platform. Unix has a shell; Windows has none
    /// here - `spawn_editor_process` splits the command on whitespace, runs
    /// the program directly with the path appended and no shell - so the
    /// Windows double is `python -c` whose code is one whitespace-free token
    /// and reads the path from `argv[1]`. Both append one byte and exit.
    #[cfg(unix)]
    fn appending_editor() -> String {
        "sh -c 'printf x >> \"$1\"' editor".to_string()
    }
    #[cfg(windows)]
    fn appending_editor() -> String {
        "python -c f=open(__import__('sys').argv[1],'a');f.write('x');f.close()".to_string()
    }

    /// Writes the copy a moment after starting, through a rename, then stays
    /// open: the save can only be seen by `-monitor`.
    #[cfg(unix)]
    fn late_save_editor() -> String {
        "sh -c 'sleep 0.3; printf edited > \"$1.part\"; mv \"$1.part\" \"$1\"; sleep 5' editor".to_string()
    }
    #[cfg(windows)]
    fn late_save_editor() -> String {
        "python -c p=__import__('sys').argv[1];__import__('time').sleep(0.3);f=open(p+'.part','w');f.write('edited');f.close();__import__('os').replace(p+'.part',p);__import__('time').sleep(5)".to_string()
    }

    /// Changes the server's file first, then saves the copy, so the monitor
    /// cannot see the save before the change. The server's path is the
    /// fixture root's own file; on Windows it is spelled with forward slashes,
    /// because a backslash inside a Python literal is an escape.
    #[cfg(unix)]
    fn late_save_after_server_change_editor(remote: &Path) -> String {
        format!(
            "sh -c 'printf concurrent > \"{}.part\"; mv \"{}.part\" \"{}\"; sleep 0.3; \
             printf edited > \"$1.part\"; mv \"$1.part\" \"$1\"; sleep 5' editor",
            remote.to_string_lossy(),
            remote.to_string_lossy(),
            remote.to_string_lossy()
        )
    }
    #[cfg(windows)]
    fn late_save_after_server_change_editor(remote: &Path) -> String {
        let remote = remote.to_string_lossy().replace('\\', "/");
        assert!(!remote.contains('\\'), "the server path cannot be spelled in the double: {remote}");
        // The spawn splits the command on whitespace, so a path with a space
        // in it would arrive as two arguments: refused here, by name.
        assert!(!remote.chars().any(char::is_whitespace), "the server path cannot be spelled in the double: {remote}");
        format!(
            "python -c r='{remote}';f=open(r+'.part','w');f.write('concurrent');f.close();__import__('os').replace(r+'.part',r);\
             p=__import__('sys').argv[1];__import__('time').sleep(0.3);f=open(p+'.part','w');f.write('edited');f.close();\
             __import__('os').replace(p+'.part',p);__import__('time').sleep(5)"
        )
    }

    fn logger() -> SessionLogger {
        SessionLogger::open(None, 0, false, None, None, false, "").expect("session logger")
    }

    /// The pre-upload line-ending policy on its own: no editor is spawned, no
    /// shell is needed and no server is involved, so this runs on Windows and in
    /// the Android job's Linux host step as well as on Linux, beside the
    /// end-to-end cases that drive a real editor round trip on Unix and Windows.
    #[test]
    fn edit_applies_the_line_ending_policy_before_the_upload() {
        let crlf = b"a\r\nb\r\n";
        let lf = b"a\nb\n";

        // `-eol=` names the endings, whichever way the file arrived.
        assert_eq!(
            encode_edited_bytes(crlf, "lf", "", false, false).expect("lf applies"),
            lf.to_vec(),
            "a file that came with CRLF goes back with LF"
        );
        assert_eq!(
            encode_edited_bytes(lf, "crlf", "", false, false).expect("crlf applies"),
            crlf.to_vec(),
            "a file that came with LF goes back with CRLF"
        );

        // Anything that is not a named style keeps what the remote file arrived
        // with: `preserve`, and an unrecognized value, are the same branch rather
        // than a guess, and a conversion into the style a file already has leaves
        // its bytes alone.
        assert_eq!(
            encode_edited_bytes(crlf, "preserve", "", true, false).expect("preserve keeps crlf"),
            crlf.to_vec(),
            "preserve keeps the CRLF the file arrived with"
        );
        assert_eq!(
            encode_edited_bytes(lf, "preserve", "", false, false).expect("preserve keeps lf"),
            lf.to_vec(),
            "preserve keeps the LF the file arrived with"
        );
        assert_eq!(
            encode_edited_bytes(lf, "nonsense", "", false, false).expect("an unknown style keeps the bytes"),
            lf.to_vec(),
            "an unrecognized -eol= is the preserve branch, not a conversion"
        );
        assert_eq!(
            encode_edited_bytes(crlf, "crlf", "", true, false).expect("crlf is idempotent"),
            crlf.to_vec(),
            "converting into the style a file already has does not double it"
        );

        // A BOM the remote file carried is put back on bytes that lost it, and is
        // not invented for a file that never had one.
        let restored = encode_edited_bytes(lf, "lf", "", false, true).expect("the bom is restored");
        assert!(
            restored.starts_with(b"\xEF\xBB\xBF"),
            "the bom the remote file carried is back: {restored:?}"
        );
        assert_eq!(&restored[3..], &lf[..], "the text after the bom is the converted text");
        let plain = encode_edited_bytes(lf, "lf", "", false, false).expect("no bom is added");
        assert!(
            !plain.starts_with(b"\xEF\xBB\xBF"),
            "a file that carried no bom gets none: {plain:?}"
        );
    }

    /// The line endings are normalized before the upload: a file that came
    /// with CRLF line endings goes back with the ones `-eol=` names, and a
    /// file that came with LF keeps them. A file in a legacy encoding goes
    /// back in that encoding, byte for byte. Runs on Windows too, with the
    /// platform's editor double (audit 8d1cbc6, G5).
    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn edit_normalizes_the_line_endings_before_the_upload() {
        let root = scratch("eol-normalize");
        let crlf = remote_file(&root, "crlf.txt", b"a\r\nb\r\n");
        let lf = remote_file(&root, "lf.txt", b"a\nb\n");
        let latin1 = remote_file(&root, "latin1.txt", b"caf\xe9\n");

        // The editor appends a byte, so the upload is a real change and the
        // bytes that come back are the ones the engine built.
        let editor = appending_editor();

        let mut messages: Vec<String> = Vec::new();
        let opts = EditOptions {
            editor: editor.to_string(),
            eol: "lf".to_string(),
            ..EditOptions::default()
        };
        let result = edit_remote_file(
            &session(&root),
            "/crlf.txt",
            &opts,
            &mut logger(),
            |message| messages.push(message.to_string()),
        )
        .await;
        assert!(result.is_ok(), "{result:?} {messages:?}");
        assert_eq!(
            std::fs::read(&crlf).unwrap(),
            b"a\nb\nx",
            "the upload carries the line endings the switch named"
        );

        let mut messages: Vec<String> = Vec::new();
        let opts = EditOptions {
            editor: editor.to_string(),
            eol: "crlf".to_string(),
            ..EditOptions::default()
        };
        let result = edit_remote_file(
            &session(&root),
            "/lf.txt",
            &opts,
            &mut logger(),
            |message| messages.push(message.to_string()),
        )
        .await;
        assert!(result.is_ok(), "{result:?} {messages:?}");
        assert_eq!(
            std::fs::read(&lf).unwrap(),
            b"a\r\nb\r\nx",
            "the upload carries the line endings the switch named"
        );

        let mut messages: Vec<String> = Vec::new();
        let opts = EditOptions {
            editor: editor.to_string(),
            encoding: "iso-8859-1".to_string(),
            ..EditOptions::default()
        };
        let result = edit_remote_file(
            &session(&root),
            "/latin1.txt",
            &opts,
            &mut logger(),
            |message| messages.push(message.to_string()),
        )
        .await;
        assert!(result.is_ok(), "{result:?} {messages:?}");
        assert_eq!(
            std::fs::read(&latin1).unwrap(),
            b"caf\xe9\nx",
            "the upload carries the bytes of the encoding the switch named"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    /// `-monitor` watches the temporary copy while the editor is open and
    /// uploads every save. A save made after the editor started is uploaded,
    /// and the upload is reported. Runs on Windows too (audit 8d1cbc6, G5).
    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn edit_monitor_uploads_a_save_made_while_the_editor_is_open() {
        let root = scratch("monitor-upload");
        let remote = remote_file(&root, "note.txt", b"original\n");
        let opts = EditOptions {
            // The editor writes the copy a moment after it starts and then
            // stays open, so the save can only be seen by the monitor. The
            // write goes through a rename, so the monitor never reads a
            // half-written copy.
            editor: late_save_editor(),
            monitor: true,
            monitor_passes: 1,
            monitor_interval_ms: 25,
            ..EditOptions::default()
        };
        let mut messages: Vec<String> = Vec::new();
        let result = edit_remote_file(
            &session(&root),
            "/note.txt",
            &opts,
            &mut logger(),
            |message| messages.push(message.to_string()),
        )
        .await;
        assert!(result.is_ok(), "{result:?} {messages:?}");
        assert_eq!(
            std::fs::read_to_string(&remote).unwrap_or_default(),
            "edited",
            "the monitored save reached the remote file"
        );
        assert!(
            messages.iter().any(|m| m.contains("Uploaded")),
            "the upload was reported: {messages:?}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// A file that changed on the server while it was being edited is never
    /// overwritten: the local copy is kept and the refusal names the file.
    /// Runs on Windows too (audit 8d1cbc6, G5).
    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn edit_monitor_refuses_to_overwrite_a_file_that_changed_on_the_server() {
        let root = scratch("monitor-conflict");
        let remote = remote_file(&root, "note.txt", b"original\n");
        // The server changes the file first and the editor saves afterwards,
        // so the monitor cannot see the save before the change: the order
        // is what makes the refusal a fact rather than a race. Both writes
        // go through a rename, so neither is ever read half-written.
        let editor = late_save_after_server_change_editor(&remote);
        let opts = EditOptions {
            editor,
            monitor: true,
            monitor_passes: 1,
            monitor_interval_ms: 25,
            ..EditOptions::default()
        };
        let mut messages: Vec<String> = Vec::new();
        let result = edit_remote_file(
            &session(&root),
            "/note.txt",
            &opts,
            &mut logger(),
            |message| messages.push(message.to_string()),
        )
        .await;
        let error = result.expect_err("the concurrent change must be refused");
        assert!(
            error.contains("changed on the server"),
            "the refusal names the concurrent change: {error}"
        );
        assert_eq!(
            std::fs::read_to_string(&remote).unwrap_or_default(),
            "concurrent",
            "the remote file kept the content the server gave it"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// A WebDAV server on loopback holding the one file the round trip
    /// edits: PROPFIND answers its size, a fixed time and an ETag derived
    /// from its bytes, GET returns them and PUT replaces them. That is all
    /// the edit asks of a server, and it is a real HTTP server rather than
    /// a local directory, so the bytes cross a wire in both directions.
    async fn webdav_with(initial: &[u8]) -> (u16, Arc<std::sync::Mutex<Vec<u8>>>) {
        use axum::body::{Body, Bytes};
        use axum::extract::State;
        use axum::http::{HeaderValue, Method, StatusCode};
        use axum::response::{IntoResponse, Response};
        use axum::routing::any;
        use axum::Router;

        fn etag_of(bytes: &[u8]) -> String {
            let mut hash: u64 = 5381;
            for byte in bytes {
                hash = hash.wrapping_mul(33).wrapping_add(u64::from(*byte));
            }
            format!("\"{hash:x}\"")
        }

        async fn dav(
            State(file): State<Arc<std::sync::Mutex<Vec<u8>>>>,
            method: Method,
            bytes: Bytes,
        ) -> Response {
            match method.as_str() {
                "PROPFIND" => {
                    let current = file.lock().unwrap().clone();
                    let xml = format!(
                        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/dav/notes.txt</D:href><D:propstat><D:prop><D:getcontentlength>{}</D:getcontentlength><D:getlastmodified>Sun, 15 Mar 2026 12:00:00 GMT</D:getlastmodified><D:getetag>{}</D:getetag></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>",
                        current.len(),
                        etag_of(&current)
                    );
                    let mut response = Response::new(Body::from(xml));
                    *response.status_mut() = StatusCode::MULTI_STATUS;
                    response.headers_mut().insert(
                        axum::http::header::CONTENT_TYPE,
                        HeaderValue::from_static("application/xml; charset=utf-8"),
                    );
                    response
                }
                "GET" => {
                    let current = file.lock().unwrap().clone();
                    let mut response = Response::new(Body::from(current.clone()));
                    response.headers_mut().insert(
                        axum::http::header::ETAG,
                        HeaderValue::from_str(&etag_of(&current)).expect("a plain etag"),
                    );
                    response
                }
                "PUT" => {
                    *file.lock().unwrap() = bytes.to_vec();
                    StatusCode::NO_CONTENT.into_response()
                }
                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            }
        }

        let file = Arc::new(std::sync::Mutex::new(initial.to_vec()));
        let app = Router::new()
            .route("/dav/notes.txt", any(dav))
            .with_state(Arc::clone(&file));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("loopback listener");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.expect("the fixture serves") });
        (port, file)
    }

    /// The editor double of the encoding round trip: it refuses what it is
    /// given unless it is UTF-8 with LF - the decoded form of a Windows-1252
    /// CRLF file - and appends a line holding a non-ASCII letter.
    #[cfg(unix)]
    fn utf8_appending_editor() -> String {
        "sh -c 'grep -q \"café\" \"$1\" && ! grep -q \"$(printf \"\\r\")\" \"$1\" && printf \"néw\\n\" >> \"$1\"' editor".to_string()
    }
    #[cfg(windows)]
    fn utf8_appending_editor() -> String {
        "python -c p=__import__('sys').argv[1];d=open(p,'rb').read();assert(b'caf\\xc3\\xa9\\n'in(d)and(d.count(b'\\r'))==0);open(p,'ab').write(b'n\\xc3\\xa9w\\n')".to_string()
    }

    /// UTF-16 is the one encoding family in which NUL bytes are the text
    /// itself, so the raw-byte binary heuristic cannot apply to it: given an
    /// explicit UTF-16 encoding, the strict decode decides whether the file is
    /// text, and the line-ending style is read from the decoded text, where
    /// `\r\n` is two adjacent bytes (on the wire it is `0D 00 0A 00`). Before
    /// audit 6908e41 (M4) `-encoding=utf-16le` was refused as binary unless
    /// `-binary` was passed as well, and a CRLF file came back with LF.
    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn edit_reads_a_utf16_file_through_its_explicit_encoding() {
        async fn edit(root: &Path, editor: &str, name: &str, encoding: &str) -> Result<(), String> {
            let opts = EditOptions {
                editor: editor.to_string(),
                encoding: encoding.to_string(),
                ..EditOptions::default()
            };
            edit_remote_file(&session(root), name, &opts, &mut logger(), |_message| {}).await
        }
        let root = scratch("utf16-edit");
        // "café\r\n" as UTF-16LE without a BOM: a NUL in every character.
        let plain = remote_file(&root, "plain.txt", b"c\x00a\x00f\x00\xe9\x00\r\x00\n\x00");
        // The same text with the BOM, which the upload has to put back.
        let with_bom = remote_file(&root, "bom.txt", b"\xFF\xFEc\x00a\x00f\x00\xe9\x00\r\x00\n\x00");
        // A NUL under an 8-bit encoding is a NUL: still binary, still refused.
        let _latin1 = remote_file(&root, "latin1.txt", b"a\x00b\n");
        // An odd number of bytes is not UTF-16 at all: the decode says so.
        let _odd = remote_file(&root, "odd.txt", b"\x00\x01\x02");
        let editor = appending_editor();

        edit(&root, &editor, "/plain.txt", "utf-16le")
            .await
            .expect("the explicit encoding is consulted, not the NUL heuristic");
        assert_eq!(
            std::fs::read(&plain).unwrap(),
            b"c\x00a\x00f\x00\xe9\x00\r\x00\n\x00x\x00",
            "the appended line is UTF-16LE and the CRLF endings were preserved from the decoded text"
        );
        edit(&root, &editor, "/bom.txt", "utf-16le")
            .await
            .expect("a BOM is UTF-16 too");
        assert_eq!(
            std::fs::read(&with_bom).unwrap(),
            b"\xFF\xFEc\x00a\x00f\x00\xe9\x00\r\x00\n\x00x\x00",
            "the BOM goes back in front of the re-encoded text"
        );

        let refused = edit(&root, &editor, "/latin1.txt", "windows-1252")
            .await
            .expect_err("a NUL under an 8-bit encoding is binary");
        assert!(refused.contains("appears to be a binary file"), "{refused}");
        let undecodable = edit(&root, &editor, "/odd.txt", "utf-16le")
            .await
            .expect_err("an odd length is not UTF-16");
        assert!(undecodable.contains("'utf-16le'"), "{undecodable}");
        assert!(!undecodable.contains("binary"), "{undecodable}");
    }

    /// A download-edit-upload round trip against a real WebDAV server with a
    /// chosen encoding: the file arrives as Windows-1252 with CRLF, the
    /// editor works on UTF-8 with LF, the upload goes back as Windows-1252
    /// with the endings preserved, and a second session reads those bytes.
    #[tokio::test]
    async fn edit_round_trips_a_windows_1252_file_through_webdav() {
        use sshboss_proto::webdav::{WebDavConnectConfig, WebDavSession};
        use sshboss_types::ProtocolScheme;

        let wire: &[u8] = b"caf\xe9\r\n";
        let (port, file) = webdav_with(wire).await;
        let connect = || WebDavConnectConfig {
            scheme: ProtocolScheme::Dav,
            host: "127.0.0.1".into(),
            port,
            base_path: "/dav".into(),
            ..Default::default()
        };
        let session = WebDavSession::connect(connect(), None, 0).await.expect("first WebDAV session");
        let opts = EditOptions {
            editor: utf8_appending_editor(),
            encoding: "windows-1252".to_string(),
            eol: "preserve".to_string(),
            ..EditOptions::default()
        };
        let mut messages: Vec<String> = Vec::new();
        let result = edit_remote_file(&session, "notes.txt", &opts, &mut logger(), |message| messages.push(message.to_string())).await;
        assert!(result.is_ok(), "{result:?} {messages:?}");
        assert_eq!(*file.lock().unwrap(), b"caf\xe9\r\nn\xe9w\r\n".to_vec(), "the upload is Windows-1252 with the CRLF endings the file arrived with");

        // What a later session sees is what the server holds, not what the
        // editor saw: the bytes are the encoded, CRLF form.
        let reader = WebDavSession::connect(connect(), None, 0).await.expect("second WebDAV session");
        let read_back = sshboss_proto::download_bytes(&reader, "notes.txt", sshboss_proto::TransferRequest::default())
            .await
            .expect("read the edited file back");
        assert_eq!(read_back, b"caf\xe9\r\nn\xe9w\r\n".to_vec());
    }

    /// The WebDAV round trip's SFTP twin, through a real protocol session:
    /// the other SFTP editor cases serve a scratch directory through the
    /// local session, which proves the editor's own steps and nothing about
    /// the protocol the row names. Here the session is a `SftpClientSession`
    /// to the mock SSH server - the SFTP wire for the download, the stat the
    /// change check reads, the upload and the second session's read-back -
    /// so the file arrives as Windows-1252 with CRLF over SFTP, the editor
    /// is given UTF-8 with LF and refuses anything else, and what the second
    /// session reads back over SFTP is the encoded form with its endings
    /// preserved. Saving over SFTP is a publish of an existing path, so the
    /// save needs the acknowledgement a `put` needs: without it the upload
    /// guard refuses, with the file untouched and the line that says what to
    /// do; with it the round trip completes. Runs wherever the engine crate's
    /// tests run.
    #[tokio::test]
    async fn edit_round_trips_a_windows_1252_file_through_sftp() {
        use sshboss_proto::sftp::SftpClientSession;
        use sshboss_proto::ssh::SshConnectConfig;
        use sshboss_test_support::{generate_ed25519_ssh_key, start_mock_ssh_server_with};
        use sshboss_types::ProtocolScheme;
        use zeroize::Zeroizing;

        let user_key = generate_ed25519_ssh_key(0xA7, "tester@sshboss");
        let (port, host_sha256, _md5, _fs) = start_mock_ssh_server_with(
            0xA8,
            user_key.private_key.public_key().clone(),
            false,
            /* check_file_name */ true,
            /* copy_data */ true,
        )
        .await;
        let connect = || SshConnectConfig {
            tab_id: 1,
            role: "editor".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            username: "tester".to_string(),
            password: Some(Zeroizing::new("correct-horse-battery".to_string())),
            pinned_host_key: Some(host_sha256.clone()),
            ..Default::default()
        };
        let session = SftpClientSession::connect(ProtocolScheme::Sftp, &connect(), None, 0)
            .await
            .expect("first SFTP session");
        sshboss_proto::upload_bytes(&session, "/home/tester/notes.txt", b"caf\xe9\r\n", sshboss_proto::TransferRequest::default())
            .await
            .expect("seed the Windows-1252 file over SFTP");
        let opts = EditOptions {
            editor: utf8_appending_editor(),
            encoding: "windows-1252".to_string(),
            eol: "preserve".to_string(),
            ..EditOptions::default()
        };
        let mut messages: Vec<String> = Vec::new();
        let refused = edit_remote_file(&session, "/home/tester/notes.txt", &opts, &mut logger(), |message| messages.push(message.to_string())).await;
        let error = refused.expect_err("without the acknowledgement the save is refused by the upload guard");
        assert!(error.contains("Unguarded SFTP/FTP uploads are disabled"), "{error}");
        assert!(error.contains("option sftpriskypublish on"), "the refusal says what to do: {error}");
        assert!(error.contains("; the edited copy is kept at '"), "and where the edited copy is: {error}");
        let untouched = sshboss_proto::download_bytes(&session, "/home/tester/notes.txt", sshboss_proto::TransferRequest::default())
            .await
            .expect("read the file back after the refusal");
        assert_eq!(untouched, b"caf\xe9\r\n".to_vec(), "the refusal left the file as it was");

        let opts = EditOptions { sftp_risky_publish: true, ..opts };
        let result = edit_remote_file(&session, "/home/tester/notes.txt", &opts, &mut logger(), |message| messages.push(message.to_string())).await;
        assert!(result.is_ok(), "{result:?} {messages:?}");

        // What a later session sees is what the server holds, not what the
        // editor saw: the bytes are the encoded, CRLF form, read over SFTP.
        let reader = SftpClientSession::connect(ProtocolScheme::Sftp, &connect(), None, 0)
            .await
            .expect("second SFTP session");
        let read_back = sshboss_proto::download_bytes(&reader, "/home/tester/notes.txt", sshboss_proto::TransferRequest::default())
            .await
            .expect("read the edited file back over SFTP");
        assert_eq!(read_back, b"caf\xe9\r\nn\xe9w\r\n".to_vec());
    }

    /// The same round trip over FTP, to a real loopback server: `FtpTestServer`
    /// serves the file, and the download, the stat the change check reads,
    /// the upload and the second session's read-back all cross the FTP wire.
    /// Saving an existing file over FTP is a publish under the same guard as
    /// SFTP, with an acknowledgement of its own (`ftp_risky_publish`; the
    /// SFTP one is refused by name), and the file comes back as Windows-1252
    /// with CRLF.
    #[tokio::test]
    async fn live_edit_round_trips_a_windows_1252_file_through_ftp() {
        if std::env::var_os("SSHBOSS_LIVE_FTP").is_none() { return; }
        use sshboss_proto::ftp::{FtpConnectConfig, FtpSession};
        use sshboss_test_support::{FtpServerConfig, FtpTestServer};
        use sshboss_types::ProtocolScheme;
        use zeroize::Zeroizing;

        let root = scratch("ftp-round-trip");
        let server = FtpTestServer::start(FtpServerConfig {
            root: root.clone(),
            ..Default::default()
        })
        .await;
        let port = server.port();

        let connect = || FtpConnectConfig {
            scheme: ProtocolScheme::Ftp,
            host: "127.0.0.1".into(),
            port,
            username: "testuser".into(),
            password: Some(Zeroizing::new("testpass".into())),
            ..Default::default()
        };
        let ftp = FtpSession::connect(connect(), None, 0).await.expect("first FTP session");
        sshboss_proto::upload_bytes(&ftp, "/notes.txt", b"caf\xe9\r\n", sshboss_proto::TransferRequest::default())
            .await
            .expect("seed the Windows-1252 file over FTP");
        let opts = EditOptions {
            editor: utf8_appending_editor(),
            encoding: "windows-1252".to_string(),
            eol: "preserve".to_string(),
            ..EditOptions::default()
        };
        let mut messages: Vec<String> = Vec::new();
        let refused = edit_remote_file(&ftp, "/notes.txt", &opts, &mut logger(), |message| messages.push(message.to_string())).await;
        let error = refused.expect_err("without the acknowledgement the save is refused by the upload guard");
        assert!(error.contains("Unguarded SFTP/FTP uploads are disabled"), "{error}");
        let untouched = sshboss_proto::download_bytes(&ftp, "/notes.txt", sshboss_proto::TransferRequest::default())
            .await
            .expect("read the file back after the refusal");
        assert_eq!(untouched, b"caf\xe9\r\n".to_vec(), "the refusal left the file as it was");

        // The SFTP acknowledgement is refused by name on an FTP session:
        // FTP has its own staged mode and its own switch. That refusal was
        // the gap this case found - the editor had no FTP switch to give.
        let opts = EditOptions { sftp_risky_publish: true, ..opts };
        let refused = edit_remote_file(&ftp, "/notes.txt", &opts, &mut logger(), |message| messages.push(message.to_string())).await;
        let error = refused.expect_err("the SFTP acknowledgement does not cover FTP");
        assert!(error.contains("The acknowledged staged publish is for SFTP/SCP sessions"), "{error}");

        let opts = EditOptions { sftp_risky_publish: false, ftp_risky_publish: true, ..opts };
        let result = edit_remote_file(&ftp, "/notes.txt", &opts, &mut logger(), |message| messages.push(message.to_string())).await;
        assert!(result.is_ok(), "{result:?} {messages:?}");

        // What a later session sees is what the server holds, not what the
        // editor saw: the bytes are the encoded, CRLF form, read over FTP.
        let reader = FtpSession::connect(connect(), None, 0).await.expect("second FTP session");
        let read_back = sshboss_proto::download_bytes(&reader, "/notes.txt", sshboss_proto::TransferRequest::default())
            .await
            .expect("read the edited file back over FTP");
        assert_eq!(read_back, b"caf\xe9\r\nn\xe9w\r\n".to_vec());
    }

    /// `editmaxsize` had no case of its own: a file over the limit is
    /// refused before the editor runs - the refusal names the size, the
    /// limit and the switch that overrides it, and the file is as it was -
    /// and `-force` edits it anyway. The `edit` entry in the ledger's
    /// additions listed the refusal among what it does.
    #[tokio::test]
    async fn edit_refuses_a_file_over_editmaxsize_unless_forced() {
        let root = scratch("editmaxsize");
        let path = remote_file(&root, "big.txt", b"caf\xc3\xa9\n");
        let mut opts = EditOptions {
            editor: utf8_appending_editor(),
            max_size: 4,
            ..EditOptions::default()
        };
        let mut messages: Vec<String> = Vec::new();
        let refused = edit_remote_file(&session(&root), "big.txt", &opts, &mut logger(), |message| messages.push(message.to_string())).await;
        let error = refused.expect_err("a file over the limit is refused");
        assert_eq!(
            error,
            "'big.txt' is 6 bytes, which exceeds 'editmaxsize' (4 bytes); pass '-force' to edit anyway."
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"caf\xc3\xa9\n", "the editor never ran: the file is as it was");
        opts.force = true;
        edit_remote_file(&session(&root), "big.txt", &opts, &mut logger(), |message| messages.push(message.to_string()))
            .await
            .expect("-force edits the file anyway");
        assert_eq!(std::fs::read(&path).unwrap(), b"caf\xc3\xa9\nn\xc3\xa9w\n", "the editor appended its line");
    }

    #[cfg(any(unix, windows))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn edit_concurrent_invocations_do_not_collide_on_work_dir() {
        let root = scratch("concurrent-work-dir");
        let editor = appending_editor();
        let mut handles = Vec::new();
        for idx in 0..12usize {
            let root_clone = root.clone();
            let editor_clone = editor.clone();
            let file_name = format!("concurrent-{idx}.txt");
            let is_utf16 = idx % 2 == 1;
            let initial: Vec<u8> = if is_utf16 {
                b"\xFF\xFEc\x00a\x00f\x00\xe9\x00\r\x00\n\x00".to_vec()
            } else {
                format!("row-{idx}\nb\n").into_bytes()
            };
            let local_target = remote_file(&root_clone, &file_name, &initial);
            handles.push(tokio::spawn(async move {
                let opts = if is_utf16 {
                    EditOptions {
                        editor: editor_clone,
                        encoding: "utf-16le".to_string(),
                        ..EditOptions::default()
                    }
                } else {
                    EditOptions {
                        editor: editor_clone,
                        eol: "crlf".to_string(),
                        ..EditOptions::default()
                    }
                };
                let remote_name = format!("/{file_name}");
                edit_remote_file(&session(&root_clone), &remote_name, &opts, &mut logger(), |_| {})
                    .await
                    .expect("concurrent edit succeeds");
                let actual = std::fs::read(&local_target).unwrap();
                let expected: Vec<u8> = if is_utf16 {
                    b"\xFF\xFEc\x00a\x00f\x00\xe9\x00\r\x00\n\x00x\x00".to_vec()
                } else {
                    format!("row-{idx}\r\nb\r\nx").into_bytes()
                };
                assert_eq!(actual, expected, "concurrent slot {idx} preserved its own staged bytes");
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
        let _ = std::fs::remove_dir_all(root);
    }
}
