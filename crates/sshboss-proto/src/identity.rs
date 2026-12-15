//! Transfer identity tags shared by the stat-based conditional downloads.

use crate::ProtoError;

/// Parses a quoted identity tag (`"<scheme>:<size>:<mtime>"`) into
/// `(size, mtime)`. `scheme` is the tag's scheme prefix including the colon
/// (`"ftp:"`, `"sftp:"`); `label` names the protocol in the error strings so
/// one parser serves every tag producer.
pub(crate) fn parse_identity_etag(
    etag: &str,
    scheme: &str,
    label: &str,
) -> Result<(u64, i64), ProtoError> {
    let inner = etag
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .and_then(|s| s.strip_prefix(scheme))
        .ok_or_else(|| ProtoError::Transport(format!("Invalid {label} identity tag.")))?;
    let (sz, mt) = inner
        .split_once(':')
        .ok_or_else(|| ProtoError::Transport(format!("Invalid {label} identity tag.")))?;
    let size = sz
        .parse::<u64>()
        .map_err(|_| ProtoError::Transport(format!("Invalid {label} identity size.")))?;
    let mtime = mt
        .parse::<i64>()
        .map_err(|_| ProtoError::Transport(format!("Invalid {label} identity mtime.")))?;
    Ok((size, mtime))
}

/// Conditional download shared by the stat-tagged clients: confirm the remote
/// identity before the transfer and again after it, so a file replaced or
/// removed during the download is never reported as the pinned version.
/// `noun` opens each message (`"Remote FTP file"`, `"Remote file"`) and
/// `conditional` names the operation in the changed messages, preserving each
/// protocol's own wording.
pub(crate) async fn download_if_match(
    session: &dyn crate::RemoteSession,
    etag: &str,
    scheme: &str,
    label: &str,
    noun: &str,
    conditional: &str,
    remote_path: &str,
    opts: crate::TransferRequest,
    sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
    progress: Option<&crate::ProgressCallback>,
) -> Result<u64, ProtoError> {
    let (expected_size, expected_mtime) = parse_identity_etag(etag, scheme, label)?;
    let before = session
        .stat(remote_path)
        .await?
        .ok_or_else(|| ProtoError::Transport(format!("{noun} '{remote_path}' does not exist.")))?;
    if before.is_dir || before.is_symlink || before.size != expected_size || before.mtime != expected_mtime {
        return Err(ProtoError::Transport(format!(
            "{noun} '{remote_path}' changed before {conditional}."
        )));
    }
    let received = session.download(remote_path, opts, sink, progress).await?;
    let after = session
        .stat(remote_path)
        .await?
        .ok_or_else(|| ProtoError::Transport(format!("{noun} '{remote_path}' disappeared during download.")))?;
    if after.is_dir || after.is_symlink || after.size != expected_size || after.mtime != expected_mtime {
        return Err(ProtoError::Transport(format!(
            "{noun} '{remote_path}' changed during {conditional}."
        )));
    }
    Ok(received)
}
