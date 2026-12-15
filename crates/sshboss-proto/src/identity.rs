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
