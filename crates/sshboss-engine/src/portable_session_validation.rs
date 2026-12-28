//! Shared validation for session interchange and portable backups.
//! Paths are checked separately against the resolved material categories.
use crate::session_store::StoredSite;
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::path::Path;

pub const WILDCARD_SSH_HOST_KEYS_UNSUPPORTED: &str = "Wildcard SSH host keys are not supported.";

pub fn is_inline_pinned_public_key_token(raw_item: &str) -> bool {
    let item = raw_item.trim();
    if item.is_empty() {
        return true;
    }
    let body = item.strip_prefix("sha256//")
        .or_else(|| item.strip_prefix("SHA256//"))
        .or_else(|| item.strip_prefix("sha256:"))
        .or_else(|| item.strip_prefix("SHA256:"));
    let candidate = body.unwrap_or(item);
    if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // A bare token that names a real file is interpreted as a file by the
    // TLS loader, even if its name happens to look like base64. Prefixed
    // tokens, on the other hand, must always be valid SHA-256 digests.
    if body.is_none() {
        let expanded = sshboss_platform::terminal::expand_tilde(item);
        if Path::new(&expanded).is_file() {
            return false;
        }
    }
    BASE64_STD
        .decode(candidate.as_bytes())
        .is_ok_and(|b| b.len() == 32)
        || base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(candidate.as_bytes())
            .is_ok_and(|b| b.len() == 32)
}

/// Only a local OpenSSH file import may supply paths to be staged locally.
pub fn validate_imported_site(
    site: &StoredSite,
    allow_jump_keys: bool,
) -> Result<(), String> {
    if site.name.trim().is_empty()
        || site.name.len() > 1024
        || site.name.contains(']')
        || site.name.chars().any(char::is_control)
    {
        return Err("The imported session name is invalid.".to_string());
    }
    let text_values = [
        ("host", site.host.as_str()),
        ("username", site.username.as_str()),
        ("password", site.password.as_deref().unwrap_or("")),
        ("key password", site.key_passphrase.as_deref().unwrap_or("")),
        ("host key", site.hostkey.as_deref().unwrap_or("")),
        ("remote directory", site.remote_directory.as_str()),
        ("local directory", site.local_directory.as_str()),
        ("preset", site.preset.as_str()),
        ("proxy method", site.proxy_method.as_str()),
        ("proxy host", site.proxy_host.as_str()),
        ("proxy username", site.proxy_username.as_str()),
        (
            "proxy password",
            site.proxy_password.as_deref().unwrap_or(""),
        ),
        ("proxy command", site.proxy_command.as_str()),
        ("proxy exclusions", site.proxy_exclude.as_str()),
        ("proxy DNS mode", site.proxy_dns.as_str()),
        ("tunnel host", site.tunnel.host.as_str()),
        ("tunnel username", site.tunnel.username.as_str()),
        (
            "tunnel password",
            site.tunnel.password.as_deref().unwrap_or(""),
        ),
        ("tunnel host key", site.tunnel.hostkey.as_str()),
        (
            "tunnel passphrase",
            site.tunnel_passphrase.as_deref().unwrap_or(""),
        ),
    ];
    for (label, value) in text_values {
        validate_imported_ini_text(value, label)?;
    }
    if let Some(raw) = site.extra_fields.get("tunnel_prior_hops") {
        // Even when allowed, parse the list before any key file is opened.
        let keys = crate::jump_keys::jump_keyfiles(raw)?;
        if !allow_jump_keys && !keys.is_empty() {
            return Err("Imported interchange sessions cannot carry preceding-jump key paths; configure them locally after import.".to_string());
        }
        // A hop that declares a stored credential is meaningless in an
        // interchange record: the credential fields below are refused, and
        // the marker alone would fail closed at connect time. Trusted
        // local/encrypted-backup validation (`allow_jump_keys`) keeps them:
        // a restored backup must round-trip its vault-held hop credentials.
        if !allow_jump_keys && !raw.trim().is_empty() {
            let hops: serde_json::Value = serde_json::from_str(raw).map_err(|_| "Invalid SSH jump list in imported session.".to_string())?;
            if let Some(hops) = hops.as_array() {
                let declares_credential = hops.iter().any(|hop| {
                    hop.get("has_password").and_then(serde_json::Value::as_bool).unwrap_or(false)
                        || hop.get("has_key_passphrase").and_then(serde_json::Value::as_bool).unwrap_or(false)
                });
                if declares_credential {
                    return Err("Imported interchange sessions cannot carry preceding-jump passwords or passphrases; configure them locally after import.".to_string());
                }
            }
        }
    }
    if !allow_jump_keys && site.extra_fields.keys().any(|key| crate::jump_keys::is_hop_secret_field(key) || crate::jump_keys::is_hop_keep_marker(key)) {
        return Err("Imported interchange sessions cannot carry preceding-jump passwords or passphrases; configure them locally after import.".to_string());
    }
    // Same rule for S3 temporary credentials: the token and any
    // STS-minted pair are local secrets. Encrypted backups (which pass
    // `allow_jump_keys`) round-trip them; plaintext interchange does not.
    if !allow_jump_keys && site.extra_fields.keys().any(|key| {
        matches!(
            key.strip_suffix("_raw").unwrap_or(key.as_str()),
            "s3_session_token" | "s3_sts_access_key_id" | "s3_sts_secret_access_key"
        )
    }) {
        return Err("Imported interchange sessions cannot carry S3 session tokens or STS credentials; configure them locally after import.".to_string());
    }
    if site.hostkey.as_deref().is_some_and(|hk| hk.trim() == "*")
        || site.tunnel.hostkey.trim() == "*"
    {
        return Err(WILDCARD_SSH_HOST_KEYS_UNSUPPORTED.to_string());
    }
    for (key, value) in &site.extra_fields {
        if key.is_empty()
            || key.len() > 128
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err("An imported session contains an invalid setting name.".to_string());
        }
        validate_imported_ini_text(value, key)?;
    }
    if let Some(sudo_auto) = site.extra_fields.get("sudo_password_auto") {
        if !matches!(sudo_auto.as_str(), "0" | "1" | "") {
            return Err("Imported sudo_password_auto must be '0' or '1'.".to_string());
        }
    }
    if let Some(alt_fb) = site.extra_fields.get("alt_fallback") {
        if !matches!(alt_fb.as_str(), "0" | "1" | "") {
            return Err("Imported alt_fallback must be '0' or '1'.".to_string());
        }
    }
    if let Some(alt_port) = site.extra_fields.get("alt_port").filter(|v| !v.is_empty()) {
        if alt_port.parse::<u16>().ok().is_none_or(|port| port == 0) {
            return Err("Imported alt_port must be an integer from 1 to 65535.".to_string());
        }
    }
    if let Some(pin) = site
        .extra_fields
        .get("pinned_public_key")
        .filter(|v| !v.trim().is_empty())
    {
        for raw_item in pin.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            if !is_inline_pinned_public_key_token(raw_item) {
                return Err("Imported pinned_public_key must contain valid inline SHA-256 SPKI hashes, not local file paths.".to_string());
            }
        }
    }
    Ok(())
}

pub fn validate_imported_ini_text(value: &str, label: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err(format!(
            "Imported {label} contains unsupported control characters."
        ));
    }
    Ok(())
}

/// A deserialized session used only for validation. Ensure its owned strings
/// do not outlive the review or remain in released allocations afterwards.
struct SecretSite(StoredSite);

impl Drop for SecretSite {
    fn drop(&mut self) {
        scrub_stored_site(&mut self.0);
    }
}

/// Scrub the owned strings of a temporary parsed session.
pub(crate) fn scrub_stored_site(site: &mut StoredSite) {
    use zeroize::Zeroize;
    site.name.zeroize();
    site.host.zeroize();
    site.username.zeroize();
    site.password.zeroize();
    site.password_raw.zeroize();
    site.password_error.zeroize();
    site.key_passphrase.zeroize();
    site.key_passphrase_raw.zeroize();
    site.key_passphrase_error.zeroize();
    site.private_key.zeroize();
    site.hostkey.zeroize();
    site.remote_directory.zeroize();
    site.local_directory.zeroize();
    site.preset.zeroize();
    site.proxy_method.zeroize();
    site.proxy_host.zeroize();
    site.proxy_username.zeroize();
    site.proxy_password.zeroize();
    site.proxy_password_raw.zeroize();
    site.proxy_command.zeroize();
    site.proxy_exclude.zeroize();
    site.proxy_dns.zeroize();
    site.proxy_error.zeroize();
    site.tunnel.host.zeroize();
    site.tunnel.username.zeroize();
    site.tunnel.password.zeroize();
    site.tunnel.keyfile.zeroize();
    site.tunnel.hostkey.zeroize();
    site.tunnel_password_raw.zeroize();
    site.tunnel_passphrase.zeroize();
    site.tunnel_passphrase_raw.zeroize();
    site.tunnel_error.zeroize();
    site.setting_error.zeroize();
    for (mut name, mut value) in std::mem::take(&mut site.extra_fields) {
        name.zeroize();
        value.zeroize();
    }
}

/// Temporary session-store owner for reconstruction. Its contents contain
/// plaintext until the destination vault has re-encrypted the serialized INI.
pub(crate) struct SecretSessionStore(pub(crate) crate::session_store::SessionStore);
impl Drop for SecretSessionStore {
    fn drop(&mut self) {
        self.0.scrub_backup_data();
    }
}

/// Convert the resolved sessions category to INI encrypted with the destination
/// vault key. Existing local material paths are kept only when the complete
/// session is unchanged from the revision-checked destination. This prepares
/// data only: the caller must still publish sessions, materials and settings
/// together in a single transaction.
pub(crate) fn encode_resolved_sessions(
    snapshot: &crate::backup_comparison::SecretSnapshot,
    current: &crate::backup_comparison::SecretSnapshot,
    destination_key: &sshboss_crypto::SessionMasterKey,
) -> Result<zeroize::Zeroizing<String>, String> {
    let categories = snapshot.categories();
    if categories.keys().any(|name| !crate::portable_backup_document::CATEGORIES.contains(&name.as_str())) {
        return Err("Unknown resolved backup category.".into());
    }
    if ["sessions", "ssh_keys", "public_keys", "tls_material"].iter().any(|name| !categories.contains_key(*name)) {
        return Err("Complete resolved sessions and material categories are required.".into());
    }
    crate::backup_comparison::validate_resolved_preset_order(categories)?;
    crate::backup_comparison::validate_resolved_with_current(snapshot, current)?;
    let sessions = snapshot
        .categories()
        .get("sessions")
        .ok_or("Resolved sessions were not included")?;
    let mut store = SecretSessionStore(crate::session_store::SessionStore::new());
    for value in sessions.values() {
        let mut parsed = SecretSite(
            serde::Deserialize::deserialize(value)
                .map_err(|_| "Invalid resolved session schema".to_string())?,
        );
        let site = std::mem::replace(
            &mut parsed.0,
            StoredSite::new("", sshboss_types::ProtocolScheme::Local, ""),
        );
        store.0.upsert(site);
    }
    Ok(zeroize::Zeroizing::new(
        store.0.serialize_ini(Some(destination_key))?,
    ))
}

/// Validate the complete normalized session schema and the same field rules
/// used by selective import. The caller must also validate all material paths
/// and references against the final, resolved categories.
pub fn validate_normalized_site(value: &serde_json::Value) -> Result<(), String> {
    let object = value.as_object().ok_or("Invalid resolved session schema")?;
    const SITE_FIELDS: &[&str] = &[
        "name",
        "protocol",
        "host",
        "port",
        "username",
        "password",
        "password_raw",
        "password_error",
        "key_passphrase",
        "key_passphrase_raw",
        "key_passphrase_error",
        "private_key",
        "hostkey",
        "remote_directory",
        "local_directory",
        "preset",
        "last_used",
        "proxy_method",
        "proxy_host",
        "proxy_port",
        "proxy_username",
        "proxy_password",
        "proxy_password_raw",
        "proxy_command",
        "proxy_exclude",
        "proxy_dns",
        "proxy_localhost",
        "proxy_error",
        "tunnel",
        "tunnel_password_raw",
        "tunnel_passphrase",
        "tunnel_passphrase_raw",
        "tunnel_error",
        "setting_error",
        "extra_fields",
    ];
    if object
        .keys()
        .any(|key| !SITE_FIELDS.contains(&key.as_str()))
    {
        return Err("Resolved session contains an unsupported field.".into());
    }
    let tunnel = object
        .get("tunnel")
        .and_then(serde_json::Value::as_object)
        .ok_or("Invalid resolved session tunnel")?;
    const TUNNEL_FIELDS: &[&str] = &[
        "enabled",
        "host",
        "port",
        "username",
        "password",
        "keyfile",
        "hostkey",
        "local_port",
    ];
    if tunnel
        .keys()
        .any(|key| !TUNNEL_FIELDS.contains(&key.as_str()))
    {
        return Err("Resolved session tunnel contains an unsupported field.".into());
    }
    let site = SecretSite(
        serde::Deserialize::deserialize(value)
            .map_err(|_| "Invalid resolved session schema".to_string())?,
    );
    validate_imported_site(&site.0, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sshboss_types::ProtocolScheme;

    #[test]
    fn resolved_sessions_are_reencrypted_for_the_destination() {
        let mut store = crate::session_store::SessionStore::new();
        let mut site = StoredSite::new("remote", ProtocolScheme::Sftp, "example.test");
        site.password = Some("unique-session-secret".into());
        site.local_directory = "/source/device".into();
        store.upsert(site);
        let mut snapshot = crate::backup_comparison::normalized_sessions(&store).unwrap();
        for category in ["ssh_keys", "public_keys", "tls_material"] { snapshot.include_category(category); }
        let current = crate::backup_comparison::normalized_sessions(&crate::session_store::SessionStore::new()).unwrap();
        let key = sshboss_crypto::SessionMasterKey::from_array([4; 32]);
        let ini = encode_resolved_sessions(&snapshot, &current, &key).unwrap();
        assert!(!ini.contains("unique-session-secret"));
        let restored = crate::session_store::SessionStore::parse_ini(&ini, Some(&key)).unwrap();
        assert_eq!(
            restored.find("remote").unwrap().password.as_deref(),
            Some("unique-session-secret")
        );
        assert!(restored.find("remote").unwrap().local_directory.is_empty());
        let wrong = sshboss_crypto::SessionMasterKey::from_array([5; 32]);
        assert!(crate::backup_comparison::normalized_session_ini(&ini, Some(&wrong)).is_err());
    }

    #[test]
    fn inline_pin_requires_a_complete_sha256_digest() {
        let digest = BASE64_STD.encode([7u8; 32]);
        let unpadded = digest.trim_end_matches('=');
        for pin in [format!("sha256//{digest}"), format!("SHA256:{unpadded}"),
                    "ab".repeat(32), format!("sha256//{}", "ab".repeat(32))] {
            assert!(is_inline_pinned_public_key_token(&pin), "{pin}");
        }
        for pin in ["sha256//", "sha256//abcd", "sha256:zzzz", "*", "/path/to/key.pem"] {
            assert!(!is_inline_pinned_public_key_token(pin), "{pin}");
        }
        let mut site = StoredSite::new("remote", sshboss_types::ProtocolScheme::Sftp, "example.test");
        site.extra_fields.insert("pinned_public_key".into(), "sha256//abcd".into());
        assert!(validate_imported_site(&site, false).is_err());
        site.extra_fields.insert("pinned_public_key".into(), format!("sha256//{digest}"));
        assert!(validate_imported_site(&site, false).is_ok());
    }

    #[test]
    fn shared_validator_rejects_unsafe_fields_and_preserves_jump_policy() {
        let mut site = StoredSite::new("test", ProtocolScheme::Sftp, "example.test");
        assert!(validate_imported_site(&site, false).is_ok());
        site.hostkey = Some("*".into());
        assert_eq!(
            validate_imported_site(&site, false).unwrap_err(),
            WILDCARD_SSH_HOST_KEYS_UNSUPPORTED
        );
        site.hostkey = None;
        site.extra_fields.insert("alt_port".into(), "0".into());
        assert!(validate_imported_site(&site, false).is_err());
        site.extra_fields.remove("alt_port");
        site.extra_fields.insert(
            "tunnel_prior_hops".into(),
            r#"[{"host":"jump","keyfile":"vaultkey://11111111111111111111111111111111"}]"#.into(),
        );
        assert!(validate_imported_site(&site, false).is_err());
        assert!(validate_imported_site(&site, true).is_ok());
        // S3 temporary credentials follow the same interchange rule.
        site.extra_fields.remove("tunnel_prior_hops");
        site.extra_fields.insert("s3_sts_secret_access_key".into(), "minted-secret".into());
        assert!(validate_imported_site(&site, false).is_err());
        assert!(validate_imported_site(&site, true).is_ok());
        site.extra_fields.remove("s3_sts_secret_access_key");
        site.extra_fields.insert("s3_session_token_raw".into(), "sshboss1$AAAA".into());
        assert!(validate_imported_site(&site, false).is_err());
        site.extra_fields.remove("s3_session_token_raw");
        site.extra_fields.insert(
            "tunnel_prior_hops".into(),
            r#"[{"host":"jump","keyfile":"vaultkey://11111111111111111111111111111111"}]"#.into(),
        );
        let value = serde_json::to_value(&site).unwrap();
        assert!(validate_normalized_site(&value).is_ok());
        let mut unexpected = value.clone();
        unexpected["unsupported"] = serde_json::json!(true);
        assert!(validate_normalized_site(&unexpected).is_err());
        assert!(validate_normalized_site(&serde_json::json!({"name":"incomplete"})).is_err());
        site.extra_fields
            .insert("invalid key".into(), "value".into());
        assert!(validate_imported_site(&site, true).is_err());
    }
}
