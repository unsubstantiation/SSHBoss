//! Key-file references and per-hop credentials for the ordered preceding-jump
//! setting.
//!
//! Keep credential lifecycle code on the same parser: silently ignoring a
//! malformed list during backup, staging or restore could orphan a key.
//!
//! The stored JSON list never carries secrets. A hop may declare
//! `"has_password": true` / `"has_key_passphrase": true`; the secret itself
//! lives in a sibling session field (`tunnel_hop_password_<id>` /
//! `tunnel_hop_passphrase_<id>`, where `<id>` derives from the hop's host,
//! port and username) inside the encrypted vault record. Secrets enter
//! through [`extract_prior_hop_secrets`] as write-only input fields
//! (`"password"` / `"key_passphrase"` in the JSON the user types or passes
//! to the script engine) and are extracted before the list is stored or
//! shown. [`map_jump_keyfiles`] operates on stored lists and therefore
//! rejects the input-only secret fields outright.

use serde_json::Value;
use std::collections::BTreeMap;

pub fn map_jump_keyfiles<F>(raw: &str, mut map: F) -> Result<String, String>
where
    F: FnMut(&str) -> Result<String, String>,
{
    if raw.len() > 8192 { return Err("SSH jump list is too large.".into()); }
    if raw.trim().is_empty() { return Ok(raw.to_string()); }
    let mut value: Value = serde_json::from_str(raw).map_err(|_| "Invalid SSH jump list.".to_string())?;
    let hops = value.as_array_mut().ok_or("SSH jump list must be an array.")?;
    if hops.len() > 7 { return Err("At most seven preceding SSH jumps are supported.".into()); }
    for hop in hops {
        let object = hop.as_object_mut().ok_or("Each SSH jump must be an object.")?;
        if object.keys().any(|key| !matches!(key.as_str(), "host" | "port" | "username" | "hostkey" | "keyfile" | "use_tunnel_passphrase" | "has_password" | "has_key_passphrase")) {
            return Err("SSH jump contains an unsupported field; passwords and private material cannot be stored in the jump list.".into());
        }
        for flag in ["has_password", "has_key_passphrase"] {
            if let Some(value) = object.get(flag) {
                if !value.is_boolean() {
                    return Err(format!("SSH jump field '{flag}' must be a boolean."));
                }
            }
        }
        if let Some(key) = object.get_mut("keyfile") {
            let path = key.as_str().ok_or("SSH jump keyfile must be text.")?;
            if path.trim().is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
                return Err("Invalid SSH jump keyfile reference.".into());
            }
            *key = Value::String(map(path)?);
        }
    }
    serde_json::to_string(&value).map_err(|_| "Cannot serialize SSH jump list.".to_string())
}

pub fn jump_keyfiles(raw: &str) -> Result<Vec<String>, String> {
    let mut paths = Vec::new();
    map_jump_keyfiles(raw, |path| { paths.push(path.to_string()); Ok(path.to_string()) })?;
    Ok(paths)
}

/// Session-field prefixes holding a preceding hop's own password / key
/// passphrase. The suffix is [`hop_secret_id`].
pub const HOP_PASSWORD_FIELD_PREFIX: &str = "tunnel_hop_password_";
pub const HOP_PASSPHRASE_FIELD_PREFIX: &str = "tunnel_hop_passphrase_";
/// Markers left in a spec when a hop declares a stored credential that the
/// current caller could not resolve (see [`apply_extracted_hop_secrets`]).
/// A save handler translates them from the previously stored site with
/// [`resolve_hop_keep_markers`] before the spec is persisted; they must
/// never be stored themselves.
pub const HOP_KEEP_PASSWORD_PREFIX: &str = "tunnel_hop_keep_password_";
pub const HOP_KEEP_PASSPHRASE_PREFIX: &str = "tunnel_hop_keep_passphrase_";

/// Stable identity for one hop's stored credentials. Keying by host, port
/// and username means editing any of them makes the old secret unreachable
/// (fail closed) instead of silently applying it to a different hop.
pub fn hop_secret_id(host: &str, port: u16, username: &str) -> String {
    let identity = format!("{host}\0{port}\0{username}");
    sshboss_crypto::digests::sha256_hex(identity.as_bytes())[..32].to_string()
}

pub fn hop_password_field(host: &str, port: u16, username: &str) -> String {
    format!("{HOP_PASSWORD_FIELD_PREFIX}{}", hop_secret_id(host, port, username))
}

pub fn hop_passphrase_field(host: &str, port: u16, username: &str) -> String {
    format!("{HOP_PASSPHRASE_FIELD_PREFIX}{}", hop_secret_id(host, port, username))
}

/// Whether a session field carries a preceding hop's secret.
pub fn is_hop_secret_field(key: &str) -> bool {
    key.starts_with(HOP_PASSWORD_FIELD_PREFIX) || key.starts_with(HOP_PASSPHRASE_FIELD_PREFIX)
}

/// Whether a session field is an unresolved keep marker (see
/// [`HOP_KEEP_PASSWORD_PREFIX`]).
pub fn is_hop_keep_marker(key: &str) -> bool {
    key.starts_with(HOP_KEEP_PASSWORD_PREFIX) || key.starts_with(HOP_KEEP_PASSPHRASE_PREFIX)
}

/// The secret field a keep marker refers to.
pub fn keep_marker_field(marker: &str) -> Option<String> {
    if let Some(id) = marker.strip_prefix(HOP_KEEP_PASSWORD_PREFIX) {
        return Some(format!("{HOP_PASSWORD_FIELD_PREFIX}{id}"));
    }
    if let Some(id) = marker.strip_prefix(HOP_KEEP_PASSPHRASE_PREFIX) {
        return Some(format!("{HOP_PASSPHRASE_FIELD_PREFIX}{id}"));
    }
    None
}

/// What a hop's typed JSON says to do with its stored credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HopSecretAction {
    /// A non-empty secret was supplied; store it.
    Set(String),
    /// The hop declares a stored credential (`has_password` / empty secret
    /// field) that must be carried over unchanged. The page never receives
    /// the secret, so an unchanged form round-trips this way.
    Keep,
    /// No secret was supplied and none is declared; drop any stored one.
    Clear,
}

/// The extracted credential actions for one hop, keyed by session field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedHopSecrets {
    pub password_field: String,
    pub password: HopSecretAction,
    pub passphrase_field: String,
    pub passphrase: HopSecretAction,
}

fn hop_secret_action(object: &serde_json::Map<String, Value>, secret_key: &str, has_key: &str) -> Result<HopSecretAction, String> {
    let declared = object.get(has_key).and_then(Value::as_bool).unwrap_or(false);
    if let Some(value) = object.get(secret_key) {
        let secret = value.as_str().ok_or_else(|| format!("SSH jump field '{secret_key}' must be text."))?;
        if secret.len() > 4096 || secret.chars().any(char::is_control) {
            return Err(format!("SSH jump field '{secret_key}' is too large or contains control characters."));
        }
        if !secret.is_empty() {
            return Ok(HopSecretAction::Set(secret.to_string()));
        }
        return Ok(if declared { HopSecretAction::Keep } else { HopSecretAction::Clear });
    }
    Ok(if declared { HopSecretAction::Keep } else { HopSecretAction::Clear })
}

/// Splits write-only hop secrets out of a typed jump list. Returns the
/// sanitized JSON that may be stored and shown (secret fields removed,
/// `has_password` / `has_key_passphrase` markers rewritten to match the
/// actions) plus one [`ExtractedHopSecrets`] per hop, in list order.
pub fn extract_prior_hop_secrets(raw: &str) -> Result<(String, Vec<ExtractedHopSecrets>), String> {
    if raw.len() > 8192 { return Err("SSH jump list is too large.".into()); }
    if raw.trim().is_empty() { return Ok((raw.to_string(), Vec::new())); }
    let mut value: Value = serde_json::from_str(raw).map_err(|_| "Invalid SSH jump list.".to_string())?;
    let hops = value.as_array_mut().ok_or("SSH jump list must be an array.")?;
    if hops.len() > 7 { return Err("At most seven preceding SSH jumps are supported.".into()); }
    let mut extracted = Vec::with_capacity(hops.len());
    for hop in hops {
        let object = hop.as_object_mut().ok_or("Each SSH jump must be an object.")?;
        if object.keys().any(|key| !matches!(key.as_str(), "host" | "port" | "username" | "hostkey" | "keyfile" | "use_tunnel_passphrase" | "has_password" | "has_key_passphrase" | "password" | "key_passphrase")) {
            return Err("SSH jump contains an unsupported field.".into());
        }
        for flag in ["has_password", "has_key_passphrase"] {
            if let Some(value) = object.get(flag) {
                if !value.is_boolean() {
                    return Err(format!("SSH jump field '{flag}' must be a boolean."));
                }
            }
        }
        let host = object.get("host").and_then(Value::as_str).unwrap_or("").to_string();
        let port = object.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).unwrap_or(22);
        let username = object.get("username").and_then(Value::as_str).unwrap_or("").to_string();
        let use_tunnel_passphrase = object.get("use_tunnel_passphrase").and_then(Value::as_bool).unwrap_or(false);
        let password = hop_secret_action(object, "password", "has_password")?;
        let passphrase = hop_secret_action(object, "key_passphrase", "has_key_passphrase")?;
        if use_tunnel_passphrase && passphrase != HopSecretAction::Clear {
            return Err("An SSH jump cannot have its own key passphrase and use_tunnel_passphrase at the same time.".into());
        }
        object.remove("password");
        object.remove("key_passphrase");
        if password == HopSecretAction::Clear {
            object.remove("has_password");
        } else {
            object.insert("has_password".to_string(), Value::Bool(true));
        }
        if passphrase == HopSecretAction::Clear {
            object.remove("has_key_passphrase");
        } else {
            object.insert("has_key_passphrase".to_string(), Value::Bool(true));
        }
        extracted.push(ExtractedHopSecrets {
            password_field: hop_password_field(&host, port, &username),
            password,
            passphrase_field: hop_passphrase_field(&host, port, &username),
            passphrase,
        });
    }
    let sanitized = serde_json::to_string(&value).map_err(|_| "Cannot serialize SSH jump list.".to_string())?;
    Ok((sanitized, extracted))
}

fn apply_one_secret(
    fields: &mut BTreeMap<String, String>,
    previous: &BTreeMap<String, String>,
    field: &str,
    action: &HopSecretAction,
    keep_prefix: &str,
    real_prefix: &str,
    resolve_keep: &dyn Fn(&str) -> Option<String>,
) {
    match action {
        HopSecretAction::Set(secret) => {
            fields.insert(field.to_string(), secret.clone());
        }
        HopSecretAction::Clear => {}
        HopSecretAction::Keep => {
            if let Some(secret) = previous.get(field).cloned().or_else(|| resolve_keep(field)) {
                if !secret.is_empty() {
                    fields.insert(field.to_string(), secret.clone());
                    return;
                }
            }
            if let Some(id) = field.strip_prefix(real_prefix) {
                fields.insert(format!("{keep_prefix}{id}"), "1".to_string());
            }
        }
    }
}

/// Applies extracted hop credentials to a spec's raw fields. Every existing
/// hop-secret and keep-marker field is dropped first, so secrets for hops
/// that were removed or edited no longer linger. `Keep` actions carry the
/// previous value over from `fields` itself, falling back to
/// `resolve_keep`; when neither has it, a keep marker is left for the
/// caller's save handler to resolve (see [`resolve_hop_keep_markers`]).
pub fn apply_extracted_hop_secrets(
    fields: &mut BTreeMap<String, String>,
    extracted: &[ExtractedHopSecrets],
    resolve_keep: &dyn Fn(&str) -> Option<String>,
) {
    let previous: BTreeMap<String, String> = fields
        .iter()
        .filter(|(key, _)| is_hop_secret_field(key))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    fields.retain(|key, _| !is_hop_secret_field(key) && !is_hop_keep_marker(key));
    for item in extracted {
        apply_one_secret(fields, &previous, &item.password_field, &item.password, HOP_KEEP_PASSWORD_PREFIX, HOP_PASSWORD_FIELD_PREFIX, resolve_keep);
        apply_one_secret(fields, &previous, &item.passphrase_field, &item.passphrase, HOP_KEEP_PASSPHRASE_PREFIX, HOP_PASSPHRASE_FIELD_PREFIX, resolve_keep);
    }
}

/// Removes the `has_password` / `has_key_passphrase` declarations from a
/// stored jump list, for plaintext exports that carry no hop credentials:
/// the imported site then simply does not declare a stored credential
/// instead of failing closed at connect time.
pub fn strip_hop_credential_markers(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() { return Ok(raw.to_string()); }
    let mut value: Value = serde_json::from_str(raw).map_err(|_| "Invalid SSH jump list.".to_string())?;
    let hops = value.as_array_mut().ok_or("SSH jump list must be an array.")?;
    for hop in hops {
        let object = hop.as_object_mut().ok_or("Each SSH jump must be an object.")?;
        object.remove("has_password");
        object.remove("has_key_passphrase");
    }
    serde_json::to_string(&value).map_err(|_| "Cannot serialize SSH jump list.".to_string())
}

/// Replaces every keep marker in `fields` with the secret `resolve` returns
/// for the real field. Fails closed when a marked credential is not stored:
/// connecting without it would silently change the hop's authentication.
pub fn resolve_hop_keep_markers(
    fields: &mut BTreeMap<String, String>,
    resolve: &dyn Fn(&str) -> Option<String>,
) -> Result<(), String> {
    let markers: Vec<String> = fields.keys().filter(|key| is_hop_keep_marker(key)).cloned().collect();
    for marker in markers {
        fields.remove(&marker);
        let field = keep_marker_field(&marker).ok_or("Invalid preceding-jump credential marker.")?;
        match resolve(&field) {
            Some(secret) if !secret.is_empty() => {
                fields.insert(field, secret);
            }
            _ => {
                return Err("A preceding SSH jump is marked as having a stored credential, but none is stored for it; re-enter the credential or remove the marker from the jump list.".to_string());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_references_are_mapped_and_malformed_lists_fail_closed() {
        let raw = r#"[{"host":"jump","keyfile":"vaultkey://abc"},{"host":"other"}]"#;
        assert_eq!(jump_keyfiles(raw).unwrap(), vec!["vaultkey://abc"]);
        let mapped = map_jump_keyfiles(raw, |_| Ok("rewritten".into())).unwrap();
        assert_eq!(jump_keyfiles(&mapped).unwrap(), vec!["rewritten"]);
        for invalid in ["{", "{}", "[1]", r#"[{"keyfile":3}]"#, r#"[{"keyfile":""}]"#, r#"[{"password":"secret"}]"#, r#"[{"has_password":"yes"}]"#] {
            assert!(jump_keyfiles(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn extraction_separates_secrets_and_rewrites_markers() {
        let raw = r#"[{"host":"first.example","port":2222,"username":"alice","hostkey":"SHA256:x","password":"hop-secret","key_passphrase":"hop-pass"},{"host":"second.example","port":22,"username":"bob","hostkey":"SHA256:y","has_password":true},{"host":"third.example"}]"#;
        let (sanitized, extracted) = extract_prior_hop_secrets(raw).unwrap();
        assert!(!sanitized.contains("hop-secret") && !sanitized.contains("hop-pass"), "{sanitized}");
        let hops: Value = serde_json::from_str(&sanitized).unwrap();
        let hops = hops.as_array().unwrap();
        assert_eq!(hops[0]["has_password"], Value::Bool(true));
        assert_eq!(hops[0]["has_key_passphrase"], Value::Bool(true));
        assert_eq!(hops[1]["has_password"], Value::Bool(true));
        assert!(hops[2].get("has_password").is_none());
        let id = hop_secret_id("first.example", 2222, "alice");
        assert_eq!(extracted[0].password_field, format!("{HOP_PASSWORD_FIELD_PREFIX}{id}"));
        assert_eq!(extracted[0].password, HopSecretAction::Set("hop-secret".into()));
        assert_eq!(extracted[0].passphrase, HopSecretAction::Set("hop-pass".into()));
        assert_eq!(extracted[1].password, HopSecretAction::Keep);
        assert_eq!(extracted[2].password, HopSecretAction::Clear);
        // The sanitized list is a valid stored list.
        assert!(jump_keyfiles(&sanitized).is_ok());
        // Empty secret with the marker keeps; without it clears.
        let (_, kept) = extract_prior_hop_secrets(r#"[{"host":"h","password":"","has_password":true}]"#).unwrap();
        assert_eq!(kept[0].password, HopSecretAction::Keep);
        let (_, cleared) = extract_prior_hop_secrets(r#"[{"host":"h","password":""}]"#).unwrap();
        assert_eq!(cleared[0].password, HopSecretAction::Clear);
        // Own passphrase plus the shared tunnel passphrase is refused.
        assert!(extract_prior_hop_secrets(r#"[{"host":"h","key_passphrase":"x","use_tunnel_passphrase":true}]"#).is_err());
        assert!(extract_prior_hop_secrets(r#"[{"host":"h","password":3}]"#).is_err());
        assert!(extract_prior_hop_secrets(r#"[{"host":"h","surprise":true}]"#).is_err());
    }

    #[test]
    fn apply_purges_orphans_carries_keeps_and_marks_unresolved() {
        let raw = r#"[{"host":"first.example","port":2222,"username":"alice","password":"new-secret"}]"#;
        let (_, extracted) = extract_prior_hop_secrets(raw).unwrap();
        let field = &extracted[0].password_field;
        let mut fields = BTreeMap::new();
        fields.insert("tunnel_hop_password_orphan".to_string(), "stale".to_string());
        fields.insert(field.clone(), "old-secret".to_string());
        apply_extracted_hop_secrets(&mut fields, &extracted, &|_| None);
        assert_eq!(fields.get(field).map(String::as_str), Some("new-secret"));
        assert!(!fields.contains_key("tunnel_hop_password_orphan"));

        // Keep resolves from the previous fields, then from the resolver,
        // and otherwise leaves a marker that the save handler can resolve.
        let keep_raw = r#"[{"host":"first.example","port":2222,"username":"alice","has_password":true}]"#;
        let (_, keep_extracted) = extract_prior_hop_secrets(keep_raw).unwrap();
        let mut fields = BTreeMap::from([(field.clone(), "old-secret".to_string())]);
        apply_extracted_hop_secrets(&mut fields, &keep_extracted, &|_| None);
        assert_eq!(fields.get(field).map(String::as_str), Some("old-secret"));

        let mut fields = BTreeMap::new();
        apply_extracted_hop_secrets(&mut fields, &keep_extracted, &|f| (f == field).then(|| "resolver-secret".to_string()));
        assert_eq!(fields.get(field).map(String::as_str), Some("resolver-secret"));

        let mut fields = BTreeMap::new();
        apply_extracted_hop_secrets(&mut fields, &keep_extracted, &|_| None);
        let id = hop_secret_id("first.example", 2222, "alice");
        let marker = format!("{HOP_KEEP_PASSWORD_PREFIX}{id}");
        assert_eq!(fields.get(&marker).map(String::as_str), Some("1"));
        assert_eq!(keep_marker_field(&marker).as_deref(), Some(field.as_str()));
        resolve_hop_keep_markers(&mut fields, &|f| (f == field).then(|| "stored-secret".to_string())).unwrap();
        assert_eq!(fields.get(field).map(String::as_str), Some("stored-secret"));
        assert!(!fields.contains_key(&marker));

        let mut fields = BTreeMap::from([(marker.clone(), "1".to_string())]);
        assert!(resolve_hop_keep_markers(&mut fields, &|_| None).is_err());
    }
}
