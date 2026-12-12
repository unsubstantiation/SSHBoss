//! Key-file references embedded in the ordered preceding-jump setting.
//!
//! Keep credential lifecycle code on the same parser: silently ignoring a
//! malformed list during backup, staging or restore could orphan a key.
use serde_json::Value;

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
        if object.keys().any(|key| !matches!(key.as_str(), "host" | "port" | "username" | "hostkey" | "keyfile" | "use_tunnel_passphrase" | "auth_gssapi" | "gssapi_fwd_tgt" | "logical_host")) {
            return Err("SSH jump contains an unsupported field; passwords and private material cannot be stored in the jump list.".into());
        }
        if let Some(key) = object.get_mut("keyfile") {
            let path = key.as_str().ok_or("SSH jump keyfile must be text.")?;
            if path.trim().is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
                return Err("Invalid SSH jump keyfile reference.".into());
            }
            *key = Value::String(map(path)?);
        }
    }
    serde_json::to_string(&value).map_err(|_| "Cannot serialize SSH jump list.".into())
}

pub fn jump_keyfiles(raw: &str) -> Result<Vec<String>, String> {
    let mut paths = Vec::new();
    map_jump_keyfiles(raw, |path| { paths.push(path.to_string()); Ok(path.to_string()) })?;
    Ok(paths)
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
        for invalid in ["{", "{}", "[1]", r#"[{"keyfile":3}]"#, r#"[{"keyfile":""}]"#, r#"[{"password":"secret"}]"#] {
            assert!(jump_keyfiles(invalid).is_err(), "{invalid}");
        }
    }
}
