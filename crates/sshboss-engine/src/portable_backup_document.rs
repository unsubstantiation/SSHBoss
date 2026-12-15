//! Shared, category-oriented backup payload inside the authenticated envelope.
//!
//! Category presence means "included", even when its item map is empty. An
//! absent category means "not included". This module only checks the wire
//! structure and bounds: before publishing, callers must validate every
//! domain's schema, material references and all transaction preconditions.
//! Payload values can include credentials and must never be logged or exposed
//! in previews.

use serde::{Deserialize, Deserializer, Serialize};
use serde::de::{MapAccess, Visitor};
use std::fmt;
use std::collections::BTreeMap;
use zeroize::Zeroize;
use zeroize::Zeroizing;
use crate::backup_comparison::{SecretSnapshot, Snapshot};

const SCHEMA_VERSION: u32 = 1;
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_ITEMS_PER_CATEGORY: usize = 2_000;
const MAX_NAME_BYTES: usize = 1_024;

// Names describe data domains, not backup types or destination builds. Every
// backend and both export modes use the same names; selective exports simply
// omit categories outside the user's selection.
/// Every resolved-backup category name the portable document and its legacy
/// vault and container publications support.
pub const CATEGORIES: &[&str] = &[
    "sessions", "ssh_keys", "public_keys", "tls_material", "ssh_host_keys",
    "transfer_presets", "transfer_preset_order", "preferences", "workspaces", "bookmarks", "bookmark_order",
    "custom_commands", "custom_command_order", "monitor", "accounts", "explorer_commands", "explorer_command_order",
];

#[derive(Serialize)]
struct WireRef<'a> {
    schema: u32,
    categories: &'a Snapshot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireOwned {
    schema: u32,
    categories: UniqueCategories,
}

// serde_json normally keeps the last duplicate map key, which would make a
// reviewed category ambiguous. Reject duplicates at both category and item
// levels, and scrub partially parsed data on any error.
// Reject duplicate keys recursively, not just at the category boundary. The
// value is owned by a zeroizing guard throughout parsing, including errors.
struct UniqueValue(serde_json::Value);
impl Drop for UniqueValue {
    fn drop(&mut self) { crate::backup_comparison::scrub_json(&mut self.0); }
}
impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;
        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = UniqueValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("an unambiguous JSON value") }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> { Ok(UniqueValue(v.into())) }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> { Ok(UniqueValue(v.into())) }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> { Ok(UniqueValue(v.into())) }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v).map(|n| UniqueValue(n.into())).ok_or_else(|| E::custom("Invalid JSON number"))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> { Ok(UniqueValue(v.to_owned().into())) }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> { Ok(UniqueValue(v.into())) }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> { Ok(UniqueValue(serde_json::Value::Null)) }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> { Ok(UniqueValue(serde_json::Value::Null)) }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut result = UniqueValue(serde_json::Value::Array(Vec::new()));
                while let Some(mut value) = seq.next_element::<UniqueValue>()? {
                    result.0.as_array_mut().expect("array").push(std::mem::take(&mut value.0));
                }
                Ok(result)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut result = UniqueValue(serde_json::Value::Object(Default::default()));
                while let Some(key) = map.next_key::<String>()? {
                    let mut key = Zeroizing::new(key);
                    let object = result.0.as_object_mut().expect("object");
                    if object.contains_key(key.as_str()) { return Err(serde::de::Error::custom("Duplicate nested backup field")); }
                    let mut value = map.next_value::<UniqueValue>()?;
                    object.insert(std::mem::take(&mut *key), std::mem::take(&mut value.0));
                }
                Ok(result)
            }
        }
        deserializer.deserialize_any(ValueVisitor)
    }
}

#[derive(Default)]
struct UniqueItems(BTreeMap<String, serde_json::Value>);
impl Drop for UniqueItems {
    fn drop(&mut self) {
        for (mut key, mut value) in std::mem::take(&mut self.0) {
            key.zeroize();
            crate::backup_comparison::scrub_json(&mut value);
        }
    }
}
impl<'de> Deserialize<'de> for UniqueItems {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ItemsVisitor;
        impl<'de> Visitor<'de> for ItemsVisitor {
            type Value = UniqueItems;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a map of uniquely named backup items") }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut result = UniqueItems::default();
                while let Some(key) = map.next_key::<String>()? {
                    let mut key = Zeroizing::new(key);
                    if result.0.len() >= MAX_ITEMS_PER_CATEGORY {
                        return Err(serde::de::Error::custom("Too many backup items"));
                    }
                    if result.0.contains_key(key.as_str()) {
                        return Err(serde::de::Error::custom("Duplicate backup item"));
                    }
                    let mut value = map.next_value::<UniqueValue>()?;
                    result.0.insert(std::mem::take(&mut *key), std::mem::take(&mut value.0));
                }
                Ok(result)
            }
        }
        deserializer.deserialize_map(ItemsVisitor)
    }
}

#[derive(Default)]
struct UniqueCategories(Snapshot);
impl Drop for UniqueCategories {
    fn drop(&mut self) { drop(SecretSnapshot::from_categories(std::mem::take(&mut self.0))); }
}
impl<'de> Deserialize<'de> for UniqueCategories {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CategoriesVisitor;
        impl<'de> Visitor<'de> for CategoriesVisitor {
            type Value = UniqueCategories;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a map of uniquely named backup categories") }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut result = UniqueCategories::default();
                while let Some(key) = map.next_key::<String>()? {
                    let mut key = Zeroizing::new(key);
                    if result.0.len() >= CATEGORIES.len() {
                        return Err(serde::de::Error::custom("Too many backup categories"));
                    }
                    if result.0.contains_key(key.as_str()) {
                        return Err(serde::de::Error::custom("Duplicate backup category"));
                    }
                    let mut items = map.next_value::<UniqueItems>()?;
                    result.0.insert(std::mem::take(&mut *key), std::mem::take(&mut items.0));
                }
                Ok(result)
            }
        }
        deserializer.deserialize_map(CategoriesVisitor)
    }
}

fn validate_shape(categories: &Snapshot) -> Result<(), String> {
    if categories.len() > CATEGORIES.len() {
        return Err("Too many backup categories.".into());
    }
    for (name, items) in categories {
        if !CATEGORIES.contains(&name.as_str()) {
            return Err("Unsupported backup category.".into());
        }
        if items.len() > MAX_ITEMS_PER_CATEGORY {
            return Err(format!("Too many items in backup category '{name}'."));
        }
        if items.keys().any(|key| key.is_empty() || key.len() > MAX_NAME_BYTES || key.chars().any(char::is_control)) {
            return Err(format!("Invalid item identity in backup category '{name}'."));
        }
        if matches!(name.as_str(), "sessions" | "ssh_keys" | "public_keys" | "tls_material" | "transfer_presets")
            && items.keys().any(|key| *key != key.to_ascii_lowercase())
        {
            return Err(format!("Noncanonical item identity in backup category '{name}'."));
        }
    }
    Ok(())
}

/// Encode a private normalized snapshot. The returned JSON buffer zeroizes on
/// drop, and is only suitable for immediate encryption, never plaintext export.
pub fn encode(snapshot: &SecretSnapshot) -> Result<Zeroizing<Vec<u8>>, String> {
    validate_shape(snapshot.categories())?;
    let document = WireRef { schema: SCHEMA_VERSION, categories: snapshot.categories() };
    let encoded = Zeroizing::new(serde_json::to_vec(&document).map_err(|_| "Cannot encode backup document.")?);
    if encoded.len() > MAX_DOCUMENT_BYTES { return Err("Backup document exceeds size limit.".into()); }
    Ok(encoded)
}

/// Parse a private snapshot, retaining absent/empty category semantics. This
/// is not authorization to restore: validate categories and references first.
pub fn decode(bytes: &[u8]) -> Result<SecretSnapshot, String> {
    if bytes.len() > MAX_DOCUMENT_BYTES { return Err("Backup document exceeds size limit.".into()); }
    let mut document: WireOwned = serde_json::from_slice(bytes).map_err(|_| "Invalid backup document.")?;
    if document.schema != SCHEMA_VERSION { return Err("Unsupported backup document schema.".into()); }
    validate_shape(&document.categories.0)?;
    Ok(SecretSnapshot::from_categories(std::mem::take(&mut document.categories.0)))
}

/// Encrypt a normalized document with the common version-independent header.
pub fn seal(snapshot: &SecretSnapshot, password: &str) -> Result<Vec<u8>, String> {
    let plaintext = encode(snapshot)?;
    crate::portable_backup_envelope::seal(&plaintext, password, MAX_DOCUMENT_BYTES)
}

/// Authenticate and parse a normalized document. The caller must perform
/// domain-specific validation and use a transactional backend for publication.
pub fn open(bytes: &[u8], password: &str) -> Result<SecretSnapshot, String> {
    let plaintext = crate::portable_backup_envelope::open(bytes, password, MAX_DOCUMENT_BYTES)?;
    let mut snapshot = decode(&plaintext)?;
    snapshot.strip_remote_local_folders();
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup_comparison::{compare, normalized_sessions, ChangeKind};
    use crate::session_store::{SessionStore, StoredSite};
    use sshboss_types::ProtocolScheme;

    #[test]
    fn encrypted_document_preserves_categories_and_hides_secrets() {
        let mut store = SessionStore::new();
        let mut site = StoredSite::new("example", ProtocolScheme::Sftp, "example.test");
        site.password = Some("unique secret password".into());
        store.upsert(site);
        let mut original = normalized_sessions(&store).unwrap();
        original.include_category("ssh_keys"); // explicitly empty
        let sealed = seal(&original, "backup password").unwrap();
        assert!(!sealed.windows(b"unique secret password".len()).any(|w| w == b"unique secret password"));
        let reopened = open(&sealed, "backup password").unwrap();
        assert!(reopened.categories()["ssh_keys"].is_empty());
        assert!(!reopened.categories().contains_key("preferences"));
        let preview = compare(original.categories(), reopened.categories());
        assert!(preview.categories.iter().flat_map(|category| &category.items).all(|item| item.kind == ChangeKind::Unchanged));
        assert!(!serde_json::to_string(&preview.categories).unwrap().contains("unique secret password"));
        assert!(open(&sealed, "wrong password").is_err());
        let mut tampered = sealed.clone();
        tampered[crate::portable_backup_envelope::HEADER_LEN] ^= 1;
        assert!(open(&tampered, "backup password").is_err());
    }

    #[test]
    fn older_remote_folders_are_silently_removed_on_open() {
        let mut store = SessionStore::new();
        store.upsert(StoredSite::new("remote", ProtocolScheme::Sftp, "example.test"));
        let mut local = StoredSite::new("local", ProtocolScheme::Local, "");
        local.local_directory = "/local".into();
        local.extra_fields.insert("other_local_dir".into(), "/other-local".into());
        store.upsert(local);
        let original = normalized_sessions(&store).unwrap();
        let mut old = original.categories().clone();
        let remote = old.get_mut("sessions").unwrap().get_mut("remote").unwrap();
        remote["local_directory"] = "/old-device".into();
        remote["extra_fields"]["other_local_dir"] = "/old-other".into();
        let legacy = SecretSnapshot::from_categories(old);
        let bytes = seal(&legacy, "backup password").unwrap();
        let reopened = open(&bytes, "backup password").unwrap();
        assert_eq!(reopened.categories(), original.categories());
        assert_eq!(reopened.categories()["sessions"]["local"]["extra_fields"]["other_local_dir"], "/other-local");
    }

    #[test]
    fn nested_json_values_roundtrip_without_changing_types() {
        let input = br#"{"schema":1,"categories":{"preferences":{"value":{"null":null,"bool":true,"negative":-12,"positive":12,"fraction":1.5,"array":["text",{},[]]}}}}"#;
        let snapshot = decode(input).unwrap();
        let encoded = encode(&snapshot).unwrap();
        let decoded = decode(&encoded).unwrap();
        assert_eq!(snapshot.categories(), decoded.categories());
    }

    #[test]
    fn rejects_unknown_categories_versions_and_invalid_identities() {
        for document in [
            br#"{"schema":2,"categories":{}}"#.as_slice(),
            br#"{"schema":1,"categories":{"unsupported":{}}}"#.as_slice(),
            br#"{"schema":1,"categories":{"sessions":{"":{}}}}"#.as_slice(),
            br#"{"schema":1,"categories":{"sessions":{"Prod":{}}}}"#.as_slice(),
            br#"{"schema":1,"categories":{},"unexpected":true}"#.as_slice(),
            br#"{"schema":1,"categories":{"sessions":{},"sessions":{}}}"#.as_slice(),
            br#"{"schema":1,"categories":{"sessions":{"same":{},"same":{}}}}"#.as_slice(),
            br#"{"schema":1,"categories":{"sessions":{"item":{"password":"one","password":"two"}}}}"#.as_slice(),
            br#"{"schema":1,"categories":{"sessions":{"item":{"array":[{"field":1,"field":2}]}}}}"#.as_slice(),
            br#"{"schema":1,"categories":{"sessions":{"item":{"x":1,"\u0078":2}}}}"#.as_slice(),
        ] {
            assert!(decode(document).is_err());
        }
    }
}
