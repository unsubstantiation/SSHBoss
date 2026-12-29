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
use sshboss_types::date::utc_ymdhms;
use crate::backup_comparison::{SecretSnapshot, Snapshot};

const SCHEMA_VERSION: u32 = 1;
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_ITEMS_PER_CATEGORY: usize = 2_000;
const MAX_NAME_BYTES: usize = 1_024;

// Names describe data domains, not backup types or destination builds. Every
// backend and both export modes use the same names; selective exports simply
// omit categories outside the user's selection.
/// Every backup category name.
pub const CATEGORIES: &[&str] = &[
    "sessions", "ssh_keys", "public_keys", "tls_material", "ssh_host_keys",
    "transfer_presets", "transfer_preset_order", "preferences", "workspaces", "bookmarks", "bookmark_order",
    "custom_commands", "custom_command_order", "monitor",
];

/// Categories written by builds before 2026-12-23, when the accounts and
/// explorer-command domains were removed. Decoding accepts (and drops) them
/// so those backup files remain importable; encoding never writes them.
const LEGACY_CATEGORIES: &[&str] = &["accounts", "explorer_commands", "explorer_command_order"];
const MAX_PARSED_CATEGORIES: usize = CATEGORIES.len() + LEGACY_CATEGORIES.len();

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

/// Reads a map whose keys may not repeat into `into`, which keeps what was read
/// so far when this fails. `refusals` are the errors for too many entries and
/// for a repeated key; `take` moves the value out of its zeroizing guard.
fn read_unique_map<'de, A: MapAccess<'de>, G: Deserialize<'de>, T>(
    mut map: A,
    into: &mut BTreeMap<String, T>,
    limit: usize,
    refusals: [&str; 2],
    take: impl Fn(&mut G) -> T,
) -> Result<(), A::Error> {
    while let Some(key) = map.next_key::<String>()? {
        let mut key = Zeroizing::new(key);
        if into.len() >= limit {
            return Err(serde::de::Error::custom(refusals[0]));
        }
        if into.contains_key(key.as_str()) {
            return Err(serde::de::Error::custom(refusals[1]));
        }
        let mut value = map.next_value::<G>()?;
        into.insert(std::mem::take(&mut *key), take(&mut value));
    }
    Ok(())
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
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let mut result = UniqueItems::default();
                read_unique_map(map, &mut result.0, MAX_ITEMS_PER_CATEGORY, ["Too many backup items", "Duplicate backup item"],
                    |value: &mut UniqueValue| std::mem::take(&mut value.0))?;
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
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let mut result = UniqueCategories::default();
                read_unique_map(map, &mut result.0, MAX_PARSED_CATEGORIES, ["Too many backup categories", "Duplicate backup category"],
                    |items: &mut UniqueItems| std::mem::take(&mut items.0))?;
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
    // Drop categories retired on 2026-12-23 instead of rejecting backup
    // files written by earlier builds; their domains no longer exist.
    for legacy in LEGACY_CATEGORIES {
        if let Some(mut items) = document.categories.0.remove(*legacy) {
            for (mut name, mut value) in std::mem::take(&mut items) {
                name.zeroize();
                crate::backup_comparison::scrub_json(&mut value);
            }
        }
    }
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
    decode(&plaintext)
}

/// Shared backup filename, in UTC with an hour-resolution timestamp.
pub fn timestamped_filename(unix_seconds: u64) -> String {
    let (year, month, day, hour, ..) = utc_ymdhms(unix_seconds as i64);
    format!("keys-{:02}-{month:02}-{day:02}-{hour:02}.sshboss", year % 100)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup_comparison::{compare, normalized_sessions, ChangeKind};
    use crate::session_store::{SessionStore, StoredSite};
    use sshboss_types::ProtocolScheme;

    #[test]
    fn backup_filenames_use_utc_hours() {
        assert_eq!(timestamped_filename(0), "keys-70-01-01-00.sshboss");
        assert_eq!(timestamped_filename(1_796_150_400), "keys-26-12-01-18.sshboss");
    }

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
    fn retired_categories_from_earlier_backups_are_dropped_not_rejected() {
        // A full backup written before 2026-12-23 carried every category
        // below, including the three retired domains (17 in total). It must
        // still decode so the file remains importable.
        let mut text = String::from("{\"schema\":1,\"categories\":{");
        for (index, name) in CATEGORIES.iter().chain(LEGACY_CATEGORIES).enumerate() {
            if index > 0 { text.push(','); }
            text.push_str(&format!("\"{name}\":{{}}"));
        }
        text.push_str("}}");
        let snapshot = decode(text.as_bytes()).unwrap();
        assert_eq!(snapshot.categories().len(), CATEGORIES.len());
        for legacy in LEGACY_CATEGORIES {
            assert!(!snapshot.categories().contains_key(*legacy));
        }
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
