//! In-memory comparison and resolution of named backup categories.
//!
//! This is a planning primitive, not a restore implementation. Callers must
//! translate each domain into stable, unique item identities, validate all
//! dependencies, and publish the resolved data transactionally. Values can
//! contain secrets: previews deliberately expose only identities and change
//! kinds, never values. A missing backup category means "not included", not an
//! instruction to delete the destination category.

use std::collections::{BTreeMap, BTreeSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub type Category = BTreeMap<String, Value>;
pub type Snapshot = BTreeMap<String, Category>;

/// A temporary, secret-bearing normalized snapshot. It is deliberately neither
/// serializable nor debuggable. All values and keys are scrubbed on drop,
/// including when construction or planning fails.
pub struct SecretSnapshot {
    categories: Snapshot,
}

pub(crate) fn scrub_json(value: &mut Value) {
    use zeroize::Zeroize;
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(scrub_json),
        Value::Object(fields) => {
            for (mut key, mut value) in std::mem::take(fields) {
                key.zeroize();
                scrub_json(&mut value);
            }
        }
        _ => {}
    }
}

fn scrub_category(mut category: Category) {
    use zeroize::Zeroize;
    for (mut name, mut value) in std::mem::take(&mut category) {
        name.zeroize();
        scrub_json(&mut value);
    }
}

impl Drop for SecretSnapshot {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (mut category_name, category) in std::mem::take(&mut self.categories) {
            category_name.zeroize();
            scrub_category(category);
        }
    }
}

impl SecretSnapshot {
    pub(crate) fn from_categories(categories: Snapshot) -> Self { Self { categories } }

    /// The borrowed values are private and must not be exposed to the client.
    pub fn categories(&self) -> &Snapshot { &self.categories }

    /// Keep exactly the selected sessions, rejecting stale or ambiguous names.
    pub(crate) fn retain_backup_sessions(&mut self, names: &[String]) -> Result<(), String> {
        let sessions = self.categories.get_mut("sessions").ok_or("Sessions are unavailable")?;
        let mut wanted = BTreeSet::new();
        for name in names {
            let id = name.to_ascii_lowercase();
            if !wanted.insert(id.clone()) { return Err("A session was selected more than once.".into()); }
            if !sessions.contains_key(&id) { return Err("A selected session no longer exists.".into()); }
        }
        let removed: Vec<_> = sessions.keys().filter(|id| !wanted.contains(*id)).cloned().collect();
        for id in removed {
            if let Some(mut value) = sessions.remove(&id) { scrub_json(&mut value); }
        }
        Ok(())
    }

    /// Remove device-local pane paths from remote sessions. Older portable
    /// documents may contain them; local-to-local sessions retain both paths.
    /// Malformed fields are left intact for the domain validator to reject.
    pub(crate) fn strip_remote_local_folders(&mut self) {
        use zeroize::Zeroize;
        let Some(sessions) = self.categories.get_mut("sessions") else { return; };
        for site in sessions.values_mut() {
            let Some(object) = site.as_object_mut() else { continue; };
            let remote = object.get("protocol").and_then(Value::as_str)
                .and_then(sshboss_types::ProtocolScheme::parse)
                .is_some_and(|protocol| protocol != sshboss_types::ProtocolScheme::Local);
            if !remote { continue; }
            if let Some(Value::String(path)) = object.get_mut("local_directory") { path.zeroize(); }
            if let Some(extra) = object.get_mut("extra_fields").and_then(Value::as_object_mut) {
                if extra.get("other_local_dir").is_some_and(Value::is_string) {
                    if let Some(mut path) = extra.remove("other_local_dir") { scrub_json(&mut path); }
                }
            }
        }
    }

    /// Add an explicitly included (possibly empty) material category.
    pub(crate) fn include_category(&mut self, category: &str) {
        self.categories.entry(category.to_owned()).or_default();
    }

    /// Callers validate category-specific formats and bounds first. Duplicate
    /// case-insensitive identities are never silently overwritten.
    pub(crate) fn insert_material(&mut self, category: &str, id: &str, value: Value) -> Result<(), String> {
        self.insert_item(category, &id.to_ascii_lowercase(), value)
    }

    pub(crate) fn insert_item(&mut self, category: &str, identity: &str, mut value: Value) -> Result<(), String> {
        let Some(items) = self.categories.get_mut(category) else {
            scrub_json(&mut value);
            return Err("Backup category was not included".into());
        };
        if items.contains_key(identity) {
            scrub_json(&mut value);
            return Err(format!("Duplicate item identity in category '{category}'."));
        }
        items.insert(identity.to_owned(), value);
        Ok(())
    }
}

/// Normalize decoded sessions from any storage backend into a shared category.
/// Identity follows the session store's ASCII case-insensitive lookup rules.
/// Reject ambiguous names and unreadable fields instead of comparing or
/// publishing a lossy interpretation. Local folders on remote sessions are
/// device-local and are excluded; local-to-local session folders are retained.
/// The caller must still normalize and validate referenced key/TLS material.
pub fn normalized_sessions(store: &crate::session_store::SessionStore) -> Result<SecretSnapshot, String> {
    let mut snapshot = SecretSnapshot { categories: BTreeMap::from([("sessions".into(), BTreeMap::new())]) };
    let sessions = snapshot.categories.get_mut("sessions").expect("sessions category");
    for site in store.sites() {
        if site.name.trim().is_empty() || site.name.len() > 1024
            || site.name.contains(']') || site.name.chars().any(char::is_control)
        {
            return Err("Saved session has an invalid name for backup comparison.".into());
        }
        if site.summary().has_unreadable_secret || site.setting_error.is_some()
            || site.password_error.is_some() || site.key_passphrase_error.is_some()
            || site.proxy_error.is_some() || site.tunnel_error.is_some()
        {
            return Err(format!("Cannot compare session '{}' because its data could not be read safely.", site.name));
        }
        let identity = site.name.to_ascii_lowercase();
        if sessions.contains_key(&identity) {
            return Err("Saved session names are ambiguous under case-insensitive lookup.".into());
        }
        let value = serde_json::to_value(site).map_err(|_| "Cannot normalize saved session.".to_string())?;
        sessions.insert(identity, value);
    }
    snapshot.strip_remote_local_folders();
    Ok(snapshot)
}

/// Add preferences as individually comparable settings, including optional
/// fields omitted by the normal persistence serializer when they are empty.
/// Both backends call this with the same typed preferences representation.
pub(crate) fn add_preferences(snapshot: &mut SecretSnapshot, preferences: &sshboss_types::UserPreferences) -> Result<(), String> {
    let Value::Object(mut fields) = serde_json::to_value(preferences).map_err(|_| "Cannot normalize preferences")? else {
        return Err("Invalid preferences structure".into());
    };
    fields.entry("preset_overrides".to_string()).or_insert(Value::Null);
    fields.entry("xml_log_path".to_string()).or_insert(Value::String(String::new()));
    fields.entry("custom_install_scripts".to_string()).or_insert(Value::Object(Default::default()));
    snapshot.include_category("preferences");
    for (name, value) in fields { snapshot.insert_item("preferences", &name, value)?; }
    Ok(())
}

/// Add a present host-key cache with individual host/type identities. An
/// explicitly empty cache remains an included empty category; callers must not
/// invoke this for an absent source category. Duplicate entries fail closed.
pub(crate) fn add_host_keys(snapshot: &mut SecretSnapshot, text: &str) -> Result<(), String> {
    crate::hostkeys::HostKeyCache::validate(text)?;
    let cache = crate::hostkeys::HostKeyCache::parse(text);
    snapshot.include_category("ssh_host_keys");
    for entry in cache.entries() {
        let identity = format!("{} {}", entry.host_port, entry.key_type);
        snapshot.insert_item("ssh_host_keys", &identity, Value::String(entry.key.clone()))?;
    }
    Ok(())
}

/// Normalize named transfer presets individually and preserve their matching
/// order in a separate category. A merge must resolve and validate this order
/// together with the selected presets before publishing; this helper does not
/// choose an ordering for newly merged items.
pub(crate) fn add_transfer_presets(snapshot: &mut SecretSnapshot, text: &str) -> Result<(), String> {
    let parsed = crate::presets::TransferPresetStore::parse_ini(text, "backup transfer presets")?;
    snapshot.include_category("transfer_presets");
    snapshot.include_category("transfer_preset_order");
    let mut order = Vec::with_capacity(parsed.presets().len());
    for preset in parsed.presets() {
        let identity = preset.name.to_ascii_lowercase();
        let mut single = crate::presets::TransferPresetStore::default();
        single.add_or_update(preset.clone())?;
        let value = Value::String(single.serialize_ini());
        snapshot.insert_item("transfer_presets", &identity, value)?;
        order.push(Value::String(identity));
    }
    snapshot.insert_item("transfer_preset_order", "order", Value::Array(order))?;
    Ok(())
}

/// Split the legacy account INI into independently comparable account records.
/// The service is currently single-user, but these historical records can
/// contain password hashes and must not be discarded or shown in a preview.
/// Ambiguous section names and malformed preambles fail closed.
pub(crate) fn add_legacy_accounts(snapshot: &mut SecretSnapshot, text: &str) -> Result<(), String> {
    if text.len() > 8 * 1024 * 1024 || text.contains('\0') {
        return Err("Invalid legacy account data.".into());
    }
    snapshot.include_category("accounts");
    let mut preamble = zeroize::Zeroizing::new(String::new());
    let mut current: Option<(String, zeroize::Zeroizing<String>)> = None;
    fn finish(snapshot: &mut SecretSnapshot, section: Option<(String, zeroize::Zeroizing<String>)>) -> Result<(), String> {
        if let Some((name, body)) = section {
            let id = format!("account:{}", name.to_ascii_lowercase());
            snapshot.insert_item("accounts", &id, serde_json::json!({"name":name,"body":body.as_str()}))?;
        }
        Ok(())
    }
    for original in text.split_inclusive('\n') {
        let line = original.strip_suffix('\n').unwrap_or(original);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            let name = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')).ok_or("Invalid legacy account section")?;
            if name.is_empty() || name.trim() != name || name.len() > 1000 || name.contains(']') || name.chars().any(char::is_control) {
                return Err("Invalid legacy account name.".into());
            }
            finish(snapshot, current.take())?;
            current = Some((name.to_owned(), zeroize::Zeroizing::new(String::new())));
        } else if let Some((_, body)) = current.as_mut() {
            if line.chars().any(|c| c.is_control() && c != '\t') { return Err("Invalid legacy account record.".into()); }
            body.push_str(line);
            body.push('\n');
        } else {
            if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with(';') { return Err("Invalid legacy account preamble.".into()); }
            preamble.push_str(line);
            preamble.push('\n');
        }
    }
    finish(snapshot, current)?;
    if !preamble.is_empty() {
        snapshot.insert_item("accounts", "metadata:preamble", Value::String(preamble.to_string()))?;
    }
    Ok(())
}

/// Rebuild validated account records. Returned bytes may contain password
/// hashes and stay in a zeroizing buffer until transactional publication.
pub fn encode_resolved_legacy_accounts(snapshot: &SecretSnapshot) -> Result<Option<zeroize::Zeroizing<String>>, String> {
    let Some(items) = snapshot.categories().get("accounts") else { return Ok(None); };
    let mut rendered = zeroize::Zeroizing::new(String::new());
    if let Some(value) = items.get("metadata:preamble") {
        let text = value.as_str().ok_or("Invalid account preamble")?;
        for line in text.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with(';') { return Err("Invalid account preamble.".into()); }
            if line.chars().any(|c| c.is_control() && c != '\t') { return Err("Invalid account preamble.".into()); }
        }
        if !text.is_empty() && !text.ends_with('\n') { return Err("Invalid account preamble.".into()); }
        if text.len() > 8 * 1024 * 1024 { return Err("Resolved accounts are too large.".into()); }
        rendered.push_str(text);
    }
    for (identity, value) in items {
        if identity == "metadata:preamble" { continue; }
        let object = value.as_object().ok_or("Invalid account record")?;
        if object.len() != 2 { return Err("Invalid account record.".into()); }
        let name = object.get("name").and_then(Value::as_str).ok_or("Invalid account name")?;
        let body = object.get("body").and_then(Value::as_str).ok_or("Invalid account record")?;
        if name.is_empty() || name.trim() != name || name.len() > 1000 || name.contains(']') || name.chars().any(char::is_control)
            || identity != &format!("account:{}", name.to_ascii_lowercase())
            || (!body.is_empty() && !body.ends_with('\n'))
            || body.lines().any(|line| line.trim_start().starts_with('[') || line.chars().any(|c| c.is_control() && c != '\t')) {
            return Err("Invalid account record.".into());
        }
        rendered.push('['); rendered.push_str(name); rendered.push_str("]\n"); rendered.push_str(body);
        if rendered.len() > 8 * 1024 * 1024 { return Err("Resolved accounts are too large.".into()); }
    }
    Ok(Some(rendered))
}

/// Preserve historical explorer-command JSON, comparing named array entries
/// individually. Unrecognized JSON shapes remain one opaque document item.
pub(crate) fn add_explorer_commands(snapshot: &mut SecretSnapshot, value: &Value) -> Result<(), String> {
    snapshot.include_category("explorer_commands");
    snapshot.include_category("explorer_command_order");
    let named = value.as_array().filter(|items| items.iter().all(|item| {
        item.get("name").and_then(Value::as_str).is_some_and(|name| !name.trim().is_empty() && name.len() <= 1000 && !name.chars().any(char::is_control))
    }));
    let mut order = Vec::new();
    if let Some(items) = named {
        for item in items {
            let name = item["name"].as_str().expect("validated name");
            let identity = format!("command:{name}");
            snapshot.insert_item("explorer_commands", &identity, item.clone())?;
            order.push(Value::String(identity));
        }
    } else {
        snapshot.insert_item("explorer_commands", "document", value.clone())?;
        order.push(Value::String("document".into()));
    }
    snapshot.insert_item("explorer_command_order", "order", Value::Array(order))
}

pub fn encode_resolved_explorer_commands(snapshot: &SecretSnapshot) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let (items, orders) = match (snapshot.categories().get("explorer_commands"), snapshot.categories().get("explorer_command_order")) {
        (None, None) => return Ok(None),
        (Some(items), Some(orders)) => (items, orders),
        _ => return Err("Explorer commands and their order must be resolved together.".into()),
    };
    if orders.len() != 1 { return Err("Invalid explorer command order.".into()); }
    let order = orders.get("order").and_then(Value::as_array).ok_or("Invalid explorer command order")?;
    let mut seen = BTreeSet::new();
    let mut commands = Vec::new();
    for identity in order {
        let identity = identity.as_str().ok_or("Invalid explorer command identity")?;
        if !seen.insert(identity) { return Err("Duplicate explorer command order entry.".into()); }
        let item = items.get(identity).ok_or("Explorer command order references a missing item")?;
        if identity == "document" {
            if items.len() != 1 || order.len() != 1 { return Err("Opaque explorer data cannot be combined with commands.".into()); }
            let bytes = zeroize::Zeroizing::new(serde_json::to_vec(item).map_err(|_| "Invalid explorer data")?);
            if bytes.len() > 8 * 1024 * 1024 { return Err("Explorer data is too large.".into()); }
            return Ok(Some(bytes));
        }
        let name = identity.strip_prefix("command:").ok_or("Invalid explorer command identity")?;
        if name.trim().is_empty() || name.len() > 1000 || name.chars().any(char::is_control) || item.get("name").and_then(Value::as_str) != Some(name) {
            return Err("Explorer command identity does not match its contents.".into());
        }
        commands.push(item);
    }
    if seen.len() != items.len() { return Err("Explorer command order does not match resolved items.".into()); }
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&commands).map_err(|_| "Invalid explorer commands")?);
    if bytes.len() > 8 * 1024 * 1024 { return Err("Explorer data is too large.".into()); }
    Ok(Some(bytes))
}

/// Normalize both persisted workspace representations to individually named
/// Commander workspaces. Names follow the workspace store's exact matching
/// rules; workspace tab order and device-local tab folders are preserved.
pub(crate) fn add_workspaces(snapshot: &mut SecretSnapshot, value: &Value) -> Result<(), String> {
    snapshot.include_category("workspaces");
    if let Some(items) = value.as_array() {
        for item in items {
            let legacy: sshboss_types::WorkspaceSnapshot = serde::Deserialize::deserialize(item)
                .map_err(|_| "Invalid legacy backup workspace")?;
            let tabs: Vec<Value> = legacy.tabs.into_iter().map(|tab| serde_json::json!({
                "name": tab.session_name, "kind": "remote", "site": tab.session_name,
                "local_dir": tab.local_dir, "remote_dir": tab.remote_dir
            })).collect();
            let entry = serde_json::json!({"tabs": tabs, "active": legacy.active_index, "updated": 0});
            validate_workspace(&legacy.name, &entry)?;
            snapshot.insert_item("workspaces", &legacy.name, entry)?;
        }
    } else {
        let root = value.as_object().ok_or("Invalid backup workspaces")?;
        if root.len() != 1 { return Err("Unsupported workspace metadata".into()); }
        let items = root.get("workspaces").and_then(Value::as_object).ok_or("Invalid backup workspaces")?;
        for (name, entry) in items {
            let mut entry = entry.clone();
            let fields = entry.as_object_mut().ok_or("Invalid workspace")?;
            // The workspace service accepts older records without these fields
            // and presents both as zero. Preserve that compatibility in backups.
            fields.entry("active").or_insert(Value::from(0));
            fields.entry("updated").or_insert(Value::from(0));
            validate_workspace(name, &entry)?;
            snapshot.insert_item("workspaces", name, entry)?;
        }
    }
    Ok(())
}

fn validate_workspace(name: &str, entry: &Value) -> Result<(), String> {
    if name.trim().is_empty() || name.len() > 1024 || name.chars().any(char::is_control) {
        return Err("Invalid workspace identity.".into());
    }
    let fields = entry.as_object().ok_or("Invalid workspace")?;
    let tabs = fields.get("tabs").and_then(Value::as_array).ok_or("Invalid workspace tabs")?;
    if tabs.len() > 100 || tabs.iter().any(|tab| !tab.is_object()) {
        return Err("Invalid workspace tabs.".into());
    }
    if fields.get("active").and_then(Value::as_u64).is_none() || fields.get("updated").and_then(Value::as_u64).is_none() {
        return Err("Invalid workspace metadata.".into());
    }
    Ok(())
}

/// Rebuild the current workspace document without changing tab data or order.
pub fn encode_resolved_workspaces(snapshot: &SecretSnapshot) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let Some(items) = snapshot.categories().get("workspaces") else { return Ok(None); };
    for (name, value) in items { validate_workspace(name, value)?; }
    #[derive(Serialize)]
    struct WorkspaceDocument<'a> { workspaces: &'a Category }
    let data = zeroize::Zeroizing::new(serde_json::to_vec(&WorkspaceDocument { workspaces: items }).map_err(|_| "Cannot encode resolved workspaces")?);
    if data.len() > 8 * 1024 * 1024 { return Err("Resolved workspaces are too large.".into()); }
    Ok(Some(data))
}

/// Normalize bookmarks by side and name while retaining an explicit order for
/// each side. Legacy paired bookmark records are expanded just as full restore
/// already expands them into the Commander local/remote representation.
pub(crate) fn add_bookmarks(snapshot: &mut SecretSnapshot, value: &Value) -> Result<(), String> {
    snapshot.include_category("bookmarks");
    snapshot.include_category("bookmark_order");
    let mut groups: BTreeMap<&str, Vec<Value>> = BTreeMap::from([("local", Vec::new()), ("remote", Vec::new()), ("both", Vec::new())]);
    if let Some(items) = value.as_array() {
        for value in items {
            let item: sshboss_types::BookmarkEntry = serde::Deserialize::deserialize(value).map_err(|_| "Invalid legacy bookmark")?;
            if !item.local_dir.is_empty() { groups.get_mut("local").unwrap().push(serde_json::json!({"name":item.name,"path":item.local_dir,"session_name":item.session_name})); }
            if !item.remote_dir.is_empty() { groups.get_mut("remote").unwrap().push(serde_json::json!({"name":item.name,"path":item.remote_dir,"session_name":item.session_name})); }
        }
    } else {
        let object = value.as_object().ok_or("Invalid bookmarks")?;
        if object.keys().any(|key| !matches!(key.as_str(), "local" | "remote" | "both")) { return Err("Unsupported bookmark metadata.".into()); }
        for side in ["local", "remote", "both"] {
            match object.get(side) {
                Some(Value::Array(entries)) => *groups.get_mut(side).unwrap() = entries.clone(),
                None if side == "both" => {},
                _ => return Err("Invalid bookmark side.".into()),
            }
        }
    }
    for (side, entries) in groups {
        let mut order = Vec::new();
        for entry in entries {
            let name = bookmark_name(side, &entry)?.to_string();
            snapshot.insert_item("bookmarks", &format!("{side}:{name}"), entry)?;
            order.push(Value::String(name));
        }
        snapshot.insert_item("bookmark_order", side, Value::Array(order))?;
    }
    Ok(())
}

fn bookmark_name<'a>(side: &str, value: &'a Value) -> Result<&'a str, String> {
    let item = value.as_object().ok_or("Invalid bookmark")?;
    let name = item.get("name").and_then(Value::as_str).ok_or("Invalid bookmark name")?;
    if name.trim().is_empty() || name.len() > 1000 || name.chars().any(char::is_control) { return Err("Invalid bookmark name.".into()); }
    let paths: &[&str] = if side == "both" { &["local_path", "remote_path"] } else { &["path"] };
    for field in paths {
        let path = item.get(*field).and_then(Value::as_str).ok_or("Invalid bookmark path")?;
        if path.is_empty() || path.chars().any(char::is_control) { return Err("Invalid bookmark path.".into()); }
    }
    Ok(name)
}

/// Validate and serialize all bookmark sides in their explicitly resolved order.
pub fn encode_resolved_bookmarks(snapshot: &SecretSnapshot) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let categories = snapshot.categories();
    let (items, order) = match (categories.get("bookmarks"), categories.get("bookmark_order")) {
        (None, None) => return Ok(None),
        (Some(items), Some(order)) => (items, order),
        _ => return Err("Bookmarks and their order must be resolved together.".into()),
    };
    if order.len() != 3 { return Err("Invalid bookmark order.".into()); }
    let mut result: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for side in ["local", "remote", "both"] {
        let names = order.get(side).and_then(Value::as_array).ok_or("Invalid bookmark order")?;
        let mut entries = Vec::new();
        for name in names {
            let name = name.as_str().ok_or("Invalid bookmark order")?;
            let id = format!("{side}:{name}");
            if !seen.insert(id.clone()) { return Err("Duplicate bookmark order entry.".into()); }
            let entry = items.get(&id).ok_or("Bookmark order references a missing item")?;
            if bookmark_name(side, entry)? != name { return Err("Bookmark identity does not match its contents.".into()); }
            entries.push(entry);
        }
        result.insert(side, entries);
    }
    if seen.len() != items.len() { return Err("Bookmark order does not match resolved bookmarks.".into()); }
    let encoded = zeroize::Zeroizing::new(serde_json::to_vec(&result).map_err(|_| "Cannot encode resolved bookmarks")?);
    if encoded.len() > 8 * 1024 * 1024 { return Err("Resolved bookmarks are too large.".into()); }
    Ok(Some(encoded))
}

/// Normalize custom commands into named items and a separate display order.
/// Both persisted array and versioned object forms use the same categories.
pub(crate) fn add_custom_commands(snapshot: &mut SecretSnapshot, value: &Value) -> Result<(), String> {
    let commands = if let Some(items) = value.as_array() { items } else {
        let object = value.as_object().ok_or("Invalid custom commands")?;
        if object.keys().any(|key| !matches!(key.as_str(), "version" | "commands")) || object.get("version").is_some_and(|v| v.as_u64() != Some(1)) {
            return Err("Unsupported custom command metadata.".into());
        }
        object.get("commands").and_then(Value::as_array).ok_or("Invalid custom commands")?
    };
    snapshot.include_category("custom_commands");
    snapshot.include_category("custom_command_order");
    let mut order = Vec::with_capacity(commands.len());
    for command in commands {
        let name = custom_command_name(command)?;
        snapshot.insert_item("custom_commands", name, command.clone())?;
        order.push(Value::String(name.to_owned()));
    }
    snapshot.insert_item("custom_command_order", "order", Value::Array(order))
}

fn custom_command_name(command: &Value) -> Result<&str, String> {
    let object = command.as_object().ok_or("Invalid custom command")?;
    let name = object.get("name").and_then(Value::as_str).ok_or("Invalid custom command name")?;
    let text = object.get("command").and_then(Value::as_str).ok_or("Invalid custom command text")?;
    if name.trim().is_empty() || name.len() > 1024 || name.chars().any(char::is_control)
        || text.trim().is_empty() || text.len() > 512 * 1024 || text.contains(['\n', '\r']) {
        return Err("Invalid custom command.".into());
    }
    if object.get("scope").is_some_and(|scope| !matches!(scope.as_str(), Some("local" | "remote")))
        || object.get("apply_to_directories").is_some_and(|value| !value.is_boolean())
        || object.get("description").is_some_and(|value| !value.is_string()) {
        return Err("Invalid custom command settings.".into());
    }
    Ok(name)
}

pub fn encode_resolved_custom_commands(snapshot: &SecretSnapshot) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let (items, order) = match (snapshot.categories().get("custom_commands"), snapshot.categories().get("custom_command_order")) {
        (None, None) => return Ok(None),
        (Some(items), Some(order)) => (items, order),
        _ => return Err("Custom commands and their order must be resolved together.".into()),
    };
    if order.len() != 1 { return Err("Invalid custom command order.".into()); }
    let names = order.get("order").and_then(Value::as_array).ok_or("Invalid custom command order")?;
    let mut commands = Vec::with_capacity(names.len());
    let mut seen = BTreeSet::new();
    for name in names {
        let name = name.as_str().ok_or("Invalid custom command order")?;
        if !seen.insert(name) { return Err("Duplicate custom command order entry.".into()); }
        let command = items.get(name).ok_or("Custom command order references a missing item")?;
        if custom_command_name(command)? != name { return Err("Custom command identity does not match its contents.".into()); }
        commands.push(command);
    }
    if seen.len() != items.len() { return Err("Custom command order does not match resolved items.".into()); }
    #[derive(Serialize)]
    struct CustomCommands<'a> { version: u8, commands: Vec<&'a Value> }
    let encoded = zeroize::Zeroizing::new(serde_json::to_vec(&CustomCommands { version: 1, commands }).map_err(|_| "Cannot encode custom commands")?);
    if encoded.len() > 8 * 1024 * 1024 { return Err("Resolved custom commands are too large.".into()); }
    Ok(Some(encoded))
}

struct SecretMonitor(sshboss_types::MonitorSettingsDocument);
impl Drop for SecretMonitor {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (mut name, mut host) in std::mem::take(&mut self.0.hosts) {
            name.zeroize();
            for metric in &mut host.custom_metrics {
                metric.id.zeroize();
                metric.name.zeroize();
                metric.command.zeroize();
                metric.unit.zeroize();
                metric.regex.zeroize();
            }
            for metric in &mut host.enabled_metrics { metric.zeroize(); }
        }
    }
}

/// Normalize validated monitor settings as one global item and one item per
/// host, so host conflicts can be resolved independently.
pub(crate) fn add_monitor(snapshot: &mut SecretSnapshot, document: sshboss_types::MonitorSettingsDocument) -> Result<(), String> {
    let mut doc = SecretMonitor(document);
    crate::monitor_settings::validate_settings_in_place(&mut doc.0)?;
    snapshot.include_category("monitor");
    snapshot.insert_item("monitor", "settings", serde_json::to_value(&doc.0.settings).map_err(|_| "Cannot normalize monitor settings")?)?;
    for (name, host) in &doc.0.hosts {
        snapshot.insert_item("monitor", &format!("host:{name}"), serde_json::to_value(host).map_err(|_| "Cannot normalize monitor host")?)?;
    }
    Ok(())
}

/// Reconstruct monitor settings after independent host choices. The shared
/// monitor validator must not need to mutate the reviewed result.
pub fn encode_resolved_monitor(snapshot: &SecretSnapshot) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let Some(items) = snapshot.categories().get("monitor") else { return Ok(None); };
    let settings = items.get("settings").ok_or("Missing resolved monitor settings")?;
    let mut hosts = BTreeMap::new();
    for (key, value) in items {
        if key == "settings" { continue; }
        let name = key.strip_prefix("host:").ok_or("Invalid resolved monitor identity")?;
        if name.is_empty() { return Err("Invalid resolved monitor identity.".into()); }
        hosts.insert(name, value);
    }
    #[derive(Serialize)]
    struct MonitorDocument<'a> { version: u32, settings: &'a Value, hosts: BTreeMap<&'a str, &'a Value> }
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&MonitorDocument { version: 1, settings, hosts }).map_err(|_| "Cannot encode resolved monitor settings")?);
    if bytes.len() > 8 * 1024 * 1024 { return Err("Resolved monitor settings are too large.".into()); }
    let mut parsed = SecretMonitor(serde_json::from_slice(&bytes).map_err(|_| "Invalid resolved monitor settings")?);
    let before = zeroize::Zeroizing::new(serde_json::to_vec(&parsed.0).map_err(|_| "Invalid resolved monitor settings")?);
    crate::monitor_settings::validate_settings_in_place(&mut parsed.0)?;
    let after = zeroize::Zeroizing::new(serde_json::to_vec(&parsed.0).map_err(|_| "Invalid resolved monitor settings")?);
    if before.as_slice() != after.as_slice() { return Err("Resolved monitor settings are not canonical.".into()); }
    Ok(Some(bytes))
}

/// Normalize an encrypted or plaintext session INI after opening it with the
/// corresponding source key. The key never appears in the comparison snapshot.
pub fn normalized_session_ini(ini: &str, source_key: Option<&sshboss_crypto::SessionMasterKey>) -> Result<SecretSnapshot, String> {
    let store = crate::portable_session_validation::SecretSessionStore(
        crate::session_store::SessionStore::parse_ini(ini, source_key)?
    );
    normalized_sessions(&store.0)
}

/// Include effective defaults for all supported full-backup categories. An
/// absent selective category still means "not included"; full export, unlike
/// selective export, must explicitly describe empty/default destination data.
pub fn complete_supported_full_backup(mut snapshot: SecretSnapshot) -> Result<SecretSnapshot, String> {
    if !snapshot.categories().contains_key("ssh_host_keys") { snapshot.include_category("ssh_host_keys"); }
    if !snapshot.categories().contains_key("accounts") { snapshot.include_category("accounts"); }
    if !snapshot.categories().contains_key("explorer_commands") && !snapshot.categories().contains_key("explorer_command_order") {
        add_explorer_commands(&mut snapshot, &Value::Array(Vec::new()))?;
    }
    if !snapshot.categories().contains_key("transfer_presets") && !snapshot.categories().contains_key("transfer_preset_order") {
        add_transfer_presets(&mut snapshot, "")?;
    }
    if !snapshot.categories().contains_key("custom_commands") && !snapshot.categories().contains_key("custom_command_order") {
        let defaults: Value = serde_json::from_str(include_str!("../../../ui/explorer-commands.json")).map_err(|_| "Invalid bundled custom commands")?;
        add_custom_commands(&mut snapshot, &defaults)?;
    }
    if !snapshot.categories().contains_key("monitor") { add_monitor(&mut snapshot, sshboss_types::MonitorSettingsDocument::default())?; }
    validate_resolved_preset_order(snapshot.categories())?;
    validate_resolved_material_references(snapshot.categories())?;
    drop(encode_resolved_host_keys(&snapshot)?);
    drop(encode_resolved_custom_commands(&snapshot)?);
    drop(encode_resolved_monitor(&snapshot)?);
    Ok(snapshot)
}

/// Copy selected sessions' device-local key and certificate files into a
/// private snapshot, replacing paths with managed references. The source vault
/// and source files are never changed. IDs are keyed to the source vault and
/// content, so previews do not expose a raw fingerprint of private material.
/// Callers must still validate the final document and reject unsupported
/// device-local fields before sealing it.
pub fn stage_external_session_files(
    source: &SecretSnapshot,
    names: Option<&[String]>,
    key: &sshboss_crypto::SessionMasterKey,
) -> Result<SecretSnapshot, String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use std::io::Read;
    use zeroize::Zeroizing;

    fn read_file(path: &str, limit: usize, optional: bool) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let expanded = sshboss_platform::terminal::expand_tilde(path);
        let file = match std::fs::File::open(&expanded) {
            Ok(file) => file,
            Err(error) if optional && error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("Cannot open selected session material: {error}")),
        };
        let metadata = file.metadata().map_err(|error| format!("Cannot inspect selected session material: {error}"))?;
        if !metadata.is_file() || metadata.len() > limit as u64 { return Err("Selected session material is not a regular file or is too large.".into()); }
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|error| format!("Cannot read selected session material: {error}"))?;
        if bytes.len() > limit || (!optional && bytes.is_empty()) { return Err("Selected session material has an invalid size.".into()); }
        Ok(Some(bytes))
    }
    fn add(snapshot: &mut SecretSnapshot, category: &str, mut value: Value, key: &sshboss_crypto::SessionMasterKey, budget: &mut usize) -> Result<String, String> {
        let encoded = match serde_json::to_vec(&value) {
            Ok(encoded) => Zeroizing::new(encoded),
            Err(_) => { scrub_json(&mut value); return Err("Cannot encode selected material".into()); }
        };
        let mut input = Zeroizing::new(b"sshboss portable external material v1\0".to_vec());
        input.extend_from_slice(category.as_bytes());
        input.push(0);
        input.extend_from_slice(&encoded);
        let hash = sshboss_crypto::digests::hmac_sha256_hex(key.as_bytes(), &input);
        let id = &hash[hash.len() - 32..];
        // A public-only key and private key may not share an identity.
        for other in ["ssh_keys", "public_keys", "tls_material"] {
            if let Some(existing) = snapshot.categories().get(other).and_then(|items| items.get(id)) {
                if other != category || existing != &value {
                    scrub_json(&mut value);
                    return Err("Selected material identity collides with existing vault material.".into());
                }
                scrub_json(&mut value);
                return Ok(id.to_owned());
            }
        }
        *budget = match budget.checked_add(encoded.len()) {
            Some(total) if total <= crate::portable_backup_document::MAX_DOCUMENT_BYTES => total,
            _ => { scrub_json(&mut value); return Err("Selected external material exceeds the backup size limit.".into()); }
        };
        snapshot.include_category(category);
        snapshot.insert_material(category, id, value)?;
        Ok(id.to_owned())
    }
    fn material(snapshot: &mut SecretSnapshot, path: &str, kind: &str, key: &sshboss_crypto::SessionMasterKey, budget: &mut usize) -> Result<String, String> {
        let prefix = match kind { "ssh_keys" => "vaultkey://", "public_keys" => "vaultpub://", _ => "vaulttls://" };
        if path.is_empty() || path.starts_with(prefix) { return Ok(path.to_owned()); }
        let value = match kind {
            "ssh_keys" => {
                let private = read_file(path, 1024 * 1024, false)?.ok_or("Missing SSH key")?;
                let public_path = format!("{path}.pub");
                let public = read_file(&public_path, 32 * 1024, true)?;
                let public = match public.as_ref() {
                    Some(bytes) => std::str::from_utf8(bytes).map_err(|_| "SSH public key is not UTF-8")?,
                    None => "",
                };
                serde_json::json!({"private_b64": BASE64.encode(&*private), "label":"", "public_key":public})
            }
            "public_keys" => {
                let public = read_file(path, 32 * 1024, false)?.ok_or("Missing SSH public key")?;
                Value::String(std::str::from_utf8(&public).map_err(|_| "SSH public key is not UTF-8")?.to_owned())
            }
            _ => {
                let data = read_file(path, 384 * 1024, false)?.ok_or("Missing TLS material")?;
                Value::String(BASE64.encode(&*data))
            }
        };
        let id = add(snapshot, kind, value, key, budget)?;
        Ok(format!("{prefix}{id}"))
    }
    fn rewrite(snapshot: &mut SecretSnapshot, field: &mut Value, kind: &str, key: &sshboss_crypto::SessionMasterKey, budget: &mut usize) -> Result<(), String> {
        if field.is_null() { return Ok(()); }
        let path = field.as_str().ok_or("Invalid selected material reference")?;
        let new = material(snapshot, path, kind, key, budget)?;
        scrub_json(field);
        *field = Value::String(new);
        Ok(())
    }
    fn rewrite_ssh(snapshot: &mut SecretSnapshot, field: &mut Value, key: &sshboss_crypto::SessionMasterKey, budget: &mut usize) -> Result<Option<String>, String> {
        if field.is_null() { return Ok(None); }
        let path = field.as_str().ok_or("Invalid selected SSH key reference")?;
        let path_obj = std::path::Path::new(path);
        let public_only_path = !path.starts_with("vaultkey://")
            && path_obj.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("pub"));
        if !public_only_path {
            rewrite(snapshot, field, "ssh_keys", key, budget)?;
            return Ok(None);
        }
        let public = material(snapshot, path, "public_keys", key, budget)?;
        let private_path = path_obj.with_extension("");
        let private_path = private_path.to_str().ok_or("SSH key path is not valid text")?;
        let private = read_file(private_path, 1024 * 1024, true)?;
        let replacement = if let Some(bytes) = private {
            if bytes.is_empty() { return Err("Selected SSH private key is empty.".into()); }
            Some(material(snapshot, private_path, "ssh_keys", key, budget)?)
        } else { None };
        scrub_json(field);
        *field = replacement.map_or(Value::Null, Value::String);
        Ok(Some(public))
    }
    let mut staged = SecretSnapshot::from_categories(source.categories().clone());
    let sessions = staged.categories.remove("sessions").ok_or("Sessions were not included in the source snapshot")?;
    let mut guarded = SecretSnapshot::from_categories(BTreeMap::from([("sessions".to_owned(), sessions)]));
    let selected: Option<BTreeSet<String>> = names.map(|names| names.iter().map(|name| name.to_ascii_lowercase()).collect());
    let mut budget = 0usize;
    for (name, site) in guarded.categories.get_mut("sessions").expect("sessions category") {
        if selected.as_ref().is_some_and(|set| !set.contains(name)) { continue; }
        let main_public = match site.get_mut("private_key") {
            Some(field) => rewrite_ssh(&mut staged, field, key, &mut budget)?, None => None,
        };
        let tunnel = site.get_mut("tunnel").and_then(Value::as_object_mut).ok_or("Invalid selected session tunnel")?;
        let tunnel_public = match tunnel.get_mut("keyfile") {
            Some(field) => rewrite_ssh(&mut staged, field, key, &mut budget)?, None => None,
        };
        let extra = site.get_mut("extra_fields").and_then(Value::as_object_mut).ok_or("Invalid selected session settings")?;
        for field in ["sshboss_public_key_file", "sshboss_tunnel_public_key_file"] {
            if let Some(value) = extra.get_mut(field) { rewrite(&mut staged, value, "public_keys", key, &mut budget)?; }
        }
        for (field, new_public) in [("sshboss_public_key_file", main_public), ("sshboss_tunnel_public_key_file", tunnel_public)] {
            if let Some(new_public) = new_public {
                if let Some(old) = extra.get(field).and_then(Value::as_str).filter(|old| !old.is_empty() && *old != new_public) {
                    let public_text = |reference: &str| -> Option<&str> {
                        let id = reference.strip_prefix("vaultpub://")?.to_ascii_lowercase();
                        staged.categories().get("public_keys").and_then(|items| items.get(&id)).and_then(Value::as_str)
                            .or_else(|| staged.categories().get("ssh_keys").and_then(|items| items.get(&id))
                                .and_then(|item| item.get("public_key")).and_then(Value::as_str))
                    };
                    if public_text(old).is_none() || public_text(old) != public_text(&new_public) {
                        return Err("Selected session SSH public key files disagree.".into());
                    }
                }
                if let Some(mut old) = extra.insert(field.into(), Value::String(new_public)) { scrub_json(&mut old); }
            }
        }
        let has_ca_directory = extra.get("ca_certificate_dir").and_then(Value::as_str).is_some_and(|value| !value.trim().is_empty());
        for field in ["ca_certificate_file", "tls_certificate_file", "certificate", "tls_certificate_key_file"] {
            if field == "ca_certificate_file" && has_ca_directory { continue; }
            if let Some(value) = extra.get_mut(field) { rewrite(&mut staged, value, "tls_material", key, &mut budget)?; }
        }
        if let Some(dir) = extra.get("ca_certificate_dir").and_then(Value::as_str).filter(|v| !v.trim().is_empty()) {
            let expanded = sshboss_platform::terminal::expand_tilde(dir);
            let entries = std::fs::read_dir(&expanded).map_err(|error| format!("Cannot read selected CA directory: {error}"))?;
            let mut files = Vec::new();
            let mut seen = 0usize;
            for entry in entries {
                let entry = entry.map_err(|error| format!("Cannot read selected CA directory: {error}"))?;
                seen += 1;
                if seen > 2000 { return Err("Too many files in selected CA directory.".into()); }
                let metadata = std::fs::metadata(entry.path()).map_err(|error| format!("Cannot inspect selected CA file: {error}"))?;
                if metadata.is_file() { files.push(entry.path()); }
            }
            files.sort();
            let mut bundle = Zeroizing::new(Vec::new());
            if let Some(ca) = extra.get("ca_certificate_file").and_then(Value::as_str).filter(|v| !v.is_empty()) {
                let decoded = if let Some(id) = ca.strip_prefix("vaulttls://") {
                    let encoded = staged.categories().get("tls_material").and_then(|items| items.get(&id.to_ascii_lowercase()))
                        .and_then(Value::as_str).ok_or("Selected session references missing CA material")?;
                    if encoded.len() > (384 * 1024 + 2) / 3 * 4 { return Err("Selected CA bundle is too large.".into()); }
                    Zeroizing::new(BASE64.decode(encoded).map_err(|_| "Invalid selected CA material")?)
                } else {
                    read_file(ca, 384 * 1024, false)?.ok_or("Missing selected CA material")?
                };
                if decoded.len() > 384 * 1024 { return Err("Selected CA bundle is too large.".into()); }
                bundle.extend_from_slice(&decoded);
            }
            let mut certificates = 0usize;
            for file in files {
                let path = file.to_str().ok_or("Selected CA path is not valid text")?;
                let bytes = read_file(path, 384 * 1024, false)?.ok_or("Missing selected CA file")?;
                if !bytes.windows(11).any(|window| window == b"-----BEGIN ") { continue; }
                certificates += 1;
                let separator = usize::from(!bundle.is_empty() && !bundle.ends_with(b"\n"));
                if bundle.len().saturating_add(separator).saturating_add(bytes.len()) > 384 * 1024 {
                    return Err("Selected CA bundle exceeds size limit.".into());
                }
                if separator != 0 { bundle.push(b'\n'); }
                bundle.extend_from_slice(&bytes);
            }
            if certificates == 0 { return Err("Selected CA directory contains no supported PEM certificates.".into()); }
            let id = add(&mut staged, "tls_material", Value::String(BASE64.encode(&*bundle)), key, &mut budget)?;
            if let Some(mut old) = extra.insert("ca_certificate_file".into(), Value::String(format!("vaulttls://{id}"))) { scrub_json(&mut old); }
            if let Some(mut old) = extra.remove("ca_certificate_dir") { scrub_json(&mut old); }
        }
        if let Some(raw) = extra.get_mut("pinned_public_key") {
            let text = raw.as_str().ok_or("Invalid selected public-key pin")?;
            let mut pins = Vec::new();
            for token in text.split(';').map(str::trim).filter(|token| !token.is_empty()) {
                if crate::portable_session_validation::is_inline_pinned_public_key_token(token) {
                    pins.push(token.to_owned());
                } else {
                    if token.starts_with("sha256//") || token.starts_with("SHA256//")
                        || token.starts_with("sha256:") || token.starts_with("SHA256:") {
                        return Err("Invalid selected public-key pin.".into());
                    }
                    let bytes = read_file(token, 384 * 1024, false)?.ok_or("Missing public-key pin file")?;
                    let digests = sshboss_proto::tls::pinned_public_key_bytes(&bytes)
                        .map_err(|_| "Invalid selected public-key pin file")?;
                    if digests.is_empty() { return Err("Selected public-key pin file has no supported key.".into()); }
                    for digest in digests { pins.push(format!("sha256//{}", BASE64.encode(digest))); }
                }
                if pins.len() > 256 { return Err("Too many selected public-key pins.".into()); }
            }
            let normalized = pins.join(";");
            scrub_json(raw);
            *raw = Value::String(normalized);
        }
        if let Some(raw) = extra.get_mut("tunnel_prior_hops") {
            let text = raw.as_str().ok_or("Invalid selected jump list")?;
            let mapped = crate::jump_keys::map_jump_keyfiles(text, |path| {
                let mut field = Value::String(path.to_owned());
                let result = rewrite_ssh(&mut staged, &mut field, key, &mut budget);
                if let Err(error) = result { scrub_json(&mut field); return Err(error); }
                let result = field.as_str().map(str::to_owned).ok_or_else(|| "A preceding-jump public key has no private key.".to_string());
                scrub_json(&mut field);
                result
            })?;
            scrub_json(raw);
            *raw = Value::String(mapped);
        }
    }
    staged.categories.insert("sessions".into(), guarded.categories.remove("sessions").expect("sessions category"));
    Ok(staged)
}

/// Build a selective backup from the same normalized data used for a full
/// backup. Selection is matched case-insensitively, like SessionStore. Only
/// referenced TLS and matching host keys/presets are included; callers may
/// additionally request every managed SSH key. This prepares a private
/// document but does not export it or modify either backend.
pub fn select_sessions_for_backup(
    full: &SecretSnapshot,
    names: Option<&[String]>,
    include_all_ssh_keys: bool,
) -> Result<SecretSnapshot, String> {
    let source = full.categories();
    validate_resolved_preset_order(source)?;
    // Validate material references after filtering. An unselected session may
    // use a device-local file without affecting the selected portable subset.
    let sessions = source.get("sessions").ok_or("Sessions were not included in the source snapshot")?;
    let selected: BTreeSet<String> = match names {
        None => sessions.keys().cloned().collect(),
        Some(names) => {
            let mut selected = BTreeSet::new();
            for name in names {
                let identity = name.to_ascii_lowercase();
                if !sessions.contains_key(&identity) { return Err("A selected session no longer exists.".into()); }
                if !selected.insert(identity) { return Err("A session was selected more than once.".into()); }
            }
            selected
        }
    };
    let mut result = SecretSnapshot::from_categories(BTreeMap::new());
    let mut ssh = BTreeSet::new();
    let mut public = BTreeSet::new();
    let mut tls = BTreeSet::new();
    let mut presets = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    if !selected.is_empty() {
        result.include_category("sessions");
        for identity in &selected {
            let site = &sessions[identity];
            result.insert_item("sessions", identity, site.clone())?;
            let record = |path: Option<&str>, prefix: &str, ids: &mut BTreeSet<String>| -> Result<(), String> {
                if let Some(path) = path.filter(|s| !s.is_empty()) {
                    let id = path.strip_prefix(prefix).ok_or("Selected session has a device-local material path")?;
                    if !crate::vault_keys::valid_id(id) { return Err("Invalid selected material reference.".into()); }
                    ids.insert(id.to_ascii_lowercase());
                }
                Ok(())
            };
            record(site.get("private_key").and_then(Value::as_str), "vaultkey://", &mut ssh)?;
            let tunnel = site.get("tunnel").and_then(Value::as_object).ok_or("Invalid session tunnel")?;
            record(tunnel.get("keyfile").and_then(Value::as_str), "vaultkey://", &mut ssh)?;
            let extra = site.get("extra_fields").and_then(Value::as_object).ok_or("Invalid session settings")?;
            for field in ["sshboss_public_key_file", "sshboss_tunnel_public_key_file"] {
                record(extra.get(field).and_then(Value::as_str), "vaultpub://", &mut public)?;
            }
            for field in ["ca_certificate_file", "tls_certificate_file", "certificate", "tls_certificate_key_file"] {
                record(extra.get(field).and_then(Value::as_str), "vaulttls://", &mut tls)?;
            }
            if let Some(raw) = extra.get("tunnel_prior_hops").and_then(Value::as_str) {
                for path in crate::jump_keys::jump_keyfiles(raw)? { record(Some(&path), "vaultkey://", &mut ssh)?; }
                if !raw.trim().is_empty() {
                    let hops: Value = serde_json::from_str(raw).map_err(|_| "Invalid session jump list")?;
                    for hop in hops.as_array().ok_or("Invalid session jump list")? {
                        let port = hop.get("port").and_then(Value::as_u64).filter(|&p| p > 0 && p <= u16::MAX as u64).unwrap_or(22) as u16;
                        for field in ["host", "logical_host"] {
                            if let Some(host) = hop.get(field).and_then(Value::as_str).filter(|h| !h.trim().is_empty()) {
                                endpoints.insert(crate::hostkeys::format_host_port_key(host, port));
                            }
                        }
                    }
                }
            }
            let preset = site.get("preset").and_then(Value::as_str).ok_or("Invalid session preset")?;
            if !preset.is_empty() && !preset.eq_ignore_ascii_case("off") && !preset.eq_ignore_ascii_case("none") { presets.insert(preset.to_ascii_lowercase()); }
            let protocol = site.get("protocol").and_then(Value::as_str).ok_or("Invalid session protocol")?;
            let port = site.get("port").and_then(Value::as_u64).filter(|&port| port > 0 && port <= u16::MAX as u64).unwrap_or(22) as u16;
            if matches!(protocol, "sftp" | "scp" | "ssh" | "x2go") {
                if let Some(host) = site.get("host").and_then(Value::as_str).filter(|h| !h.trim().is_empty()) {
                    endpoints.insert(crate::hostkeys::format_host_port_key(host, port));
                }
                if let Some(host) = extra.get("alt_hostname").and_then(Value::as_str).filter(|h| !h.trim().is_empty()) {
                    let alt_port = extra.get("alt_port").and_then(Value::as_str).and_then(|p| p.parse::<u16>().ok()).filter(|&p| p != 0).unwrap_or(port);
                    endpoints.insert(crate::hostkeys::format_host_port_key(host, alt_port));
                }
            }
            if tunnel.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
                if let Some(host) = tunnel.get("host").and_then(Value::as_str).filter(|h| !h.trim().is_empty()) {
                    let port = tunnel.get("port").and_then(Value::as_u64).filter(|&p| p > 0 && p <= u16::MAX as u64).unwrap_or(22) as u16;
                    endpoints.insert(crate::hostkeys::format_host_port_key(host, port));
                }
            }
        }
    }
    // A public-key reference can refer to a public sidecar on a private key.
    for id in &public {
        if source.get("public_keys").is_none_or(|items| !items.contains_key(id)) { ssh.insert(id.clone()); }
    }
    for (category, ids, all) in [("ssh_keys", &ssh, include_all_ssh_keys), ("public_keys", &public, include_all_ssh_keys), ("tls_material", &tls, false)] {
        let items = source.get(category);
        if all || !ids.is_empty() {
            let items = items.ok_or("Selected session references an absent material category")?;
            result.include_category(category);
            if all {
                for (id, value) in items { result.insert_item(category, id, value.clone())?; }
            } else {
                for id in ids {
                    // Public sidecars on SSH private keys are included above.
                    if category == "public_keys" && !items.contains_key(id) && ssh.contains(id) { continue; }
                    let value = items.get(id).ok_or("Selected session references missing material")?;
                    result.insert_item(category, id, value.clone())?;
                }
            }
        }
    }
    if let Some(keys) = source.get("ssh_host_keys") {
        let matching: Vec<_> = keys.iter().filter(|(identity, _)| identity.split_once(' ').is_some_and(|(host, _)| endpoints.contains(host))).collect();
        if !matching.is_empty() {
            result.include_category("ssh_host_keys");
            for (id, value) in matching { result.insert_item("ssh_host_keys", id, value.clone())?; }
        }
    }
    if !presets.is_empty() {
        let available = source.get("transfer_presets").ok_or("Selected session references missing transfer presets")?;
        let order = source.get("transfer_preset_order").and_then(|order| order.get("order")).and_then(Value::as_array).ok_or("Invalid preset order")?;
        result.include_category("transfer_presets");
        result.include_category("transfer_preset_order");
        let mut selected_order = Vec::new();
        for value in order {
            let id = value.as_str().ok_or("Invalid preset order")?;
            if presets.contains(id) {
                result.insert_item("transfer_presets", id, available.get(id).ok_or("Missing preset")?.clone())?;
                selected_order.push(Value::String(id.to_string()));
            }
        }
        result.insert_item("transfer_preset_order", "order", Value::Array(selected_order))?;
    }
    if result.categories().values().all(|items| items.is_empty()) { return Err("There are no selected sessions or keys to export.".into()); }
    validate_resolved_preset_order(result.categories())?;
    validate_resolved_material_references(result.categories())?;
    Ok(result)
}

/// Select export categories and individual saved keys from a normalized,
/// already staged snapshot. Session dependencies are always carried along.
pub fn select_backup_contents(
    full: &SecretSnapshot,
    categories: &BTreeSet<String>,
    sessions: &[String],
    ssh_keys: &[String],
) -> Result<SecretSnapshot, String> {
    const GROUPS: &[(&str, &[&str])] = &[
        ("preferences", &["preferences"]), ("ssh_host_keys", &["ssh_host_keys"]),
        ("transfer_presets", &["transfer_presets", "transfer_preset_order"]),
        ("workspaces", &["workspaces"]), ("bookmarks", &["bookmarks", "bookmark_order"]),
        ("custom_commands", &["custom_commands", "custom_command_order"]),
        ("monitor", &["monitor"]), ("accounts", &["accounts"]),
        ("explorer_commands", &["explorer_commands", "explorer_command_order"]),
        ("public_keys", &["public_keys"]), ("tls_material", &["tls_material"]),
    ];
    if categories.is_empty() { return Err("Select something to include in the backup.".into()); }
    for name in categories {
        if name != "sessions" && name != "ssh_keys" && !GROUPS.iter().any(|(group, _)| *group == name.as_str()) {
            return Err(format!("Unknown backup category: {name}"));
        }
    }
    if !categories.contains("sessions") && !sessions.is_empty() { return Err("Sessions were not selected.".into()); }
    if !categories.contains("ssh_keys") && !ssh_keys.is_empty() { return Err("SSH keys were not selected.".into()); }
    let mut result = if sessions.is_empty() {
        SecretSnapshot::from_categories(BTreeMap::new())
    } else {
        select_sessions_for_backup(full, Some(sessions), false)?
    };
    if categories.contains("sessions") { result.include_category("sessions"); }
    if categories.contains("ssh_keys") {
        result.include_category("ssh_keys");
        let source = full.categories.get("ssh_keys").ok_or("SSH keys are unavailable")?;
        let mut seen = BTreeSet::new();
        for id in ssh_keys {
            if !crate::vault_keys::valid_id(id) || id != &id.to_ascii_lowercase() || !seen.insert(id) {
                return Err("Invalid or duplicate selected SSH key.".into());
            }
            let value = source.get(id).ok_or("A selected SSH key no longer exists.")?;
            let target = result.categories.get_mut("ssh_keys").expect("included");
            if !target.contains_key(id) { target.insert(id.clone(), value.clone()); }
        }
    }
    for (group, members) in GROUPS {
        if !categories.contains(*group) { continue; }
        for member in *members {
            let value = full.categories.get(*member).ok_or_else(|| format!("Backup category {member} is unavailable."))?;
            if let Some(old) = result.categories.insert((*member).into(), value.clone()) { scrub_category(old); }
        }
    }
    validate_resolved_preset_order(result.categories())?;
    validate_resolved_material_references(result.categories())?;
    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Unchanged,
    Conflict,
    DestinationOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemChange {
    pub name: String,
    pub kind: ChangeKind,
}

/// Public ordering identities only; never includes item values or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderPreview {
    pub name: String,
    pub current: Option<Vec<String>>,
    pub incoming: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryPreview {
    pub name: String,
    pub included: bool,
    pub items: Vec<ItemChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orders: Vec<OrderPreview>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictChoice {
    KeepExisting,
    UseImported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum CategoryChoice {
    Skip,
    Replace,
    Merge { conflicts: BTreeMap<String, ConflictChoice> },
    /// Explicit ordering for the transfer-preset order category. This allows
    /// a merged union of presets to include items from both sources.
    SetOrder { items: Vec<String> },
    /// Explicit per-side order for a merged bookmark union.
    SetOrders { items: BTreeMap<String, Vec<String>> },
}

/// A review and its borrowed comparison baseline. Never log or serialize the
/// snapshots: they may contain credentials. Expose only `categories`. Borrowing
/// avoids retaining additional secret-bearing copies for the review lifetime.
pub struct Comparison<'a> {
    pub categories: Vec<CategoryPreview>,
    current: &'a Snapshot,
    incoming: &'a Snapshot,
}

fn public_order(snapshot: &Snapshot, category: &str, side: &str) -> Option<Vec<String>> {
    let (item_category, order_key) = match category {
        "transfer_preset_order" => ("transfer_presets", "order"),
        "custom_command_order" => ("custom_commands", "order"),
        "explorer_command_order" => ("explorer_commands", "order"),
        "bookmark_order" => ("bookmarks", side),
        _ => return None,
    };
    let values = snapshot.get(category)?.get(order_key)?.as_array()?;
    let items = snapshot.get(item_category)?;
    let mut seen = BTreeSet::new();
    let mut result = Vec::with_capacity(values.len());
    for value in values {
        let name = value.as_str()?;
        let identity = if category == "bookmark_order" { format!("{side}:{name}") } else { name.to_owned() };
        if !items.contains_key(&identity) || !seen.insert(identity) || name.chars().any(char::is_control) { return None; }
        result.push(name.to_owned());
    }
    Some(result)
}

/// Compare item identities and values without exposing the values in the preview.
pub fn compare<'a>(current: &'a Snapshot, incoming: &'a Snapshot) -> Comparison<'a> {
    let names: BTreeSet<&String> = current.keys().chain(incoming.keys()).collect();
    let categories = names.into_iter().map(|name| {
        let existing = current.get(name);
        let imported = incoming.get(name);
        let keys: BTreeSet<&String> = existing.into_iter().flat_map(|v| v.keys())
            .chain(imported.into_iter().flat_map(|v| v.keys())).collect();
        let items = keys.into_iter().map(|key| {
            let old = existing.and_then(|v| v.get(key));
            let new = imported.and_then(|v| v.get(key));
            let kind = match (old, new) {
                (None, Some(_)) => ChangeKind::Added,
                (Some(_), None) => ChangeKind::DestinationOnly,
                (Some(a), Some(b)) if a == b => ChangeKind::Unchanged,
                (Some(_), Some(_)) => ChangeKind::Conflict,
                (None, None) => unreachable!("keys come from a category"),
            };
            ItemChange { name: key.clone(), kind }
        }).collect();
        let sides: &[&str] = match name.as_str() {
            "transfer_preset_order" | "custom_command_order" | "explorer_command_order" => &["order"],
            "bookmark_order" => &["local", "remote", "both"],
            _ => &[],
        };
        let orders = sides.iter().map(|side| OrderPreview {
            name: (*side).into(), current: public_order(current, name, side), incoming: public_order(incoming, name, side),
        }).collect();
        CategoryPreview { name: name.clone(), included: imported.is_some(), items, orders }
    }).collect();
    Comparison { categories, current, incoming }
}

/// Resolve a previously displayed preview against fresh snapshots.
///
/// All categories present in the backup require an explicit decision. Every
/// merge conflict needs an explicit item decision. Extra/stale decisions and
/// a changed preview fail closed, so a confirmation cannot silently apply to
/// a different set of changes. The caller must additionally guard against a
/// change between this function and the transactional commit.
pub fn resolve(
    current: &Snapshot,
    incoming: &Snapshot,
    expected: &Comparison<'_>,
    choices: &BTreeMap<String, CategoryChoice>,
) -> Result<Snapshot, String> {
    if current != expected.current || incoming != expected.incoming {
        return Err("The backup or destination changed; review the differences again.".into());
    }
    if choices.len() != incoming.len() || choices.keys().any(|name| !incoming.contains_key(name)) {
        return Err("Choose an action for every included backup category.".into());
    }
    // Validate all choices before cloning any secret-bearing values; otherwise
    // a later invalid category could leave partially built copies on error.
    for (name, imported) in incoming {
        if matches!(choices.get(name), Some(CategoryChoice::SetOrder { .. })) && !matches!(name.as_str(), "transfer_preset_order" | "custom_command_order" | "explorer_command_order") {
            return Err("Explicit order is only valid for ordered categories.".into());
        }
        if matches!(choices.get(name), Some(CategoryChoice::SetOrders { .. })) && name != "bookmark_order" {
            return Err("Explicit side orders are only valid for bookmarks.".into());
        }
        if let Some(CategoryChoice::Merge { conflicts }) = choices.get(name) {
            let existing = current.get(name);
            let conflict_names: BTreeSet<&String> = imported.iter().filter_map(|(key, value)| {
                existing.and_then(|v| v.get(key)).filter(|old| *old != value).map(|_| key)
            }).collect();
            if conflicts.len() != conflict_names.len() || conflicts.keys().any(|key| !conflict_names.contains(key)) {
                return Err(format!("Resolve every conflict in category '{name}'."));
            }
        }
    }
    let mut result = current.clone();
    for (name, imported) in incoming {
        let choice = choices.get(name).expect("category choices were validated");
        match choice {
            CategoryChoice::Skip => {}
            CategoryChoice::Replace => {
                if let Some(old) = result.insert(name.clone(), imported.clone()) { scrub_category(old); }
            }
            CategoryChoice::SetOrder { items } => {
                if let Some(old) = result.insert(name.clone(), BTreeMap::from([("order".to_string(), Value::Array(items.iter().cloned().map(Value::String).collect()))])) { scrub_category(old); }
            }
            CategoryChoice::SetOrders { items } => {
                let order = items.iter().map(|(side, names)| (side.clone(), Value::Array(names.iter().cloned().map(Value::String).collect()))).collect();
                if let Some(old) = result.insert(name.clone(), order) { scrub_category(old); }
            }
            CategoryChoice::Merge { conflicts } => {
                let destination = result.entry(name.clone()).or_default();
                for (key, value) in imported {
                    match conflicts.get(key) {
                        Some(ConflictChoice::KeepExisting) => {}
                        _ => { if let Some(mut old) = destination.insert(key.clone(), value.clone()) { scrub_json(&mut old); } }
                    }
                }
            }
        }
    }
    Ok(result)
}

/// Validate managed material and saved-session references in a resolved
/// snapshot. This must run on the combined destination after category choices,
/// not merely on the incoming backup, because skipped categories can supply
/// referenced material. It does not replace full session/settings validation.
pub fn validate_resolved_material_references(snapshot: &Snapshot) -> Result<(), String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use zeroize::Zeroizing;
    let keys = snapshot.get("ssh_keys");
    let public = snapshot.get("public_keys");
    let tls = snapshot.get("tls_material");
    let valid_id = |id: &str| crate::vault_keys::valid_id(id) && id == id.to_ascii_lowercase();
    if let Some(keys) = keys {
        for (id, value) in keys {
            if !valid_id(id) { return Err("Invalid resolved SSH key identity.".into()); }
            let object = value.as_object().ok_or("Invalid resolved SSH key")?;
            if object.len() != 3 { return Err("Invalid resolved SSH key metadata.".into()); }
            let encoded = object.get("private_b64").and_then(Value::as_str).ok_or("Invalid resolved SSH key")?;
            let label = object.get("label").and_then(Value::as_str).ok_or("Invalid resolved SSH key label")?;
            let public = object.get("public_key").and_then(Value::as_str).ok_or("Invalid resolved SSH public key")?;
            if encoded.len() > (1024 * 1024 + 2) / 3 * 4 || label.len() > 512 || public.len() > 32 * 1024 {
                return Err("Resolved SSH key or metadata is too large.".into());
            }
            let private = Zeroizing::new(BASE64.decode(encoded).map_err(|_| "Invalid resolved SSH key encoding")?);
            if private.is_empty() || private.len() > 1024 * 1024 { return Err("Invalid resolved SSH key size.".into()); }
        }
    }
    if let Some(public) = public {
        for (id, value) in public {
            if !valid_id(id) || keys.is_some_and(|keys| keys.contains_key(id)) {
                return Err("Invalid or conflicting resolved public key identity.".into());
            }
            let text = value.as_str().ok_or("Invalid resolved public key")?;
            if text.is_empty() || text.len() > 32 * 1024 { return Err("Invalid resolved public key size.".into()); }
        }
    }
    if let Some(tls) = tls {
        for (id, value) in tls {
            if !valid_id(id) { return Err("Invalid resolved TLS material identity.".into()); }
            let encoded = value.as_str().ok_or("Invalid resolved TLS material")?;
            if encoded.len() > (384 * 1024 + 2) / 3 * 4 { return Err("Resolved TLS material is too large.".into()); }
            let decoded = Zeroizing::new(BASE64.decode(encoded).map_err(|_| "Invalid resolved TLS encoding")?);
            if decoded.is_empty() || decoded.len() > 384 * 1024 { return Err("Invalid resolved TLS material size.".into()); }
        }
    }
    let check_reference = |value: &str, prefix: &str, category: Option<&Category>, include_private_public: bool| -> Result<(), String> {
        if value.is_empty() { return Ok(()); }
        let id = value.strip_prefix(prefix).ok_or("Resolved session contains a device-local material path")?;
        let identity = id.to_ascii_lowercase();
        if !crate::vault_keys::valid_id(id) { return Err("Resolved session contains an invalid material reference.".into()); }
        let found = category.is_some_and(|items| items.contains_key(&identity)) || (include_private_public && keys.is_some_and(|items| {
            items.get(&identity).and_then(|item| item.get("public_key")).and_then(Value::as_str).is_some_and(|text| !text.is_empty())
        }));
        if !found { return Err("Resolved session references missing material.".into()); }
        Ok(())
    };
    fn optional_text(value: &Value) -> Result<Option<&str>, String> {
        if value.is_null() { Ok(None) } else { value.as_str().map(Some).ok_or_else(|| "Invalid resolved session material reference.".into()) }
    }
    let check_preset = |name: &str| -> Result<(), String> {
        if name.is_empty() || name.eq_ignore_ascii_case("off") || name.eq_ignore_ascii_case("none") { return Ok(()); }
        if snapshot.get("transfer_presets").is_none_or(|presets| !presets.contains_key(&name.to_ascii_lowercase())) {
            return Err("Resolved settings reference a missing transfer preset.".into());
        }
        Ok(())
    };
    if let Some(value) = snapshot.get("preferences").and_then(|settings| settings.get("preset")) {
        check_preset(value.as_str().ok_or("Invalid resolved default transfer preset")?)?;
    }
    if let Some(sessions) = snapshot.get("sessions") {
        for (identity, site) in sessions {
            crate::portable_session_validation::validate_normalized_site(site)?;
            let name = site.get("name").and_then(Value::as_str).ok_or("Invalid resolved session name")?;
            if name.trim().is_empty() || name.to_ascii_lowercase() != *identity || name.len() > 1024 || name.contains(']') || name.chars().any(char::is_control) {
                return Err("Invalid resolved session identity.".into());
            }
            if let Some(preset) = site.get("preset") { check_preset(preset.as_str().ok_or("Invalid resolved session preset")?)?; }
            let protocol = site.get("protocol").and_then(Value::as_str).and_then(sshboss_types::ProtocolScheme::parse).ok_or("Invalid resolved session protocol")?;
            let local = site.get("local_directory").and_then(Value::as_str).ok_or("Invalid resolved session local folder")?;
            if protocol != sshboss_types::ProtocolScheme::Local && !local.is_empty() { return Err("Resolved remote session contains a device-local folder.".into()); }
            for field in ["password_raw", "password_error", "key_passphrase_raw", "key_passphrase_error", "proxy_password_raw", "proxy_error", "tunnel_password_raw", "tunnel_passphrase_raw", "tunnel_error", "setting_error"] {
                if site.get(field).is_some_and(|value| !value.is_null()) { return Err("Resolved session contains unreadable secret or setting data.".into()); }
            }
            if let Some(value) = site.get("private_key") { if let Some(path) = optional_text(value)? { check_reference(path, "vaultkey://", keys, false)?; } }
            let tunnel = site.get("tunnel").and_then(Value::as_object).ok_or("Invalid resolved session tunnel")?;
            if let Some(value) = tunnel.get("keyfile") { if let Some(path) = optional_text(value)? { check_reference(path, "vaultkey://", keys, false)?; } }
            let extra = site.get("extra_fields").and_then(Value::as_object).ok_or("Invalid resolved session settings")?;
            for field in ["sshboss_public_key_file", "sshboss_tunnel_public_key_file"] {
                if let Some(value) = extra.get(field) { let path = value.as_str().ok_or("Invalid public key reference")?; check_reference(path, "vaultpub://", public, true)?; }
            }
            for field in ["ca_certificate_file", "tls_certificate_file", "certificate", "tls_certificate_key_file"] {
                if let Some(value) = extra.get(field) { let path = value.as_str().ok_or("Invalid TLS material reference")?; check_reference(path, "vaulttls://", tls, false)?; }
            }
            if extra.get("ca_certificate_dir").is_some_and(|value| value.as_str().is_none_or(|value| !value.is_empty())) {
                return Err("Resolved session contains a device-local certificate directory.".into());
            }
            if let Some(value) = extra.get("tunnel_prior_hops") {
                let raw = value.as_str().ok_or("Invalid resolved jump list")?;
                for path in crate::jump_keys::jump_keyfiles(raw)? { check_reference(&path, "vaultkey://", keys, false)?; }
            }
        }
    }
    Ok(())
}

/// Validate a resolved restore while preserving device-local references only
/// on sessions that are byte-for-byte identical to the captured destination.
/// Imported or changed sessions must always pass the strict portable rules.
/// Managed references on unchanged sessions are still checked against the
/// resolved material categories, preventing dangling references after replace.
pub fn validate_resolved_with_current(snapshot: &SecretSnapshot, current: &SecretSnapshot) -> Result<(), String> {
    let mut checked = SecretSnapshot::from_categories(snapshot.categories().clone());
    let Some(sessions) = checked.categories.get_mut("sessions") else {
        return validate_resolved_material_references(checked.categories());
    };
    let current_sessions = current.categories().get("sessions");
    fn clear_external(field: &mut Value, prefix: &str) {
        if field.as_str().is_some_and(|value| !value.is_empty() && !value.starts_with(prefix)) {
            scrub_json(field);
            *field = Value::Null;
        }
    }
    for (identity, site) in sessions {
        if current_sessions.and_then(|items| items.get(identity)) != Some(&*site) { continue; }
        if let Some(value) = site.get_mut("private_key") { clear_external(value, "vaultkey://"); }
        if let Some(tunnel) = site.get_mut("tunnel").and_then(Value::as_object_mut) {
            if let Some(value) = tunnel.get_mut("keyfile") { clear_external(value, "vaultkey://"); }
        }
        let Some(extra) = site.get_mut("extra_fields").and_then(Value::as_object_mut) else { continue; };
        for (field, prefix) in [("sshboss_public_key_file", "vaultpub://"), ("sshboss_tunnel_public_key_file", "vaultpub://"),
            ("ca_certificate_file", "vaulttls://"), ("tls_certificate_file", "vaulttls://"),
            ("certificate", "vaulttls://"), ("tls_certificate_key_file", "vaulttls://")] {
            if extra.get(field).and_then(Value::as_str).is_some_and(|value| !value.is_empty() && !value.starts_with(prefix)) {
                if let Some(mut old) = extra.remove(field) { scrub_json(&mut old); }
            }
        }
        if let Some(mut old) = extra.remove("ca_certificate_dir") { scrub_json(&mut old); }
        if extra.get("pinned_public_key").and_then(Value::as_str).is_some_and(|text| {
            text.split(';').map(str::trim).filter(|token| !token.is_empty()).any(|token| !crate::portable_session_validation::is_inline_pinned_public_key_token(token))
        }) {
            if let Some(mut old) = extra.remove("pinned_public_key") { scrub_json(&mut old); }
        }
        if let Some(raw) = extra.get_mut("tunnel_prior_hops") {
            let text = raw.as_str().ok_or("Invalid resolved jump list")?;
            crate::jump_keys::jump_keyfiles(text)?;
            if !text.trim().is_empty() {
                let mut parsed: Value = serde_json::from_str(text).map_err(|_| "Invalid resolved jump list")?;
                let hops = parsed.as_array_mut().ok_or("Invalid resolved jump list")?;
                for hop in hops {
                    let object = hop.as_object_mut().ok_or("Invalid resolved jump list")?;
                    if object.get("keyfile").and_then(Value::as_str).is_some_and(|path| !path.starts_with("vaultkey://")) {
                        if let Some(mut old) = object.remove("keyfile") { scrub_json(&mut old); }
                    }
                }
                let rendered = serde_json::to_string(&parsed).map_err(|_| "Invalid resolved jump list")?;
                scrub_json(&mut parsed);
                scrub_json(raw);
                *raw = Value::String(rendered);
            }
        }
    }
    validate_resolved_material_references(checked.categories())
}

/// Ensure that an ordered transfer-preset category remains coherent after
/// independently choosing category and item merge actions. Publishing a
/// missing, duplicated, or dangling order would silently change match rules.
pub fn validate_resolved_preset_order(snapshot: &Snapshot) -> Result<(), String> {
    let presets = snapshot.get("transfer_presets");
    let order = snapshot.get("transfer_preset_order");
    let (presets, order) = match (presets, order) {
        (None, None) => return Ok(()),
        (Some(presets), Some(order)) => (presets, order),
        _ => return Err("Transfer presets and their order must be resolved together.".into()),
    };
    if order.len() != 1 { return Err("Invalid transfer preset order.".into()); }
    let names = order.get("order").and_then(Value::as_array).ok_or("Invalid transfer preset order")?;
    if names.len() != presets.len() { return Err("Transfer preset order does not match the resolved presets.".into()); }
    let mut seen = BTreeSet::new();
    for value in names {
        let identity = value.as_str().ok_or("Invalid transfer preset order")?;
        if !seen.insert(identity) { return Err("Transfer preset order contains a duplicate.".into()); }
        let text = presets.get(identity).and_then(Value::as_str).ok_or("Transfer preset order references a missing preset")?;
        let parsed = crate::presets::TransferPresetStore::parse_ini(text, "resolved backup")
            .map_err(|_| "Invalid resolved transfer preset".to_string())?;
        if parsed.presets().len() != 1 || parsed.presets()[0].name.to_ascii_lowercase() != identity {
            return Err("Resolved transfer preset identity does not match its contents.".into());
        }
    }
    Ok(())
}

/// Bind a review token to the complete private destination and incoming
/// snapshots. Callers must include every relevant destination domain, even
/// domains absent from the backup, because skipped data can supply references.
/// The token is keyed so it does not expose an offline secret-data hash. It is
/// not a substitute for excluding writers between rechecking and publication.
pub fn review_revision(
    current: &SecretSnapshot,
    incoming: &SecretSnapshot,
    destination_key: &sshboss_crypto::SessionMasterKey,
) -> Result<String, String> {
    let current = crate::portable_backup_document::encode(current)?;
    let incoming = crate::portable_backup_document::encode(incoming)?;
    let mut input = zeroize::Zeroizing::new(b"sshboss category backup review revision v1\0".to_vec());
    input.extend_from_slice(&(current.len() as u64).to_be_bytes());
    input.extend_from_slice(&current);
    input.extend_from_slice(&(incoming.len() as u64).to_be_bytes());
    input.extend_from_slice(&incoming);
    Ok(sshboss_crypto::digests::hmac_sha256_hex(destination_key.as_bytes(), &input))
}

/// Check a user-supplied revision before resolving against fresh snapshots.
/// The backend must hold its writer exclusion through the subsequent commit.
pub fn verify_review_revision(
    current: &SecretSnapshot,
    incoming: &SecretSnapshot,
    destination_key: &sshboss_crypto::SessionMasterKey,
    expected: &str,
) -> Result<(), String> {
    let actual = review_revision(current, incoming, destination_key)?;
    let supplied = expected.as_bytes();
    if supplied.len() != actual.len() { return Err("The backup or destination changed; review the differences again.".into()); }
    let difference = actual.as_bytes().iter().zip(supplied).fold(0u8, |difference, (left, right)| difference | (left ^ right));
    if difference != 0 { return Err("The backup or destination changed; review the differences again.".into()); }
    Ok(())
}

/// Reconstruct the complete typed preferences document from individually
/// resolved settings. Unknown and omitted fields are rejected rather than
/// silently discarded or defaulted. The caller must additionally validate
/// destination-specific paths before publishing the prepared document.
pub fn encode_resolved_preferences(snapshot: &SecretSnapshot) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let Some(items) = snapshot.categories().get("preferences") else { return Ok(None); };
    let mut expected = SecretSnapshot::from_categories(BTreeMap::new());
    add_preferences(&mut expected, &sshboss_types::UserPreferences::default())?;
    let names = expected.categories().get("preferences").expect("preferences category");
    if items.len() != names.len() || items.keys().any(|key| !names.contains_key(key)) {
        return Err("Resolved preferences contain missing or unsupported settings.".into());
    }
    let input = zeroize::Zeroizing::new(serde_json::to_vec(items).map_err(|_| "Invalid resolved preferences")?);
    if input.len() > 2 * 1024 * 1024 { return Err("Resolved preferences are too large.".into()); }
    struct SecretPreferences(sshboss_types::UserPreferences);
    impl Drop for SecretPreferences {
        fn drop(&mut self) { scrub_scripts(&mut self.0.custom_install_scripts); }
    }
    fn scrub_scripts(scripts: &mut BTreeMap<String, String>) {
        use zeroize::Zeroize;
        for (mut target, mut script) in std::mem::take(scripts) {
            target.zeroize();
            script.zeroize();
        }
    }
    let preferences = SecretPreferences(serde_json::from_slice(&input).map_err(|_| "Invalid resolved preferences")?);
    let mut sanitized = crate::config_stores::sanitize_custom_install_scripts_map(&preferences.0.custom_install_scripts)?;
    let canonical = sanitized == preferences.0.custom_install_scripts;
    scrub_scripts(&mut sanitized);
    if !canonical { return Err("Resolved installer scripts are not in canonical form.".into()); }
    serde_json::to_vec(&preferences.0).map(zeroize::Zeroizing::new).map(Some)
        .map_err(|_| "Cannot encode resolved preferences".to_string())
}

/// Prepare a canonical host-key cache for transactional publication. `None`
/// means the category is absent, whereas `Some("")` is an explicit empty
/// cache. Reject malformed identities and noncanonical host casing instead of
/// allowing the cache parser to silently normalize or discard information.
pub fn encode_resolved_host_keys(snapshot: &SecretSnapshot) -> Result<Option<zeroize::Zeroizing<String>>, String> {
    let Some(items) = snapshot.categories().get("ssh_host_keys") else { return Ok(None); };
    let mut text = zeroize::Zeroizing::new(String::new());
    for (identity, value) in items {
        let mut parts = identity.split(' ');
        let host_port = parts.next().ok_or("Invalid host-key identity")?;
        let key_type = parts.next().ok_or("Invalid host-key identity")?;
        if parts.next().is_some() || host_port.is_empty() || key_type.is_empty() || host_port != host_port.to_ascii_lowercase() {
            return Err("Invalid host-key identity.".into());
        }
        let key = value.as_str().ok_or("Invalid host-key value")?;
        if text.len().saturating_add(identity.len()).saturating_add(key.len()).saturating_add(2) > 2 * 1024 * 1024 {
            return Err("Resolved host-key cache is too large.".into());
        }
        text.push_str(identity);
        text.push(' ');
        text.push_str(key);
        text.push('\n');
    }
    crate::hostkeys::HostKeyCache::validate(&text)?;
    let parsed = crate::hostkeys::HostKeyCache::parse(&text);
    if parsed.entries().len() != items.len() || parsed.entries().iter().any(|entry| {
        items.get(&format!("{} {}", entry.host_port, entry.key_type)).and_then(Value::as_str) != Some(entry.key.as_str())
    }) {
        return Err("Invalid resolved host-key cache.".into());
    }
    Ok(Some(text))
}

/// Rebuild an ordered transfer preset store after validating the complete
/// identity/order relation. No selection or order is inferred during restore.
pub fn encode_resolved_transfer_presets(snapshot: &SecretSnapshot) -> Result<Option<zeroize::Zeroizing<String>>, String> {
    validate_resolved_preset_order(snapshot.categories())?;
    let Some(presets) = snapshot.categories().get("transfer_presets") else { return Ok(None); };
    let order = snapshot.categories()["transfer_preset_order"]["order"].as_array().ok_or("Invalid preset order")?;
    let mut result = crate::presets::TransferPresetStore::default();
    for identity in order {
        let identity = identity.as_str().ok_or("Invalid preset order")?;
        let text = presets.get(identity).and_then(Value::as_str).ok_or("Invalid preset")?;
        let parsed = crate::presets::TransferPresetStore::parse_ini(text, "resolved backup")?;
        result.add_or_update(parsed.presets()[0].clone())?;
    }
    Ok(Some(zeroize::Zeroizing::new(result.serialize_ini())))
}

/// Resolve secret-bearing snapshots into another scrubbed snapshot. This checks
/// preset ordering and session material/preset references, but does not perform
/// complete domain validation or publish the result.
pub fn resolve_secret(
    current: &SecretSnapshot,
    incoming: &SecretSnapshot,
    expected: &Comparison<'_>,
    choices: &BTreeMap<String, CategoryChoice>,
) -> Result<SecretSnapshot, String> {
    let result = SecretSnapshot { categories: resolve(current.categories(), incoming.categories(), expected, choices)? };
    validate_resolved_preset_order(result.categories())?;
    validate_resolved_with_current(&result, current)?;
    // Fail before returning a plan containing a host-key cache that would be
    // parsed differently or contain injected records during publication.
    drop(encode_resolved_host_keys(&result)?);
    drop(encode_resolved_preferences(&result)?);
    drop(encode_resolved_workspaces(&result)?);
    drop(encode_resolved_legacy_accounts(&result)?);
    drop(encode_resolved_explorer_commands(&result)?);
    drop(encode_resolved_bookmarks(&result)?);
    drop(encode_resolved_custom_commands(&result)?);
    drop(encode_resolved_monitor(&result)?);
    Ok(result)
}

/// Resolve a fresh pair of snapshots only if they match the keyed revision
/// shown to the user. The caller must still hold writer exclusion until the
/// result is durably published and validate all remaining domain schemas.
pub fn resolve_reviewed(
    current: &SecretSnapshot,
    incoming: &SecretSnapshot,
    destination_key: &sshboss_crypto::SessionMasterKey,
    revision: &str,
    choices: &BTreeMap<String, CategoryChoice>,
) -> Result<SecretSnapshot, String> {
    verify_review_revision(current, incoming, destination_key, revision)?;
    let comparison = compare(current.categories(), incoming.categories());
    resolve_secret(current, incoming, &comparison, choices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn snapshot(entries: &[(&str, &[(&str, Value)])]) -> Snapshot {
        entries.iter().map(|(name, items)| {
            ((*name).to_string(), items.iter().map(|(key, value)| ((*key).to_string(), value.clone())).collect())
        }).collect()
    }

    #[test]
    fn session_normalization_is_backend_independent_and_strips_remote_folders() {
        use crate::session_store::{SessionStore, StoredSite};
        use sshboss_types::ProtocolScheme;
        let mut first = SessionStore::new();
        let mut remote = StoredSite::new("Production", ProtocolScheme::Sftp, "example.test");
        remote.password = Some("private secret".into());
        remote.local_directory = "/device-one".into();
        remote.extra_fields.insert("other_local_dir".into(), "/other-one".into());
        let mut local = StoredSite::new("Local", ProtocolScheme::Local, "");
        local.local_directory = "/local-only".into();
        local.extra_fields.insert("other_local_dir".into(), "/local-other".into());
        first.upsert(remote.clone());
        first.upsert(local);
        let mut second = SessionStore::new();
        remote.local_directory = "/device-two".into();
        remote.extra_fields.insert("other_local_dir".into(), "/other-two".into());
        second.upsert(remote);
        second.upsert(first.find("Local").unwrap().clone());
        let a = sshboss_crypto::SessionMasterKey::from_array([3; 32]);
        let b = sshboss_crypto::SessionMasterKey::from_array([7; 32]);
        let ini_a = zeroize::Zeroizing::new(first.serialize_ini(Some(&a)).unwrap());
        let ini_b = zeroize::Zeroizing::new(second.serialize_ini(Some(&b)).unwrap());
        assert_ne!(*ini_a, *ini_b);
        let normalized_a = normalized_session_ini(&ini_a, Some(&a)).unwrap();
        let normalized_b = normalized_session_ini(&ini_b, Some(&b)).unwrap();
        let comparison = compare(normalized_a.categories(), normalized_b.categories());
        assert!(comparison.categories[0].items.iter().all(|item| item.kind == ChangeKind::Unchanged));
        assert_eq!(normalized_a.categories()["sessions"]["local"]["local_directory"], "/local-only");
        assert_eq!(normalized_a.categories()["sessions"]["production"]["local_directory"], "");
        assert!(normalized_a.categories()["sessions"]["production"]["extra_fields"].get("other_local_dir").is_none());
        assert_eq!(normalized_a.categories()["sessions"]["local"]["extra_fields"]["other_local_dir"], "/local-other");
        let preview = serde_json::to_string(&comparison.categories).unwrap();
        assert!(!preview.contains("private secret"));
        assert!(normalized_session_ini(&ini_a, Some(&b)).is_err());
    }

    #[test]
    fn material_validation_rejects_dangling_or_local_session_paths() {
        let key_id = "11111111111111111111111111111111";
        let tls_id = "22222222222222222222222222222222";
        let mut data = SecretSnapshot::from_categories(BTreeMap::new());
        for category in ["sessions", "ssh_keys", "public_keys", "tls_material"] { data.include_category(category); }
        data.insert_item("ssh_keys", key_id, json!({"private_b64":"c2VjcmV0", "label":"key", "public_key":"ssh-ed25519 TEST"})).unwrap();
        data.insert_item("tls_material", tls_id, json!("Y2VydA==")).unwrap();
        let mut site = crate::session_store::StoredSite::new("Prod", sshboss_types::ProtocolScheme::Sftp, "host.example");
        site.private_key = Some(format!("vaultkey://{key_id}"));
        site.extra_fields.insert("sshboss_public_key_file".into(), format!("vaultpub://{key_id}"));
        site.extra_fields.insert("tls_certificate_key_file".into(), format!("vaulttls://{tls_id}"));
        site.extra_fields.insert("tunnel_prior_hops".into(), format!("[{{\"keyfile\":\"vaultkey://{key_id}\"}}]"));
        data.insert_item("sessions", "prod", serde_json::to_value(&site).unwrap()).unwrap();
        assert!(validate_resolved_material_references(data.categories()).is_ok());
        data.categories.get_mut("sessions").unwrap().get_mut("prod").unwrap()["preset"] = json!("Fast");
        assert!(validate_resolved_material_references(data.categories()).is_err());
        add_transfer_presets(&mut data, "[Fast]\ntransfer=binary\n").unwrap();
        assert!(validate_resolved_material_references(data.categories()).is_ok());
        let incoming = SecretSnapshot::from_categories(BTreeMap::from([("ssh_keys".into(), BTreeMap::new())]));
        let preview = compare(data.categories(), incoming.categories());
        let choices = BTreeMap::from([("ssh_keys".into(), CategoryChoice::Replace)]);
        assert!(resolve_secret(&data, &incoming, &preview, &choices).is_err());
        let session = data.categories.get_mut("sessions").unwrap().get_mut("prod").unwrap();
        session["private_key"] = json!("/device/private.key");
        assert!(validate_resolved_material_references(data.categories()).is_err());
        let session = data.categories.get_mut("sessions").unwrap().get_mut("prod").unwrap();
        session["private_key"] = json!(format!("vaultkey://{key_id}"));
        data.categories.get_mut("tls_material").unwrap().insert(tls_id.into(), json!("not base64"));
        assert!(validate_resolved_material_references(data.categories()).is_err());
    }

    #[test]
    fn restore_keeps_only_unchanged_destination_local_paths() {
        use crate::session_store::{SessionStore, StoredSite};
        let mut store = SessionStore::new();
        let mut saved = StoredSite::new("existing", sshboss_types::ProtocolScheme::Sftp, "old.example");
        saved.private_key = Some("/device/key".into());
        saved.extra_fields.insert("ca_certificate_dir".into(), "/device/ca".into());
        saved.extra_fields.insert("pinned_public_key".into(), "/device/pin".into());
        store.upsert(saved);
        let mut current = normalized_sessions(&store).unwrap();
        for category in ["ssh_keys", "public_keys", "tls_material"] { current.include_category(category); }
        let mut incoming_store = SessionStore::new();
        incoming_store.upsert(StoredSite::new("new", sshboss_types::ProtocolScheme::Sftp, "new.example"));
        let incoming = normalized_sessions(&incoming_store).unwrap();
        let preview = compare(current.categories(), incoming.categories());
        let choices = BTreeMap::from([("sessions".into(), CategoryChoice::Merge { conflicts: BTreeMap::new() })]);
        let resolved = resolve_secret(&current, &incoming, &preview, &choices).unwrap();
        assert_eq!(resolved.categories()["sessions"]["existing"]["private_key"], "/device/key");
        assert!(validate_resolved_material_references(resolved.categories()).is_err());
        let key = sshboss_crypto::SessionMasterKey::from_array([1; 32]);
        assert!(crate::portable_session_validation::encode_resolved_sessions_with_current(&resolved, &current, &key).is_ok());
        let mut changed = SecretSnapshot::from_categories(resolved.categories().clone());
        changed.categories.get_mut("sessions").unwrap().get_mut("existing").unwrap()["private_key"] = json!("/different/key");
        assert!(validate_resolved_with_current(&changed, &current).is_err());
        changed.categories.get_mut("sessions").unwrap().get_mut("existing").unwrap()["host"] = json!("evil.example");
        assert!(validate_resolved_with_current(&changed, &current).is_err());
        let id = "11111111111111111111111111111111";
        let mut managed = SecretSnapshot::from_categories(current.categories().clone());
        managed.categories.get_mut("sessions").unwrap().get_mut("existing").unwrap()["private_key"] = json!(format!("vaultkey://{id}"));
        managed.insert_material("ssh_keys", id, json!({"private_b64":"c2VjcmV0","label":"","public_key":""})).unwrap();
        let mut missing = SecretSnapshot::from_categories(managed.categories().clone());
        let mut removed = missing.categories.get_mut("ssh_keys").unwrap().remove(id).unwrap();
        scrub_json(&mut removed);
        assert!(validate_resolved_with_current(&missing, &managed).is_err(), "unchanged sessions cannot keep missing managed keys");
    }

    #[test]
    fn preset_order_requires_exactly_the_resolved_preset_set() {
        let mut data = SecretSnapshot::from_categories(BTreeMap::new());
        add_transfer_presets(&mut data, "[First]\ntransfer=binary\n[Second]\nspeed=2\n").unwrap();
        assert!(validate_resolved_preset_order(data.categories()).is_ok());
        let order = data.categories.get_mut("transfer_preset_order").unwrap();
        order.insert("order".into(), json!(["first", "first"]));
        assert!(validate_resolved_preset_order(data.categories()).is_err());
        let order = data.categories.get_mut("transfer_preset_order").unwrap();
        order.insert("order".into(), json!(["first", "missing"]));
        assert!(validate_resolved_preset_order(data.categories()).is_err());
        let mut order = data.categories.remove("transfer_preset_order").unwrap();
        for value in order.values_mut() { scrub_json(value); }
        assert!(validate_resolved_preset_order(data.categories()).is_err());
    }

    #[test]
    fn explorer_commands_merge_by_name_and_keep_unknown_documents() {
        let mut current = SecretSnapshot::from_categories(BTreeMap::new());
        let mut incoming = SecretSnapshot::from_categories(BTreeMap::new());
        add_explorer_commands(&mut current, &json!([{"name":"One","command":"old secret"},{"name":"Other"}])).unwrap();
        add_explorer_commands(&mut incoming, &json!([{"name":"One","command":"new secret"},{"name":"New"}])).unwrap();
        let preview = compare(current.categories(), incoming.categories());
        assert!(!serde_json::to_string(&preview.categories).unwrap().contains("secret"));
        let choices = BTreeMap::from([
            ("explorer_commands".into(), CategoryChoice::Merge { conflicts: BTreeMap::from([("command:One".into(), ConflictChoice::UseImported)]) }),
            ("explorer_command_order".into(), CategoryChoice::SetOrder { items: vec!["command:New".into(), "command:Other".into(), "command:One".into()] }),
        ]);
        let merged = resolve_secret(&current, &incoming, &preview, &choices).unwrap();
        let value: Value = serde_json::from_slice(&encode_resolved_explorer_commands(&merged).unwrap().unwrap()).unwrap();
        assert_eq!(value, json!([{"name":"New"},{"name":"Other"},{"name":"One","command":"new secret"}]));
        let mut opaque = SecretSnapshot::from_categories(BTreeMap::new());
        let original = json!({"legacy": [1,2]});
        add_explorer_commands(&mut opaque, &original).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&encode_resolved_explorer_commands(&opaque).unwrap().unwrap()).unwrap(), original);
        let mut duplicate = SecretSnapshot::from_categories(BTreeMap::new());
        assert!(add_explorer_commands(&mut duplicate, &json!([{"name":"a"},{"name":"a"}])).is_err());
    }

    #[test]
    fn legacy_accounts_compare_individually_without_exposing_hashes() {
        let mut current = SecretSnapshot::from_categories(BTreeMap::new());
        let mut incoming = SecretSnapshot::from_categories(BTreeMap::new());
        add_legacy_accounts(&mut current, "; local\n[Alice]\nhash=old-secret\n[Bob]\nhash=bob\n").unwrap();
        add_legacy_accounts(&mut incoming, "[Alice]\nhash=new-secret\n[Carol]\nhash=carol\n").unwrap();
        let preview = compare(current.categories(), incoming.categories());
        let json = serde_json::to_string(&preview.categories).unwrap();
        assert!(!json.contains("old-secret") && !json.contains("new-secret"));
        let choices = BTreeMap::from([("accounts".into(), CategoryChoice::Merge {
            conflicts: BTreeMap::from([("account:alice".into(), ConflictChoice::UseImported)]),
        })]);
        let result = SecretSnapshot::from_categories(resolve(current.categories(), incoming.categories(), &preview, &choices).unwrap());
        let text = encode_resolved_legacy_accounts(&result).unwrap().unwrap();
        assert!(text.contains("hash=new-secret") && text.contains("[Bob]") && text.contains("[Carol]"));
        assert!(!text.contains("old-secret"));
        assert!(add_legacy_accounts(&mut SecretSnapshot::from_categories(BTreeMap::new()), "[Name]\nx=1\n[name]\nx=2\n").is_err());
        assert!(add_legacy_accounts(&mut SecretSnapshot::from_categories(BTreeMap::new()), "bad preamble\n").is_err());
        let mut malformed = SecretSnapshot::from_categories(BTreeMap::new());
        malformed.include_category("accounts");
        malformed.insert_item("accounts", "account:a", json!({"name":"a","body":"x=1\n[other]\ny=2\n"})).unwrap();
        assert!(encode_resolved_legacy_accounts(&malformed).is_err());
    }

    #[test]
    fn order_preview_only_exposes_existing_item_identities() {
        let current = BTreeMap::new();
        let mut incoming = BTreeMap::new();
        incoming.insert("custom_commands".into(), BTreeMap::from([("safe".into(), json!({"name":"safe","command":"secret"}))]));
        incoming.insert("custom_command_order".into(), BTreeMap::from([("order".into(), json!(["secret-not-an-identity"]))]));
        let preview = compare(&current, &incoming);
        let rendered = serde_json::to_string(&preview.categories).unwrap();
        assert!(!rendered.contains("secret-not-an-identity"));
        assert!(!rendered.contains("\"secret\""));
    }

    #[test]
    fn full_export_includes_effective_empty_and_default_categories() {
        let mut current = normalized_sessions(&crate::session_store::SessionStore::new()).unwrap();
        for name in ["ssh_keys", "public_keys", "tls_material"] { current.include_category(name); }
        let full = complete_supported_full_backup(current).unwrap();
        assert!(full.categories()["ssh_host_keys"].is_empty());
        assert_eq!(full.categories()["transfer_preset_order"]["order"], json!([]));
        assert!(full.categories()["custom_commands"].contains_key("Open Terminal"));
        assert!(full.categories()["monitor"].contains_key("settings"));
    }

    #[test]
    fn selective_backup_includes_only_selected_sessions_and_dependencies() {
        let mut store = crate::session_store::SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("Production", sshboss_types::ProtocolScheme::Sftp, "example.test");
        let used = "11111111111111111111111111111111";
        let unused = "22222222222222222222222222222222";
        let cert = "33333333333333333333333333333333";
        site.private_key = Some(format!("vaultkey://{used}"));
        site.extra_fields.insert("ca_certificate_file".into(), format!("vaulttls://{cert}"));
        site.preset = "Fast".into();
        store.upsert(site);
        store.upsert(crate::session_store::StoredSite::new("Other", sshboss_types::ProtocolScheme::Sftp, "other.test"));
        let mut full = normalized_sessions(&store).unwrap();
        for category in ["ssh_keys", "public_keys", "tls_material"] { full.include_category(category); }
        full.insert_material("ssh_keys", used, json!({"private_b64":"c2VjcmV0","label":"","public_key":""})).unwrap();
        full.insert_material("ssh_keys", unused, json!({"private_b64":"dW51c2Vk","label":"","public_key":""})).unwrap();
        full.insert_material("tls_material", cert, json!("Y2VydA==")).unwrap();
        add_transfer_presets(&mut full, "[Fast]\n\n[Slow]\n").unwrap();
        add_host_keys(&mut full, "example.test@22 ssh-ed25519 SHA256:one\nother.test@22 ssh-ed25519 SHA256:two\n").unwrap();
        let selected = select_sessions_for_backup(&full, Some(&["production".into()]), false).unwrap();
        assert_eq!(selected.categories()["sessions"].len(), 1);
        assert_eq!(selected.categories()["ssh_keys"].keys().collect::<Vec<_>>(), vec![&used.to_string()]);
        assert_eq!(selected.categories()["tls_material"].len(), 1);
        assert_eq!(selected.categories()["ssh_host_keys"].len(), 1);
        assert_eq!(selected.categories()["transfer_preset_order"]["order"], json!(["fast"]));
        let with_keys = select_sessions_for_backup(&full, Some(&["production".into()]), true).unwrap();
        assert_eq!(with_keys.categories()["ssh_keys"].len(), 2);
        assert!(select_sessions_for_backup(&full, Some(&["missing".into()]), false).is_err());
        assert!(select_sessions_for_backup(&full, Some(&["Production".into(), "production".into()]), false).is_err());
        full.categories.get_mut("sessions").unwrap().get_mut("other").unwrap()["private_key"] = json!("/local/other-key");
        assert!(select_sessions_for_backup(&full, Some(&["production".into()]), false).is_ok());
        assert!(select_sessions_for_backup(&full, Some(&["other".into()]), false).is_err());
        assert!(select_sessions_for_backup(&full, None, false).is_err());
    }

    #[test]
    fn external_material_is_staged_without_mutating_source() {
        let dir = std::env::temp_dir().join(format!("sshboss-portable-material-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let private = dir.join("key");
        let public = dir.join("key.pub");
        let tls = dir.join("client.pem");
        let pin = dir.join("public.der");
        let ca_dir = dir.join("ca");
        std::fs::create_dir_all(&ca_dir).unwrap();
        std::fs::write(&private, b"private key data").unwrap();
        std::fs::write(&public, b"ssh-ed25519 public").unwrap();
        std::fs::write(&tls, b"certificate data").unwrap();
        let mut der = vec![0u8; 24];
        der[0] = 0x30;
        std::fs::write(&pin, der).unwrap();
        std::fs::write(ca_dir.join("abcd.0"), b"-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n").unwrap();
        let mut store = crate::session_store::SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("exported", sshboss_types::ProtocolScheme::Sftp, "example.test");
        site.private_key = Some(private.to_string_lossy().into_owned());
        site.extra_fields.insert("tls_certificate_file".into(), tls.to_string_lossy().into_owned());
        site.extra_fields.insert("ca_certificate_dir".into(), ca_dir.to_string_lossy().into_owned());
        site.extra_fields.insert("pinned_public_key".into(), pin.to_string_lossy().into_owned());
        store.upsert(site);
        let mut unselected = crate::session_store::StoredSite::new("ignored", sshboss_types::ProtocolScheme::Sftp, "example.test");
        unselected.private_key = Some("/file-does-not-exist".into());
        store.upsert(unselected);
        let mut source = normalized_sessions(&store).unwrap();
        for category in ["ssh_keys", "public_keys", "tls_material"] { source.include_category(category); }
        let key = sshboss_crypto::SessionMasterKey::from_array([7; 32]);
        let selected = ["exported".to_string()];
        let staged = stage_external_session_files(&source, Some(&selected), &key).unwrap();
        let site = &staged.categories()["sessions"]["exported"];
        let reference = site["private_key"].as_str().unwrap();
        assert!(reference.starts_with("vaultkey://"));
        let id = reference.strip_prefix("vaultkey://").unwrap();
        assert_eq!(staged.categories()["ssh_keys"][id]["public_key"], "ssh-ed25519 public");
        assert!(site["extra_fields"]["tls_certificate_file"].as_str().unwrap().starts_with("vaulttls://"));
        assert!(site["extra_fields"]["ca_certificate_file"].as_str().unwrap().starts_with("vaulttls://"));
        assert!(site["extra_fields"].get("ca_certificate_dir").is_none());
        assert!(site["extra_fields"]["pinned_public_key"].as_str().unwrap().starts_with("sha256//"));
        assert_eq!(source.categories()["sessions"]["exported"]["private_key"], private.to_string_lossy().as_ref());
        let subset = select_sessions_for_backup(&staged, Some(&selected), false).unwrap();
        assert_eq!(subset.categories()["ssh_keys"].len(), 1);
        assert_eq!(subset.categories()["tls_material"].len(), 2);
        assert!(stage_external_session_files(&source, None, &key).is_err());
        let second = stage_external_session_files(&source, Some(&selected), &key).unwrap();
        assert_eq!(staged.categories()["ssh_keys"], second.categories()["ssh_keys"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn external_public_only_key_is_not_misclassified_as_private() {
        let dir = std::env::temp_dir().join(format!("sshboss-public-only-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("public.pub");
        std::fs::write(&path, b"ssh-ed25519 public-only").unwrap();
        let mut store = crate::session_store::SessionStore::new();
        let mut site = crate::session_store::StoredSite::new("agent", sshboss_types::ProtocolScheme::Sftp, "example.test");
        site.private_key = Some(path.to_string_lossy().into_owned());
        store.upsert(site);
        let mut snapshot = normalized_sessions(&store).unwrap();
        for category in ["ssh_keys", "public_keys", "tls_material"] { snapshot.include_category(category); }
        let key = sshboss_crypto::SessionMasterKey::from_array([9; 32]);
        let staged = stage_external_session_files(&snapshot, None, &key).unwrap();
        let site = &staged.categories()["sessions"]["agent"];
        assert!(site["private_key"].is_null());
        let reference = site["extra_fields"]["sshboss_public_key_file"].as_str().unwrap();
        let id = reference.strip_prefix("vaultpub://").unwrap();
        assert_eq!(staged.categories()["public_keys"][id], "ssh-ed25519 public-only");
        assert!(staged.categories()["ssh_keys"].is_empty());
        assert!(select_sessions_for_backup(&staged, None, false).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn monitor_settings_validate_after_host_merge() {
        let mut snapshot = SecretSnapshot::from_categories(BTreeMap::new());
        assert!(encode_resolved_monitor(&snapshot).unwrap().is_none());
        let mut doc = sshboss_types::MonitorSettingsDocument::default();
        doc.hosts.insert("server".into(), sshboss_types::MonitorHostConfig::default());
        add_monitor(&mut snapshot, doc.clone()).unwrap();
        let bytes = encode_resolved_monitor(&snapshot).unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<sshboss_types::MonitorSettingsDocument>(&bytes).unwrap(), doc);
        snapshot.categories.get_mut("monitor").unwrap().get_mut("settings").unwrap()["interval_secs"] = json!(0.01);
        assert!(encode_resolved_monitor(&snapshot).is_err());
    }

    #[test]
    fn custom_commands_compare_items_and_preserve_merged_order() {
        let mut current = SecretSnapshot::from_categories(BTreeMap::new());
        let mut incoming = SecretSnapshot::from_categories(BTreeMap::new());
        add_custom_commands(&mut current, &json!([{"name":"One","command":"echo one"}])).unwrap();
        add_custom_commands(&mut incoming, &json!({"version":1,"commands":[{"name":"Two","command":"echo two"}]})).unwrap();
        let preview = compare(current.categories(), incoming.categories());
        let order = preview.categories.iter().find(|c| c.name == "custom_command_order").unwrap();
        assert_eq!(order.orders[0].current.as_deref(), Some(["One".to_string()].as_slice()));
        assert_eq!(order.orders[0].incoming.as_deref(), Some(["Two".to_string()].as_slice()));
        let mut choices = BTreeMap::from([
            ("custom_commands".into(), CategoryChoice::Merge { conflicts: BTreeMap::new() }),
            ("custom_command_order".into(), CategoryChoice::SetOrder { items: vec!["Two".into(), "One".into()] }),
        ]);
        let resolved = resolve_secret(&current, &incoming, &preview, &choices).unwrap();
        let value: Value = serde_json::from_slice(&encode_resolved_custom_commands(&resolved).unwrap().unwrap()).unwrap();
        assert_eq!(value["commands"][0]["name"], "Two");
        assert_eq!(value["commands"][1]["name"], "One");
        choices.insert("custom_command_order".into(), CategoryChoice::SetOrder { items: vec!["Two".into()] });
        assert!(resolve_secret(&current, &incoming, &preview, &choices).is_err());
        assert!(add_custom_commands(&mut SecretSnapshot::from_categories(BTreeMap::new()), &json!([{"name":"bad","command":"one\ntwo"}])).is_err());
    }

    #[test]
    fn bookmarks_converge_and_merged_order_is_explicit() {
        let legacy = json!([{"name":"A","local_dir":"/local","remote_dir":"/remote","session_name":"site"}]);
        let modern = json!({"local":[{"name":"A","path":"/local","session_name":"site"}],"remote":[{"name":"A","path":"/remote","session_name":"site"}]});
        let mut current = SecretSnapshot::from_categories(BTreeMap::new());
        let mut equivalent = SecretSnapshot::from_categories(BTreeMap::new());
        add_bookmarks(&mut current, &legacy).unwrap();
        add_bookmarks(&mut equivalent, &modern).unwrap();
        assert_eq!(current.categories(), equivalent.categories());
        let mut incoming = SecretSnapshot::from_categories(BTreeMap::new());
        add_bookmarks(&mut incoming, &json!({"local":[{"name":"B","path":"/two"}],"remote":[]})).unwrap();
        let preview = compare(current.categories(), incoming.categories());
        let choices = BTreeMap::from([
            ("bookmarks".into(), CategoryChoice::Merge { conflicts: BTreeMap::new() }),
            ("bookmark_order".into(), CategoryChoice::SetOrders { items: BTreeMap::from([("local".into(), vec!["B".into(), "A".into()]), ("remote".into(), vec!["A".into()]), ("both".into(), vec![])]) }),
        ]);
        let result = resolve_secret(&current, &incoming, &preview, &choices).unwrap();
        let encoded = encode_resolved_bookmarks(&result).unwrap().unwrap();
        let data: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(data["local"][0]["name"], "B");
        assert_eq!(data["local"][1]["name"], "A");
        assert_eq!(data["remote"][0]["name"], "A");
        let mut invalid = choices;
        invalid.insert("bookmark_order".into(), CategoryChoice::SetOrders { items: BTreeMap::from([("local".into(), vec!["B".into()]), ("remote".into(), vec!["A".into()]), ("both".into(), vec![])]) });
        assert!(resolve_secret(&current, &incoming, &preview, &invalid).is_err());
    }

    #[test]
    fn workspace_normalization_converges_and_preserves_tab_data() {
        let legacy = json!([{"name":"Dev","tabs":[{"session_name":"prod","local_dir":"/local","remote_dir":"/remote"}],"active_index":0}]);
        let modern = json!({"workspaces":{"Dev":{"tabs":[{"name":"prod","kind":"remote","site":"prod","local_dir":"/local","remote_dir":"/remote"}],"active":0,"updated":0}}});
        let mut left = SecretSnapshot::from_categories(BTreeMap::new());
        let mut right = SecretSnapshot::from_categories(BTreeMap::new());
        add_workspaces(&mut left, &legacy).unwrap();
        add_workspaces(&mut right, &modern).unwrap();
        assert_eq!(left.categories(), right.categories());
        let encoded = encode_resolved_workspaces(&left).unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&encoded).unwrap(), modern);
        let mut missing_metadata = SecretSnapshot::from_categories(BTreeMap::new());
        add_workspaces(&mut missing_metadata, &json!({"workspaces":{"Old":{"tabs":[]}}})).unwrap();
        assert_eq!(missing_metadata.categories()["workspaces"]["Old"]["active"], 0);
        assert_eq!(missing_metadata.categories()["workspaces"]["Old"]["updated"], 0);
        assert!(add_workspaces(&mut SecretSnapshot::from_categories(BTreeMap::new()), &json!({"workspaces":{"Bad": {"tabs":"wrong","active":0,"updated":0}}})).is_err());
    }

    #[test]
    fn resolved_preferences_require_exact_fields_and_valid_types() {
        let mut snapshot = SecretSnapshot::from_categories(BTreeMap::new());
        assert!(encode_resolved_preferences(&snapshot).unwrap().is_none());
        add_preferences(&mut snapshot, &sshboss_types::UserPreferences::default()).unwrap();
        let encoded = encode_resolved_preferences(&snapshot).unwrap().unwrap();
        let _: sshboss_types::UserPreferences = serde_json::from_slice(&encoded).unwrap();
        snapshot.categories.get_mut("preferences").unwrap().insert("unexpected".into(), json!(true));
        assert!(encode_resolved_preferences(&snapshot).is_err());
        snapshot.categories.get_mut("preferences").unwrap().remove("unexpected");
        snapshot.categories.get_mut("preferences").unwrap().insert("custom_install_scripts".into(), json!(false));
        assert!(encode_resolved_preferences(&snapshot).is_err());
        snapshot.categories.get_mut("preferences").unwrap().remove("custom_install_scripts");
        assert!(encode_resolved_preferences(&snapshot).is_err());
    }

    #[test]
    fn review_revision_binds_both_snapshots_and_vault_key() {
        let mut current = SecretSnapshot::from_categories(BTreeMap::new());
        let mut incoming = SecretSnapshot::from_categories(BTreeMap::new());
        current.include_category("sessions");
        incoming.include_category("sessions");
        let key = sshboss_crypto::SessionMasterKey::from_array([1; 32]);
        let other_key = sshboss_crypto::SessionMasterKey::from_array([2; 32]);
        let revision = review_revision(&current, &incoming, &key).unwrap();
        assert!(verify_review_revision(&current, &incoming, &key, &revision).is_ok());
        let choices = BTreeMap::from([("sessions".into(), CategoryChoice::Replace)]);
        assert!(resolve_reviewed(&current, &incoming, &key, &revision, &choices).is_ok());
        assert!(verify_review_revision(&current, &incoming, &other_key, &revision).is_err());
        current.include_category("ssh_keys");
        assert!(verify_review_revision(&current, &incoming, &key, &revision).is_err());
        assert!(resolve_reviewed(&current, &incoming, &key, &revision, &choices).is_err());
        let updated = review_revision(&current, &incoming, &key).unwrap();
        incoming.include_category("ssh_keys");
        assert!(verify_review_revision(&current, &incoming, &key, &updated).is_err());
        assert!(verify_review_revision(&current, &incoming, &key, "not a revision").is_err());
    }

    #[test]
    fn resolved_host_keys_preserve_empty_and_reject_injected_records() {
        let mut snapshot = SecretSnapshot::from_categories(BTreeMap::new());
        assert!(encode_resolved_host_keys(&snapshot).unwrap().is_none());
        snapshot.include_category("ssh_host_keys");
        assert!(encode_resolved_host_keys(&snapshot).unwrap().unwrap().is_empty());
        snapshot.insert_item("ssh_host_keys", "example.test@22 ssh-ed25519", json!("SHA256:abc")).unwrap();
        assert!(encode_resolved_host_keys(&snapshot).unwrap().unwrap().contains("example.test@22 ssh-ed25519 SHA256:abc"));
        snapshot.insert_item("ssh_host_keys", "evil@22 ssh-rsa", json!("key\nother@22 ssh-rsa key")).unwrap();
        assert!(encode_resolved_host_keys(&snapshot).is_err());
    }

    #[test]
    fn resolved_presets_follow_explicit_order() {
        let mut snapshot = SecretSnapshot::from_categories(BTreeMap::new());
        assert!(encode_resolved_transfer_presets(&snapshot).unwrap().is_none());
        add_transfer_presets(&mut snapshot, "[First]\n\n[Second]\n").unwrap();
        let order = snapshot.categories.get_mut("transfer_preset_order").unwrap();
        order.insert("order".into(), json!(["second", "first"]));
        let encoded = encode_resolved_transfer_presets(&snapshot).unwrap().unwrap();
        let parsed = crate::presets::TransferPresetStore::parse_ini(&encoded, "test").unwrap();
        assert_eq!(parsed.presets().iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), vec!["Second", "First"]);
        order_for_test(&mut snapshot, json!(["second"]));
        assert!(encode_resolved_transfer_presets(&snapshot).is_err());
    }

    fn order_for_test(snapshot: &mut SecretSnapshot, value: Value) {
        snapshot.categories.get_mut("transfer_preset_order").unwrap().insert("order".into(), value);
    }

    #[test]
    fn merging_presets_can_supply_a_complete_explicit_order() {
        let mut current = SecretSnapshot::from_categories(BTreeMap::new());
        let mut incoming = SecretSnapshot::from_categories(BTreeMap::new());
        add_transfer_presets(&mut current, "[First]\ntransfer=binary\n").unwrap();
        add_transfer_presets(&mut incoming, "[Second]\nspeed=2\n").unwrap();
        let preview = compare(current.categories(), incoming.categories());
        let mut choices = BTreeMap::from([
            ("transfer_presets".into(), CategoryChoice::Merge { conflicts: BTreeMap::new() }),
            ("transfer_preset_order".into(), CategoryChoice::SetOrder { items: vec!["first".into(), "second".into()] }),
        ]);
        let merged = resolve_secret(&current, &incoming, &preview, &choices).unwrap();
        assert_eq!(merged.categories()["transfer_preset_order"]["order"], json!(["first", "second"]));
        choices.insert("transfer_preset_order".into(), CategoryChoice::SetOrder { items: vec!["first".into()] });
        assert!(resolve_secret(&current, &incoming, &preview, &choices).is_err());
    }

    #[test]
    fn session_normalization_rejects_case_ambiguous_names() {
        use crate::session_store::{SessionStore, StoredSite};
        use sshboss_types::ProtocolScheme;
        let mut store = SessionStore::new();
        store.upsert(StoredSite::new("prod", ProtocolScheme::Sftp, "first"));
        store.upsert(StoredSite::new("PROD", ProtocolScheme::Sftp, "second"));
        assert!(normalized_sessions(&store).is_err());
    }

    #[test]
    fn preview_and_merge_require_individual_conflict_choices() {
        let old = snapshot(&[("sessions", &[("same", json!(1)), ("conflict", json!("old secret")), ("only old", json!(3))])]);
        let new = snapshot(&[("sessions", &[("same", json!(1)), ("conflict", json!("new secret")), ("new", json!(4))])]);
        let preview = compare(&old, &new);
        let debug = format!("{:?}", preview.categories);
        assert!(!debug.contains("old secret") && !debug.contains("new secret"));
        let choices = BTreeMap::from([("sessions".into(), CategoryChoice::Merge { conflicts: BTreeMap::new() })]);
        assert!(resolve(&old, &new, &preview, &choices).is_err());
        let choices = BTreeMap::from([("sessions".into(), CategoryChoice::Merge {
            conflicts: BTreeMap::from([("conflict".into(), ConflictChoice::UseImported)])
        })]);
        let resolved = resolve(&old, &new, &preview, &choices).unwrap();
        assert_eq!(resolved["sessions"]["conflict"], json!("new secret"));
        assert_eq!(resolved["sessions"]["only old"], json!(3));
        assert_eq!(resolved["sessions"]["new"], json!(4));
        let keep = BTreeMap::from([("sessions".into(), CategoryChoice::Merge {
            conflicts: BTreeMap::from([("conflict".into(), ConflictChoice::KeepExisting)])
        })]);
        let kept = resolve(&old, &new, &preview, &keep).unwrap();
        assert_eq!(kept["sessions"]["conflict"], json!("old secret"));
        let serialized = serde_json::to_string(&preview.categories).unwrap();
        assert!(!serialized.contains("old secret") && !serialized.contains("new secret"));
        assert!(serialized.contains("conflict"));
        let extra = BTreeMap::from([("sessions".into(), CategoryChoice::Merge {
            conflicts: BTreeMap::from([("conflict".into(), ConflictChoice::UseImported), ("same".into(), ConflictChoice::KeepExisting)])
        })]);
        assert!(resolve(&old, &new, &preview, &extra).is_err());
    }

    #[test]
    fn replace_removes_destination_only_items_skip_preserves_and_absent_is_untouched() {
        let old = snapshot(&[("sessions", &[("old", json!(1))]), ("settings", &[("theme", json!("dark"))]), ("keys", &[("key", json!(1))])]);
        let new = snapshot(&[("sessions", &[]), ("settings", &[("theme", json!("light"))])]);
        let preview = compare(&old, &new);
        assert!(!preview.categories.iter().find(|c| c.name == "keys").unwrap().included);
        let choices = BTreeMap::from([("sessions".into(), CategoryChoice::Replace), ("settings".into(), CategoryChoice::Skip)]);
        let resolved = resolve(&old, &new, &preview, &choices).unwrap();
        assert!(resolved["sessions"].is_empty());
        assert_eq!(resolved["settings"], old["settings"]);
        assert_eq!(resolved["keys"], old["keys"]);
    }

    #[test]
    fn stale_or_missing_decisions_fail_closed() {
        let old = snapshot(&[("sessions", &[("a", json!(1))])]);
        let new = snapshot(&[("sessions", &[("a", json!(2))])]);
        let preview = compare(&old, &new);
        assert!(resolve(&old, &new, &preview, &BTreeMap::new()).is_err());
        let changed = snapshot(&[("sessions", &[("a", json!(3))])]);
        let choices = BTreeMap::from([("sessions".into(), CategoryChoice::Replace)]);
        assert!(resolve(&changed, &new, &preview, &choices).is_err());
    }
}
