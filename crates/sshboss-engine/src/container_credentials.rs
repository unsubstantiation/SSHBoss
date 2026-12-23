//! Session records, key material and protected application state inside the
//! encrypted desktop container and portable backup adaptation.
use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use sshboss_crypto::SessionMasterKey;
use sshboss_platform::VaultMaterialImport;
use sshboss_platform::container_file::{ContainerFile, UnlockedContainer};
use rand::TryRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{backup_comparison::SecretSnapshot, session_store::SessionStore, vault_keys};

const MAX_KEYS: usize = 2000;
const MAX_KEY_BYTES: usize = 1024 * 1024;
const MAX_METADATA_BYTES: usize = 32 * 1024;
const MAX_TLS_BYTES: usize = 384 * 1024;
const MAX_PROTECTED_BYTES: usize = 8 * 1024 * 1024;
const PUBLIC_KEY_FIELDS: &[&str] = &["sshboss_public_key_file", "sshboss_tunnel_public_key_file"];
const TLS_FIELDS: &[&str] = &["ca_certificate_file", "tls_certificate_file", "certificate", "tls_certificate_key_file"];

/// A private key and its public metadata. The key bytes are base64 inside the
/// already encrypted container; they must never be saved as plaintext files.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRecord {
    id: String,
    private_b64: String,
    label: String,
    public_key: String,
}

impl Drop for KeyRecord {
    fn drop(&mut self) { self.private_b64.zeroize(); }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsRecord {
    id: String,
    data_b64: String,
}

impl Drop for TlsRecord {
    fn drop(&mut self) { self.data_b64.zeroize(); }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKeyRecord {
    id: String,
    public_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    session_key_b64: String,
    sessions_ini: String,
    keys: Vec<KeyRecord>,
    tls: Vec<TlsRecord>,
    public_keys: Vec<PublicKeyRecord>,
    protected: BTreeMap<String, String>,
}

impl Drop for Document {
    fn drop(&mut self) {
        self.session_key_b64.zeroize();
        self.sessions_ini.zeroize();
        for value in self.protected.values_mut() { value.zeroize(); }
    }
}

fn valid_s3_resume_domain(domain: &str) -> bool {
    domain.strip_prefix("s3-resume:").is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn valid_s3_cleanup_domain(domain: &str) -> bool {
    domain.strip_prefix("s3-cleanup:").is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn valid_sync_domain(domain: &str) -> bool {
    domain.strip_prefix("sync:").is_some_and(|hash| hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

const CLEANUP_CATEGORIES: &[(&str, &str)] = &[
    ("hostkeys", "ssh-host-keys"), ("workspaces", "workspaces"),
    ("bookmarks", "bookmarks"), ("commands", "custom-commands"),
    ("preferences", "preferences"), ("presets", "transfer-presets"),
    ("monitor", "monitor"), ("auto_reconnect", "auto-reconnect"),
];

impl Document {
    fn fresh() -> Result<Self, String> {
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::SysRng
            .try_fill_bytes(&mut *key)
            .map_err(|error| format!("Secure randomness unavailable: {error}"))?;
        Ok(Self { version: 1, session_key_b64: BASE64.encode(&*key), sessions_ini: String::new(), keys: Vec::new(), tls: Vec::new(), public_keys: Vec::new(), protected: BTreeMap::new() })
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        let document: Self = serde_json::from_slice(bytes).map_err(|e| format!("Invalid credential container: {e}"))?;
        document.validate()?;
        Ok(document)
    }

    fn encoded(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        self.validate()?;
        Ok(Zeroizing::new(serde_json::to_vec(self).map_err(|e| e.to_string())?))
    }

    fn cleanup_catalog(&self) -> Result<Vec<sshboss_platform::ContainerCleanupEntry>, String> {
        let sessions = SessionStore::parse_ini(&self.sessions_ini, Some(&self.session_key()?))?;
        let present = !sessions.sites().is_empty();
        let mut entries = vec![sshboss_platform::ContainerCleanupEntry {
            id: "sessions".into(), exists: present, bytes: if present { self.sessions_ini.len() } else { 0 },
        }];
        for (id, domain) in CLEANUP_CATEGORIES {
            let encoded = self.protected.get(*domain);
            let bytes = encoded.map(|value| BASE64.decode(value).map(|v| Zeroizing::new(v).len()).map_err(|_| "Invalid protected container data")).transpose()?.unwrap_or(0);
            entries.push(sshboss_platform::ContainerCleanupEntry { id: (*id).into(), exists: encoded.is_some(), bytes });
        }
        let sync = self.protected.iter().filter(|(domain, _)| valid_sync_domain(domain)).collect::<Vec<_>>();
        let mut bytes = 0usize;
        for (_, value) in &sync { bytes = bytes.saturating_add(Zeroizing::new(BASE64.decode(value).map_err(|_| "Invalid protected container data")?).len()); }
        entries.push(sshboss_platform::ContainerCleanupEntry { id: "sync_state".into(), exists: !sync.is_empty(), bytes });
        Ok(entries)
    }

    fn master_bytes(&self) -> Result<Zeroizing<[u8; 32]>, String> {
        let raw = Zeroizing::new(BASE64.decode(&self.session_key_b64).map_err(|_| "Invalid session key encoding")?);
        let mut key = Zeroizing::new([0u8; 32]);
        if raw.len() != key.len() { return Err("Invalid session key length".into()); }
        key.copy_from_slice(&raw);
        Ok(key)
    }

    fn session_key(&self) -> Result<SessionMasterKey, String> {
        let raw = self.master_bytes()?;
        Ok(SessionMasterKey::from_array(*raw))
    }

    fn validate(&self) -> Result<(), String> {
        if self.version != 1 { return Err("Unsupported credential container version".into()); }
        for (domain, encoded) in &self.protected {
            if !matches!(domain.as_str(), "workspaces" | "ssh-host-keys" | "auto-reconnect" | "preferences" | "bookmarks" | "transfer-presets" | "monitor" | "custom-commands") && !valid_sync_domain(domain) && !valid_s3_resume_domain(domain) && !valid_s3_cleanup_domain(domain) { return Err("Unknown protected container domain".into()); }
            if encoded.len() > (MAX_PROTECTED_BYTES + 2) / 3 * 4 { return Err("Protected container data is too large".into()); }
            let value = Zeroizing::new(BASE64.decode(encoded).map_err(|_| "Invalid protected container data")?);
            if value.len() > MAX_PROTECTED_BYTES { return Err("Protected container data is too large".into()); }
        }
        let key = self.session_key()?;
        let sessions = SessionStore::parse_ini(&self.sessions_ini, Some(&key))?;
        if sessions.sites().iter().any(|site| site.summary().has_unreadable_secret || site.setting_error.is_some()) {
            return Err("Credential container contains unreadable session data".into());
        }
        if self.keys.len() > MAX_KEYS { return Err("Too many container keys".into()); }
        let mut ids = BTreeSet::new();
        for record in &self.keys {
            if !vault_keys::valid_id(&record.id) || !ids.insert(record.id.to_ascii_lowercase()) {
                return Err("Invalid or duplicate container key ID".into());
            }
            if record.label.len() > 512 || record.public_key.len() > MAX_METADATA_BYTES {
                return Err("Container key metadata exceeds size limit".into());
            }
            // Reject oversized encoded values before decoding.
            if record.private_b64.len() > (MAX_KEY_BYTES + 2) / 3 * 4 {
                return Err("Container key exceeds size limit".into());
            }
            let private = Zeroizing::new(BASE64.decode(&record.private_b64).map_err(|_| "Invalid container key encoding")?);
            if private.is_empty() || private.len() > MAX_KEY_BYTES { return Err("Invalid container key size".into()); }
        }
        if self.tls.len() > MAX_KEYS || self.public_keys.len() > MAX_KEYS { return Err("Too many container materials".into()); }
        let mut tls_ids = BTreeSet::new();
        for record in &self.tls {
            if !vault_keys::valid_id(&record.id) || !tls_ids.insert(record.id.to_ascii_lowercase()) {
                return Err("Invalid or duplicate TLS ID".into());
            }
            if record.data_b64.len() > (MAX_TLS_BYTES + 2) / 3 * 4 { return Err("TLS material exceeds size limit".into()); }
            let data = Zeroizing::new(BASE64.decode(&record.data_b64).map_err(|_| "Invalid TLS encoding")?);
            if data.is_empty() || data.len() > MAX_TLS_BYTES { return Err("Invalid TLS material size".into()); }
        }
        let mut public_ids: BTreeSet<String> = self.keys.iter().filter(|key| !key.public_key.is_empty()).map(|key| key.id.to_ascii_lowercase()).collect();
        for record in &self.public_keys {
            if !vault_keys::valid_id(&record.id) || ids.contains(&record.id.to_ascii_lowercase()) || !public_ids.insert(record.id.to_ascii_lowercase()) {
                return Err("Invalid or duplicate public key ID".into());
            }
            if record.public_key.is_empty() || record.public_key.len() > MAX_METADATA_BYTES { return Err("Invalid public key size".into()); }
        }
        for site in sessions.sites() {
            if let Some(raw) = site.extra_fields.get("tunnel_prior_hops") {
                for path in crate::jump_keys::jump_keyfiles(raw)? {
                    if let Some(id) = path.strip_prefix("vaultkey://") {
                        if !vault_keys::valid_id(id) || !ids.contains(&id.to_ascii_lowercase()) {
                            return Err(format!("Session '{}' references a missing preceding-jump SSH key", site.name));
                        }
                    }
                }
            }
            for value in [site.private_key.as_deref(), site.tunnel.keyfile.as_deref()].into_iter().flatten() {
                if let Some(id) = value.strip_prefix("vaultkey://") {
                    if !vault_keys::valid_id(id) || !ids.contains(&id.to_ascii_lowercase()) {
                        return Err(format!("Session '{}' references a missing container SSH key", site.name));
                    }
                }
            }
            for field in PUBLIC_KEY_FIELDS {
                if let Some(id) = site.extra_fields.get(*field).and_then(|v| v.strip_prefix("vaultpub://")) {
                    if !vault_keys::valid_id(id) || !public_ids.contains(&id.to_ascii_lowercase()) {
                        return Err(format!("Session '{}' references a missing container public key", site.name));
                    }
                }
            }
            for field in TLS_FIELDS {
                if let Some(id) = site.extra_fields.get(*field).and_then(|v| v.strip_prefix("vaulttls://")) {
                    if !vault_keys::valid_id(id) || !tls_ids.contains(&id.to_ascii_lowercase()) {
                        return Err(format!("Session '{}' references missing container TLS material", site.name));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Unlocked credential session; dropping it zeroizes the container encryption
/// key and releases its process lock. No password is retained in this object.
struct UnlockedCredentialContainer {
    file: UnlockedContainer,
}

impl UnlockedCredentialContainer {
    fn read(&self) -> Result<Document, String> {
        let bytes = self.file.open().map_err(|e| e.to_string())?;
        Document::decode(&bytes)
    }

    fn write(&mut self, document: &Document) -> Result<(), String> {
        let bytes = document.encoded()?;
        self.file.save(&bytes).map_err(|e| e.to_string())
    }

    /// Atomically commit sessions, imported materials and protected settings.
    /// Any conflict or dangling reference aborts the whole update.
    fn save_transaction(&mut self, sessions: &SessionStore, materials: &[VaultMaterialImport<'_>], protected: &[sshboss_platform::VaultProtectedChange<'_>]) -> Result<(), String> {
        let mut document = self.read()?;
        let mut seen = BTreeSet::new();
        for change in protected {
            if !matches!(change.domain, "ssh-host-keys" | "auto-reconnect" | "transfer-presets") || !seen.insert(change.domain) || change.value.len() > MAX_PROTECTED_BYTES {
                return Err("Invalid protected transaction update".into());
            }
            let current = document.protected.get(change.domain).map(|value| BASE64.decode(value).map(Zeroizing::new)).transpose().map_err(|_| "Invalid protected container data")?;
            if current.as_ref().map(|v| v.as_slice()) != change.expected {
                return Err("Protected data changed during transaction; retry import".into());
            }
            if change.domain == "ssh-host-keys" {
                let text = std::str::from_utf8(change.value).map_err(|_| "Invalid SSH host-key data")?;
                crate::hostkeys::HostKeyCache::validate(text)?;
            } else if change.domain == "transfer-presets" {
                let text = std::str::from_utf8(change.value).map_err(|_| "Invalid transfer preset data")?;
                crate::presets::TransferPresetStore::parse_ini(text, "application container")?;
            } else {
                let value: serde_json::Value = serde_json::from_slice(change.value).map_err(|_| "Invalid reconnect data")?;
                if !value.is_object() { return Err("Invalid reconnect data".into()); }
            }
            if let Some(mut old) = document.protected.insert(change.domain.into(), BASE64.encode(change.value)) { old.zeroize(); }
        }
        for material in materials { document.add_material(material)?; }
        let updated = sessions.serialize_ini(Some(&document.session_key()?))?;
        document.sessions_ini.zeroize();
        document.sessions_ini = updated;
        self.write(&document)
    }
}

/// Normalize an encoded container document for comparison and export.
pub(crate) fn normalized_backup(bytes: &[u8]) -> Result<SecretSnapshot, String> {
    Document::decode(bytes)?.normalized_backup()
}

impl Document {
    /// The document's portable categories. Device-local operational state is
    /// not a settings store and is never part of the result.
    fn normalized_backup(&self) -> Result<SecretSnapshot, String> {
        let mut snapshot = crate::backup_comparison::normalized_session_ini(&self.sessions_ini, Some(&self.session_key()?))?;
        for category in ["ssh_keys", "public_keys", "tls_material"] { snapshot.include_category(category); }
        for record in &self.keys {
            snapshot.insert_material("ssh_keys", &record.id, serde_json::json!({
                "private_b64": record.private_b64, "label": record.label, "public_key": record.public_key,
            }))?;
        }
        for record in &self.public_keys {
            snapshot.insert_material("public_keys", &record.id, serde_json::Value::String(record.public_key.clone()))?;
        }
        for record in &self.tls {
            snapshot.insert_material("tls_material", &record.id, serde_json::Value::String(record.data_b64.clone()))?;
        }
        crate::backup_comparison::add_settings(&mut snapshot, |domain| {
            self.protected.get(domain).map(|value| BASE64.decode(value).map(Zeroizing::new)).transpose()
                .map_err(|_| "Invalid protected container data".into())
        })?;
        Ok(snapshot)
    }

    /// Add one imported record; an ID already in use is never overwritten.
    fn add_material(&mut self, material: &VaultMaterialImport<'_>) -> Result<(), String> {
        let (id, count, size, limit) = match material {
            VaultMaterialImport::Ssh { id, private, .. } => (*id, self.keys.len(), private.len(), MAX_KEY_BYTES),
            VaultMaterialImport::Tls { id, data } => (*id, self.tls.len(), data.len(), MAX_TLS_BYTES),
            VaultMaterialImport::PublicKey { id, public_key } => (*id, self.public_keys.len(), public_key.len(), MAX_METADATA_BYTES),
        };
        let taken = |existing: &str| existing.eq_ignore_ascii_case(id);
        let duplicate = if matches!(material, VaultMaterialImport::Tls { .. }) {
            self.tls.iter().any(|record| taken(&record.id))
        } else {
            self.keys.iter().any(|record| taken(&record.id)) || self.public_keys.iter().any(|record| taken(&record.id))
        };
        if !vault_keys::valid_id(id) || duplicate { return Err("Invalid or duplicate container material ID".into()); }
        if count >= MAX_KEYS { return Err("Too many container materials".into()); }
        if size == 0 || size > limit { return Err("Invalid container material size".into()); }
        let id = id.to_ascii_lowercase();
        match material {
            VaultMaterialImport::Ssh { private, label, public_key, .. } => self.keys.push(KeyRecord { id, private_b64: BASE64.encode(private), label: (*label).to_owned(), public_key: (*public_key).to_owned() }),
            VaultMaterialImport::Tls { data, .. } => self.tls.push(TlsRecord { id, data_b64: BASE64.encode(data) }),
            VaultMaterialImport::PublicKey { public_key, .. } => self.public_keys.push(PublicKeyRecord { id, public_key: (*public_key).to_owned() }),
        }
        Ok(())
    }

    /// Replace the portable contents with a fully resolved snapshot. The
    /// session key and device-local state are kept, apart from reconnect
    /// intentions for sessions that changed.
    fn apply_resolved(&mut self, resolved: &SecretSnapshot, baseline: &SecretSnapshot) -> Result<(), String> {
        let ini = crate::portable_session_validation::encode_resolved_sessions(resolved, baseline, &self.session_key()?)?;
        let mut settings = crate::backup_comparison::encode_resolved_settings(resolved)?;
        if let Some(encoded) = self.protected.get("auto-reconnect") {
            let bytes = Zeroizing::new(BASE64.decode(encoded).map_err(|_| "Invalid reconnect state encoding")?);
            if let Some(updated) = crate::backup_comparison::retain_unchanged_reconnects(&bytes, baseline, resolved)? {
                settings.push(("auto-reconnect", updated));
            }
        }
        let categories = resolved.categories();
        self.sessions_ini.zeroize();
        self.sessions_ini.push_str(&ini);
        self.keys.clear();
        for (id, value) in &categories["ssh_keys"] {
            let field = |name: &str| value.get(name).and_then(serde_json::Value::as_str).map(str::to_owned).ok_or("Invalid resolved SSH key");
            self.keys.push(KeyRecord { id: id.clone(), private_b64: field("private_b64")?, label: field("label")?, public_key: field("public_key")? });
        }
        self.public_keys.clear();
        for (id, value) in &categories["public_keys"] {
            self.public_keys.push(PublicKeyRecord { id: id.clone(), public_key: value.as_str().ok_or("Invalid resolved public key")?.to_owned() });
        }
        self.tls.clear();
        for (id, value) in &categories["tls_material"] {
            self.tls.push(TlsRecord { id: id.clone(), data_b64: value.as_str().ok_or("Invalid resolved TLS material")?.to_owned() });
        }
        for (domain, value) in settings {
            if let Some(mut old) = self.protected.insert(domain.into(), BASE64.encode(&*value)) { old.zeroize(); }
        }
        self.validate()
    }
}

/// Container-backed session, secret material and protected-domain storage.
/// Desktop services use this bridge for encrypted container-backed storage.
pub struct ContainerSessionVault {
    root: std::path::PathBuf,
    path: std::path::PathBuf,
    unlocked: std::sync::Mutex<Option<UnlockedCredentialContainer>>,
}

impl ContainerSessionVault {
    /// Prepare a locked backend at a specified location; it does not create or
    /// overwrite a container until explicitly unlocked or set up.
    pub fn new_locked(root: &std::path::Path, path: &std::path::Path) -> Result<Self, String> {
        // The config lock may currently be contended or its directory absent.
        // Resolve the root when it is actually used, so lock retry can succeed.
        let root = if root.is_absolute() { root.to_path_buf() } else { std::env::current_dir().map_err(|e| e.to_string())?.join(root) };
        let name = path.file_name().ok_or("Container requires a filename")?;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
        let path = std::fs::canonicalize(parent).map_err(|e| e.to_string())?.join(name);
        Ok(Self { root, path, unlocked: std::sync::Mutex::new(None) })
    }

    /// Drop the derived encryption key and release the file lock.
    pub fn lock(&self) -> Result<(), String> {
        let mut guard = self.unlocked.lock().map_err(|_| "Container session is unavailable")?;
        *guard = None;
        Ok(())
    }

    fn check_root(&self, root: &std::path::Path) -> Result<(), sshboss_platform::PlatformError> {
        let actual = std::fs::canonicalize(root)?;
        if actual != std::fs::canonicalize(&self.root)? {
            return Err(sshboss_platform::PlatformError::SecretVault("Container session belongs to a different configuration root".into()));
        }
        Ok(())
    }

    fn check_protected_path(&self, path: &std::path::Path, domain: &str) -> Result<(), sshboss_platform::PlatformError> {
        if valid_s3_cleanup_domain(domain) {
            let id = domain.strip_prefix("s3-cleanup:").expect("validated domain");
            if path.file_name().and_then(|name| name.to_str()) != Some(format!("upload-{id}.lock").as_str()) {
                return Err(Self::error("S3 cleanup lock name does not match its domain"));
            }
            let dir = path.parent().ok_or_else(|| Self::error("Invalid S3 cleanup path"))?;
            if dir.file_name() != Some(std::ffi::OsStr::new("s3-conditional-cleanup")) {
                return Err(Self::error("Invalid S3 cleanup directory"));
            }
            return self.check_root(dir.parent().ok_or_else(|| Self::error("Invalid S3 cleanup root"))?);
        }
        if valid_s3_resume_domain(domain) {
            let hash = domain.strip_prefix("s3-resume:").expect("validated domain");
            if path.file_name().and_then(|name| name.to_str()) != Some(format!("s3-resume-{hash}.record").as_str()) {
                return Err(Self::error("S3 checkpoint name does not match its domain"));
            }
            return self.check_root(path.parent().ok_or_else(|| Self::error("Invalid S3 checkpoint root"))?);
        }
        if valid_sync_domain(domain) {
            let hash = domain.strip_prefix("sync:").expect("validated domain");
            if path.file_name().and_then(|name| name.to_str()) != Some(format!("{hash}.state").as_str()) {
                return Err(Self::error("Synchronization state name does not match its domain"));
            }
            let sync_dir = path.parent().ok_or_else(|| Self::error("Invalid synchronization state path"))?;
            if sync_dir.file_name() != Some(std::ffi::OsStr::new("sync")) {
                return Err(Self::error("Invalid synchronization state directory"));
            }
            return self.check_root(sync_dir.parent().ok_or_else(|| Self::error("Invalid synchronization state root"))?);
        }
        let expected = crate::protected_file::store_file(domain).ok_or_else(|| Self::error("Unsupported container protected-file domain"))?;
        if path.file_name() != Some(std::ffi::OsStr::new(expected)) {
            return Err(Self::error("Protected-file name does not match its domain"));
        }
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
        self.check_root(parent)
    }

    fn error(message: impl ToString) -> sshboss_platform::PlatformError {
        sshboss_platform::PlatformError::SecretVault(message.to_string())
    }
}

impl sshboss_platform::SecretVault for ContainerSessionVault {
    fn supports_session_material_transactions(&self) -> bool { true }

    fn write_session_ini_with_materials(&self, config_dir: &std::path::Path, text: &str, materials: &[VaultMaterialImport<'_>], protected: &[sshboss_platform::VaultProtectedChange<'_>]) -> Result<bool, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let mut guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_mut().ok_or_else(|| Self::error("Vault is locked"))?;
        let document = session.read().map_err(Self::error)?;
        let sessions = SessionStore::parse_ini(text, Some(&document.session_key().map_err(Self::error)?)).map_err(Self::error)?;
        session.save_transaction(&sessions, materials, protected).map_err(Self::error)?;
        Ok(true)
    }

    fn load_master_key(&self, config_dir: &std::path::Path) -> Result<Option<Zeroizing<[u8; 32]>>, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_ref().ok_or_else(|| Self::error("Vault is locked"))?;
        let document = session.read().map_err(Self::error)?;
        Ok(Some(document.master_bytes().map_err(Self::error)?))
    }

    fn load_or_create_master_key(&self, config_dir: &std::path::Path) -> Result<Zeroizing<[u8; 32]>, sshboss_platform::PlatformError> {
        self.load_master_key(config_dir)?.ok_or_else(|| Self::error("Vault is locked"))
    }

    fn seal_session_store(&self, plaintext: &[u8]) -> Result<Vec<u8>, sshboss_platform::PlatformError> {
        let master = self.load_or_create_master_key(&self.root)?;
        sshboss_platform::password_vault::seal_blob_with_master_key(plaintext, &master)
    }

    fn open_session_store(&self, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, sshboss_platform::PlatformError> {
        let master = self.load_or_create_master_key(&self.root)?;
        sshboss_platform::password_vault::open_blob_with_master_key(encrypted, &master)
    }

    fn list_vault_ssh_keys(&self, config_dir: &std::path::Path) -> Result<Option<Vec<sshboss_platform::VaultSshKeyInfo>>, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_ref().ok_or_else(|| Self::error("Vault is locked"))?;
        let document = session.read().map_err(Self::error)?;
        Ok(Some(document.keys.iter().map(|key| sshboss_platform::VaultSshKeyInfo {
            id: key.id.clone(),
            label: if key.label.is_empty() { format!("SSH key {}", &key.id[..8]) } else { key.label.clone() },
        }).collect()))
    }

    fn list_vault_public_keys(&self, config_dir: &std::path::Path) -> Result<Option<Vec<String>>, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_ref().ok_or_else(|| Self::error("Vault is locked"))?;
        let document = session.read().map_err(Self::error)?;
        Ok(Some(document.public_keys.iter().map(|record| record.id.clone()).collect()))
    }

    fn import_vault_ssh_key(&self, config_dir: &std::path::Path, id: &str, private: &[u8], label: &str, public: &str) -> Result<Option<sshboss_platform::VaultSshKeyImport>, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        if !vault_keys::valid_id(id) || private.is_empty() || private.len() > MAX_KEY_BYTES || label.len() > 512 || public.len() > MAX_METADATA_BYTES {
            return Err(Self::error("Invalid SSH key or metadata"));
        }
        let mut guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_mut().ok_or_else(|| Self::error("Vault is locked"))?;
        let mut document = session.read().map_err(Self::error)?;
        for record in &mut document.keys {
            let existing = Zeroizing::new(BASE64.decode(&record.private_b64).map_err(Self::error)?);
            let equal = existing.len() == private.len() && existing.iter().zip(private).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0;
            if equal {
                let mut changed = false;
                if record.label.is_empty() && !label.is_empty() { record.label = label.to_owned(); changed = true; }
                if record.public_key.is_empty() && !public.is_empty() { record.public_key = public.to_owned(); changed = true; }
                let existing_id = record.id.clone();
                let existing_label = if record.label.is_empty() { format!("SSH key {}", &existing_id[..8]) } else { record.label.clone() };
                if changed { session.write(&document).map_err(Self::error)?; }
                return Ok(Some(sshboss_platform::VaultSshKeyImport { id: existing_id, label: existing_label, deduplicated: true }));
            }
        }
        if document.keys.len() >= MAX_KEYS || document.keys.iter().any(|record| record.id.eq_ignore_ascii_case(id)) || document.public_keys.iter().any(|record| record.id.eq_ignore_ascii_case(id)) {
            return Err(Self::error("Duplicate SSH key ID or too many keys"));
        }
        let label = if label.is_empty() { format!("SSH key {}", &id[..8]) } else { label.to_owned() };
        document.keys.push(KeyRecord { id: id.to_ascii_lowercase(), private_b64: BASE64.encode(private), label: label.clone(), public_key: public.to_owned() });
        session.write(&document).map_err(Self::error)?;
        Ok(Some(sshboss_platform::VaultSshKeyImport { id: id.to_ascii_lowercase(), label, deduplicated: false }))
    }

    fn delete_vault_ssh_key(&self, config_dir: &std::path::Path, id: &str) -> Result<Option<bool>, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        if !vault_keys::valid_id(id) { return Err(Self::error("Invalid SSH key ID")); }
        let mut guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_mut().ok_or_else(|| Self::error("Vault is locked"))?;
        let mut document = session.read().map_err(Self::error)?;
        let Some(index) = document.keys.iter().position(|key| key.id.eq_ignore_ascii_case(id)) else { return Ok(Some(false)); };
        document.keys.remove(index);
        // Validation refuses deletion if any saved private or public reference
        // would become dangling, before publishing the modified container.
        session.write(&document).map_err(Self::error)?;
        Ok(Some(true))
    }

    fn read_vault_material(&self, config_dir: &std::path::Path, kind: sshboss_platform::VaultMaterialKind, id: &str) -> Result<sshboss_platform::VaultMaterialRead, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        if !vault_keys::valid_id(id) { return Err(Self::error("Invalid vault material ID")); }
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_ref().ok_or_else(|| Self::error("Vault is locked"))?;
        let document = session.read().map_err(Self::error)?;
        let result = match kind {
            sshboss_platform::VaultMaterialKind::SshPrivate => document.keys.iter()
                .find(|key| key.id.eq_ignore_ascii_case(id))
                .map(|key| BASE64.decode(&key.private_b64).map_err(Self::error)).transpose()?,
            sshboss_platform::VaultMaterialKind::Tls => document.tls.iter()
                .find(|blob| blob.id.eq_ignore_ascii_case(id))
                .map(|blob| BASE64.decode(&blob.data_b64).map_err(Self::error)).transpose()?,
            sshboss_platform::VaultMaterialKind::SshPublic => document.keys.iter()
                .find(|key| key.id.eq_ignore_ascii_case(id) && !key.public_key.is_empty())
                .map(|key| key.public_key.as_bytes().to_vec())
                .or_else(|| document.public_keys.iter().find(|key| key.id.eq_ignore_ascii_case(id)).map(|key| key.public_key.as_bytes().to_vec())),
        };
        Ok(match result {
            Some(bytes) => sshboss_platform::VaultMaterialRead::Plaintext(Zeroizing::new(bytes)),
            None => sshboss_platform::VaultMaterialRead::Missing,
        })
    }

    fn read_protected_file(&self, path: &std::path::Path, domain: &str) -> Result<sshboss_platform::ProtectedFileRead, sshboss_platform::PlatformError> {
        self.check_protected_path(path, domain)?;
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_ref().ok_or_else(|| Self::error("Vault is locked"))?;
        let document = session.read().map_err(Self::error)?;
        match document.protected.get(domain) {
            Some(value) => Ok(sshboss_platform::ProtectedFileRead::Plaintext(Zeroizing::new(BASE64.decode(value).map_err(Self::error)?))),
            None => Ok(sshboss_platform::ProtectedFileRead::Missing),
        }
    }

    fn write_protected_file(&self, path: &std::path::Path, domain: &str, value: &[u8]) -> Result<bool, sshboss_platform::PlatformError> {
        self.check_protected_path(path, domain)?;
        if value.len() > MAX_PROTECTED_BYTES { return Err(Self::error("Protected container data is too large")); }
        let mut guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_mut().ok_or_else(|| Self::error("Vault is locked"))?;
        let mut document = session.read().map_err(Self::error)?;
        if let Some(mut previous) = document.protected.insert(domain.to_string(), BASE64.encode(value)) { previous.zeroize(); }
        session.write(&document).map_err(Self::error)?;
        Ok(true)
    }

    fn remove_protected_file(&self, path: &std::path::Path, domain: &str) -> Result<bool, sshboss_platform::PlatformError> {
        self.check_protected_path(path, domain)?;
        let mut guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_mut().ok_or_else(|| Self::error("Vault is locked"))?;
        let mut document = session.read().map_err(Self::error)?;
        if let Some(mut value) = document.protected.remove(domain) {
            value.zeroize();
            session.write(&document).map_err(Self::error)?;
        }
        Ok(true)
    }

    fn list_protected_domains(&self, root: &std::path::Path, prefix: &str) -> Result<Option<Vec<String>>, sshboss_platform::PlatformError> {
        self.check_root(root)?;
        if prefix != "s3-cleanup:" { return Err(Self::error("Unsupported protected domain listing")); }
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_ref().ok_or_else(|| Self::error("Vault is locked"))?;
        let document = session.read().map_err(Self::error)?;
        Ok(Some(document.protected.keys().filter(|key| valid_s3_cleanup_domain(key)).cloned().collect()))
    }

    fn container_cleanup_catalog(&self, root: &std::path::Path) -> Result<Option<Vec<sshboss_platform::ContainerCleanupEntry>>, sshboss_platform::PlatformError> {
        self.check_root(root)?;
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let document = guard.as_ref().ok_or_else(|| Self::error("Vault is locked"))?.read().map_err(Self::error)?;
        Ok(Some(document.cleanup_catalog().map_err(Self::error)?))
    }

    fn container_cleanup(&self, root: &std::path::Path, ids: &[String]) -> Result<Option<Vec<sshboss_platform::ContainerCleanupEntry>>, sshboss_platform::PlatformError> {
        self.check_root(root)?;
        let mut guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_mut().ok_or_else(|| Self::error("Vault is locked"))?;
        let mut document = session.read().map_err(Self::error)?;
        let catalog = document.cleanup_catalog().map_err(Self::error)?;
        // Validate the entire selection before changing anything.
        for id in ids {
            if !catalog.iter().any(|entry| entry.id == *id) { return Err(Self::error(format!("Unsupported container cleanup target '{id}'"))); }
        }
        let mut removed = Vec::new();
        for id in ids {
            let item = catalog.iter().find(|entry| entry.id == *id).expect("validated cleanup id");
            if removed.iter().any(|entry: &sshboss_platform::ContainerCleanupEntry| entry.id == *id) { continue; }
            removed.push(sshboss_platform::ContainerCleanupEntry { id: item.id.clone(), exists: item.exists, bytes: item.bytes });
            if id == "sessions" { document.sessions_ini.zeroize(); }
            else if id == "sync_state" {
                let domains: Vec<_> = document.protected.keys().filter(|key| valid_sync_domain(key)).cloned().collect();
                for domain in domains { if let Some(mut value) = document.protected.remove(&domain) { value.zeroize(); } }
            } else if let Some((_, domain)) = CLEANUP_CATEGORIES.iter().find(|(name, _)| *name == id.as_str()) {
                if let Some(mut value) = document.protected.remove(*domain) { value.zeroize(); }
            }
        }
        if removed.iter().any(|entry| entry.exists) { session.write(&document).map_err(Self::error)?; }
        Ok(Some(removed))
    }

    fn export_container_snapshot(&self, root: &std::path::Path) -> Result<Option<Zeroizing<Vec<u8>>>, sshboss_platform::PlatformError> {
        self.check_root(root)?;
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let document = guard.as_ref().ok_or_else(|| Self::error("Vault is locked"))?.read().map_err(Self::error)?;
        Ok(Some(document.encoded().map_err(Self::error)?))
    }

    fn publish_portable_restore(&self, root: &std::path::Path, incoming: &[u8], revision: &str, choices: &[u8]) -> Result<bool, sshboss_platform::PlatformError> {
        self.check_root(root)?;
        if choices.len() > 1024 * 1024 { return Err(Self::error("Backup choices are too large")); }
        let incoming = crate::portable_backup_document::decode(incoming).map_err(Self::error)?;
        let choices: BTreeMap<String, crate::backup_comparison::CategoryChoice> = serde_json::from_slice(choices).map_err(|_| Self::error("Invalid backup choices"))?;
        let mut guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_mut().ok_or_else(|| Self::error("Vault is locked"))?;
        let mut document = session.read().map_err(Self::error)?;
        let master = document.session_key().map_err(Self::error)?;
        let baseline = document.normalized_backup().map_err(Self::error)?;
        let resolved = crate::backup_comparison::resolve_reviewed(&baseline, &incoming, &master, revision, &choices).map_err(Self::error)?;
        document.apply_resolved(&resolved, &baseline).map_err(Self::error)?;
        if let Err(error) = session.write(&document) {
            // A failed durability barrier can follow publication. Drop the
            // derived key and force the caller to unlock and inspect the
            // actual container before attempting any further operations.
            *guard = None;
            return Err(Self::error(format!("{error}. The vault was locked; unlock and inspect it before retrying")));
        }
        Ok(true)
    }

    fn validate_container_export_destination(&self, path: &std::path::Path) -> Result<(), sshboss_platform::PlatformError> {
        // Compare canonical existing paths: the live container and its stable
        // lock always exist while unlocked, including through parent symlinks.
        if let Ok(target) = std::fs::canonicalize(path) {
            let mut lock = self.path.as_os_str().to_os_string(); lock.push(".lock");
            for protected in [&self.path, std::path::Path::new(&lock)] {
                if std::fs::canonicalize(protected).is_ok_and(|existing| existing == target) {
                    return Err(Self::error("Backup destination would overwrite the live vault or its lock"));
                }
            }
        }
        Ok(())
    }

    fn read_session_ini(&self, config_dir: &std::path::Path) -> Result<sshboss_platform::SessionIniRead, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_ref().ok_or_else(|| Self::error("Vault is locked"))?;
        let document = session.read().map_err(Self::error)?;
        Ok(sshboss_platform::SessionIniRead::Plaintext(Zeroizing::new(document.sessions_ini.clone())))
    }

    fn write_session_ini(&self, config_dir: &std::path::Path, text: &str) -> Result<bool, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let mut guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_mut().ok_or_else(|| Self::error("Vault is locked"))?;
        let mut document = session.read().map_err(Self::error)?;
        document.sessions_ini.zeroize();
        document.sessions_ini.push_str(text);
        session.write(&document).map_err(Self::error)?;
        Ok(true)
    }
}

impl sshboss_platform::ServiceSecretVault for ContainerSessionVault {
    fn inspect_container_stages(&self, config_dir: &std::path::Path) -> Result<Vec<sshboss_platform::container_file::ContainerStageCandidate>, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_ref().ok_or_else(|| Self::error("Unlock the vault before inspecting recovery stages"))?;
        session.file.inspect_recovery_stages()
    }

    fn remove_container_duplicate_stage(&self, config_dir: &std::path::Path, name: &str) -> Result<(), sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_ref().ok_or_else(|| Self::error("Unlock the vault before removing a duplicate stage"))?;
        session.file.remove_verified_duplicate_stage(std::ffi::OsStr::new(name))
    }

    fn status(&self, config_dir: &std::path::Path) -> Result<&'static str, sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        if guard.is_some() { return Ok("unlocked"); }
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.file_type().is_file() => Ok("locked"),
            Ok(_) => Err(Self::error("Container path is not an ordinary file")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok("setup_required"),
            Err(e) => Err(e.into()),
        }
    }

    fn unlock_or_setup(&self, config_dir: &std::path::Path, password: &str) -> Result<(), sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let mut guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        if let Some(session) = guard.as_ref() {
            session.file.verify_password(password)?;
            session.read().map_err(Self::error)?;
            return Ok(());
        }
        // Acquire the stable lock before deciding whether setup is required.
        let file = ContainerFile::try_acquire(&self.path)?;
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.file_type().is_file() => {},
            Ok(_) => return Err(Self::error("Container path is not an ordinary file")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let document = Document::fresh().and_then(|document| document.encoded()).map_err(Self::error)?;
                file.create(password, &document)?;
            }
            Err(e) => return Err(e.into()),
        }
        let (file, plaintext) = file.unlock(password)?;
        Document::decode(&plaintext).map_err(Self::error)?;
        *guard = Some(UnlockedCredentialContainer { file });
        Ok(())
    }

    fn change_password(&self, config_dir: &std::path::Path, current: &str, new: &str) -> Result<(), sshboss_platform::PlatformError> {
        self.check_root(config_dir)?;
        let mut guard = self.unlocked.lock().map_err(|_| Self::error("Container session is unavailable"))?;
        let session = guard.as_mut().ok_or_else(|| Self::error("Vault is locked"))?;
        // Validate the authenticated document before publishing it unchanged.
        session.read().map_err(Self::error)?;
        match session.file.change_password(current, new) {
            Ok(()) => Ok(()),
            Err((error, uncertain)) => {
                if uncertain {
                    *guard = None;
                    Err(Self::error(format!("Password change could not be confirmed: {error}. The vault is locked; unlock and inspect it using the new or previous password.")))
                } else { Err(error) }
            }
        }
    }

    fn lock(&self) -> Result<(), sshboss_platform::PlatformError> {
        ContainerSessionVault::lock(self).map_err(Self::error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_store::StoredSite;
    use sshboss_platform::{SecretVault, ServiceSecretVault, VaultMaterialKind, VaultMaterialRead};
    use sshboss_types::ProtocolScheme;

    /// Unlock `vault.dat` in `dir`, setting it up when absent.
    fn open(dir: &std::path::Path, password: &str) -> Result<ContainerSessionVault, String> {
        let vault = ContainerSessionVault::new_locked(dir, &dir.join("vault.dat"))?;
        vault.unlock_or_setup(dir, password).map_err(|error| error.to_string())?;
        Ok(vault)
    }

    fn material(vault: &ContainerSessionVault, kind: VaultMaterialKind, id: &str) -> Option<Vec<u8>> {
        match vault.read_vault_material(&vault.root, kind, id).unwrap() {
            VaultMaterialRead::Plaintext(bytes) => Some(bytes.to_vec()),
            VaultMaterialRead::Missing => None,
            VaultMaterialRead::Unhandled => panic!("the container handles every material"),
        }
    }

    #[test]
    fn portable_publication_rechecks_revision_and_clears_replaced_reconnects() {
        use crate::backup_comparison::{CategoryChoice, review_revision};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.dat");
        let bridge = open(dir.path(), "test password").unwrap();
        let mut existing = SessionStore::new();
        existing.upsert(StoredSite::new("saved", ProtocolScheme::Sftp, "old.test"));
        existing.save_to_dir(dir.path(), &bridge).unwrap();
        let reconnect_path = dir.path().join("auto-reconnect.json");
        bridge.write_protected_file(&reconnect_path, "auto-reconnect", br#"{"saved":{},"unrelated":{}}"#).unwrap();
        let current = bridge.export_container_snapshot(dir.path()).unwrap().unwrap();
        let baseline = normalized_backup(&current).unwrap();
        let mut imported = SessionStore::new();
        imported.upsert(StoredSite::new("saved", ProtocolScheme::Sftp, "new.test"));
        let incoming = crate::backup_comparison::normalized_sessions(&imported).unwrap();
        let key = SessionMasterKey::from_array(*bridge.load_master_key(dir.path()).unwrap().unwrap());
        let revision = review_revision(&baseline, &incoming, &key).unwrap();
        let payload = crate::portable_backup_document::encode(&incoming).unwrap();
        let choices = serde_json::to_vec(&BTreeMap::from([("sessions", CategoryChoice::Replace)])).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(bridge.publish_portable_restore(dir.path(), &payload, "invalid", &choices).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(bridge.publish_portable_restore(dir.path(), &payload, &revision, &choices).unwrap());
        assert_eq!(SessionStore::load_from_dir(dir.path(), &bridge).unwrap().find("saved").unwrap().host, "new.test");
        match bridge.read_protected_file(&reconnect_path, "auto-reconnect").unwrap() {
            sshboss_platform::ProtectedFileRead::Plaintext(bytes) => {
                let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert!(value.get("saved").is_none());
                assert!(value.get("unrelated").is_some());
            }
            _ => panic!("missing reconnect state"),
        }
        assert!(bridge.publish_portable_restore(dir.path(), &payload, &revision, &choices).is_err());
    }

    #[test]
    fn resolved_snapshot_replaces_contents_and_preserves_device_state_and_key() {
        let mut document = Document::fresh().unwrap();
        document.protected.insert("auto-reconnect".into(), BASE64.encode(b"{}"));
        let key = document.session_key_b64.clone();
        let baseline = document.normalized_backup().unwrap();
        let mut sessions = SessionStore::new();
        let mut site = StoredSite::new("remote", ProtocolScheme::Sftp, "example.test");
        site.password = Some("private password".into());
        sessions.upsert(site);
        let mut resolved = crate::backup_comparison::normalized_sessions(&sessions).unwrap();
        for name in ["ssh_keys", "public_keys", "tls_material"] { resolved.include_category(name); }
        document.apply_resolved(&resolved, &baseline).unwrap();
        assert!(!document.sessions_ini.contains("private password"));
        assert_eq!(document.session_key_b64, key);
        assert!(document.protected.contains_key("auto-reconnect"));
        let restored = SessionStore::parse_ini(&document.sessions_ini, Some(&document.session_key().unwrap())).unwrap();
        assert_eq!(restored.find("remote").unwrap().password.as_deref(), Some("private password"));
        resolved.include_category("unsupported_category");
        assert!(document.apply_resolved(&resolved, &baseline).is_err());
    }

    #[test]
    fn protected_transaction_checks_snapshot_before_publishing() {
        use sshboss_platform::VaultProtectedChange;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.dat");
        let bridge = open(dir.path(), "test password").unwrap();
        let host_path = dir.path().join("sshhostkeys");
        let old = b"host@22 ssh-ed25519 SHA256:old\n";
        let newer = b"host@22 ssh-ed25519 SHA256:new\n";
        bridge.write_protected_file(&host_path, "ssh-host-keys", old).unwrap();
        bridge.write_protected_file(&host_path, "ssh-host-keys", newer).unwrap();
        let before = std::fs::read(&path).unwrap();
        let mut sessions = SessionStore::new();
        sessions.upsert(StoredSite::new("saved", ProtocolScheme::Sftp, "host"));
        let stale = [VaultProtectedChange { domain: "ssh-host-keys", expected: Some(old), value: old }];
        assert!(sessions.save_with_materials_and_protected(dir.path(), &bridge, &[], &stale).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(SessionStore::load_from_dir(dir.path(), &bridge).unwrap().find("saved").is_none());
        let good = [VaultProtectedChange { domain: "ssh-host-keys", expected: Some(newer), value: old }];
        sessions.save_with_materials_and_protected(dir.path(), &bridge, &[], &good).unwrap();
        assert!(SessionStore::load_from_dir(dir.path(), &bridge).unwrap().find("saved").is_some());
        match bridge.read_protected_file(&host_path, "ssh-host-keys").unwrap() {
            sshboss_platform::ProtectedFileRead::Plaintext(value) => assert_eq!(value.as_slice(), old),
            _ => panic!("missing hostkeys"),
        }
    }

    #[test]
    fn service_transaction_publishes_materials_and_sessions_together() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.dat");
        let bridge = open(dir.path(), "test password").unwrap();
        let vault: &dyn SecretVault = &bridge;
        let key_id = "11111111111111111111111111111111";
        let tls_id = "22222222222222222222222222222222";
        let mut sessions = SessionStore::new();
        let mut site = StoredSite::new("saved", ProtocolScheme::Sftp, "example.test");
        site.private_key = Some(format!("vaultkey://{key_id}"));
        site.extra_fields.insert("tls_certificate_key_file".into(), format!("vaulttls://{tls_id}"));
        sessions.upsert(site);
        let materials = [
            VaultMaterialImport::Ssh { id: key_id, private: b"private", label: "test", public_key: "public" },
            VaultMaterialImport::Tls { id: tls_id, data: b"tls private" },
        ];
        let before = std::fs::read(&path).unwrap();
        assert!(sessions.save_with_materials(dir.path(), vault, &materials[..1]).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        sessions.save_with_materials(dir.path(), vault, &materials).unwrap();
        assert_eq!(SessionStore::load_from_dir(dir.path(), vault).unwrap().find("saved").unwrap().private_key.as_deref(), Some(format!("vaultkey://{key_id}").as_str()));
        assert_eq!(material(&bridge, VaultMaterialKind::SshPrivate, key_id).unwrap(), b"private");
        assert_eq!(material(&bridge, VaultMaterialKind::Tls, tls_id).unwrap(), b"tls private");
        let committed = std::fs::read(&path).unwrap();
        assert!(sessions.save_with_materials(dir.path(), vault, &materials).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), committed);
        bridge.lock().unwrap();
        assert!(sessions.save_with_materials(dir.path(), vault, &[]).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), committed);
        assert!(!dir.path().join("sessions.ini").exists());
        assert!(!dir.path().join("keys").exists());
    }

    #[test]
    fn lifecycle_setup_lock_unlock_and_wrong_password_preserve_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.dat");
        let bridge = ContainerSessionVault::new_locked(dir.path(), &path).unwrap();
        assert_eq!(bridge.status(dir.path()).unwrap(), "setup_required");
        bridge.unlock_or_setup(dir.path(), "test password").unwrap();
        assert_eq!(bridge.status(dir.path()).unwrap(), "unlocked");
        let before = std::fs::read(&path).unwrap();
        assert!(bridge.unlock_or_setup(dir.path(), "wrong password").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        bridge.lock().unwrap();
        assert_eq!(bridge.status(dir.path()).unwrap(), "locked");
        assert!(bridge.unlock_or_setup(dir.path(), "wrong password").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        bridge.unlock_or_setup(dir.path(), "test password").unwrap();
        assert_eq!(bridge.status(dir.path()).unwrap(), "unlocked");
        let other = tempfile::tempdir().unwrap();
        assert!(bridge.status(other.path()).is_err());
    }

    #[test]
    fn vault_ssh_key_hooks_deduplicate_and_guard_references() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.dat");
        let bridge = open(dir.path(), "test password").unwrap();
        let backend: &dyn SecretVault = &bridge;
        let id = "11111111111111111111111111111111";
        let alternate = "22222222222222222222222222222222";
        let created = backend.import_vault_ssh_key(dir.path(), id, b"private-material", "first", "public").unwrap().unwrap();
        assert_eq!(created.id, id);
        assert!(!created.deduplicated);
        let duplicate = backend.import_vault_ssh_key(dir.path(), alternate, b"private-material", "second", "public").unwrap().unwrap();
        assert_eq!(duplicate.id, id);
        assert!(duplicate.deduplicated);
        assert_eq!(duplicate.label, "first");
        assert_eq!(backend.list_vault_ssh_keys(dir.path()).unwrap().unwrap().len(), 1);
        let mut sessions = SessionStore::new();
        let mut site = StoredSite::new("saved", ProtocolScheme::Sftp, "example.test");
        site.private_key = Some(format!("vaultkey://{id}"));
        sessions.upsert(site);
        sessions.save_to_dir(dir.path(), backend).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(backend.delete_vault_ssh_key(dir.path(), id).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        SessionStore::new().save_to_dir(dir.path(), backend).unwrap();
        assert_eq!(backend.delete_vault_ssh_key(dir.path(), id).unwrap(), Some(true));
        assert_eq!(backend.delete_vault_ssh_key(dir.path(), id).unwrap(), Some(false));
        assert!(!dir.path().join("keys").exists());
        let wrong = tempfile::tempdir().unwrap();
        assert!(backend.list_vault_ssh_keys(wrong.path()).is_err());
        bridge.lock().unwrap();
        assert!(backend.list_vault_ssh_keys(dir.path()).is_err());
    }

    #[test]
    fn atomic_import_covers_tls_and_public_only_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.dat");
        let bridge = open(dir.path(), "test password").unwrap();
        let tls_id = "11111111111111111111111111111111";
        let pub_id = "22222222222222222222222222222222";
        let mut sessions = SessionStore::new();
        let mut site = StoredSite::new("secure", ProtocolScheme::Sftp, "example.test");
        site.extra_fields.insert("tls_certificate_key_file".into(), format!("vaulttls://{tls_id}"));
        site.extra_fields.insert("sshboss_public_key_file".into(), format!("vaultpub://{pub_id}"));
        sessions.upsert(site);
        let before = std::fs::read(&path).unwrap();
        assert!(sessions.save_to_dir(dir.path(), &bridge).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        sessions.save_with_materials(dir.path(), &bridge, &[
            VaultMaterialImport::Tls { id: tls_id, data: b"private TLS material" },
            VaultMaterialImport::PublicKey { id: pub_id, public_key: "ssh-ed25519 public" },
        ]).unwrap();
        assert_eq!(material(&bridge, VaultMaterialKind::Tls, tls_id).unwrap(), b"private TLS material");
        assert_eq!(material(&bridge, VaultMaterialKind::SshPublic, pub_id).unwrap(), b"ssh-ed25519 public");
        assert_eq!(bridge.list_vault_public_keys(dir.path()).unwrap().unwrap(), [pub_id]);
        let committed = std::fs::read(&path).unwrap();
        assert!(!committed.windows(b"private TLS material".len()).any(|part| part == b"private TLS material"));
    }

    #[test]
    fn protected_workspace_and_hostkeys_live_inside_container() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.dat");
        let bridge = open(dir.path(), "test password").unwrap();
        let workspace = dir.path().join("workspaces.json");
        let hostkeys = dir.path().join("sshhostkeys");
        assert!(crate::protected_file::read(&workspace, "workspaces", &bridge).unwrap().is_none());
        crate::protected_file::write(&workspace, "workspaces", &bridge, b"private workspace").unwrap();
        let mut cache = crate::hostkeys::HostKeyCache::new();
        cache.upsert("example.test", 22, "ssh-ed25519", "SHA256:test").unwrap();
        cache.save(dir.path(), &bridge).unwrap();
        assert_eq!(crate::hostkeys::HostKeyCache::load(dir.path(), &bridge).unwrap().lookup("example.test", 22, "ssh-ed25519"), Some("SHA256:test"));
        assert!(!workspace.exists() && !hostkeys.exists());
        assert!(crate::protected_file::read(&workspace, "ssh-host-keys", &bridge).is_err());
        assert!(crate::protected_file::write(&dir.path().join("other"), "workspaces", &bridge, b"x").is_err());
        let blob = bridge.seal_session_store(b"protected blob").unwrap();
        assert_eq!(bridge.open_session_store(&blob).unwrap().as_slice(), b"protected blob");
        let disk = std::fs::read(&path).unwrap();
        assert!(!disk.windows(b"private workspace".len()).any(|w| w == b"private workspace"));
        bridge.lock().unwrap();
        assert!(crate::protected_file::read(&workspace, "workspaces", &bridge).is_err());
        assert!(bridge.open_session_store(&blob).is_err());
        let bridge = open(dir.path(), "test password").unwrap();
        assert_eq!(crate::protected_file::read(&workspace, "workspaces", &bridge).unwrap().unwrap().as_slice(), b"private workspace");
        assert_eq!(bridge.open_session_store(&blob).unwrap().as_slice(), b"protected blob");
    }

    #[test]
    fn existing_session_store_api_uses_the_container() {
        let dir = tempfile::tempdir().unwrap();
        let bridge = open(dir.path(), "test password").unwrap();
        let mut sessions = SessionStore::load_from_dir(dir.path(), &bridge).unwrap();
        let mut site = StoredSite::new("sample", ProtocolScheme::Sftp, "example.test");
        site.password = Some("secret".into());
        sessions.upsert(site);
        sessions.save_to_dir(dir.path(), &bridge).unwrap();
        let id = "33333333333333333333333333333333";
        let key = VaultMaterialImport::Ssh { id, private: b"private", label: "key", public_key: "public" };
        sessions.save_with_materials(dir.path(), &bridge, &[key]).unwrap();
        assert_eq!(material(&bridge, VaultMaterialKind::SshPrivate, id).unwrap(), b"private");
        assert_eq!(material(&bridge, VaultMaterialKind::SshPublic, id).unwrap(), b"public");
        assert_eq!(SessionStore::load_from_dir(dir.path(), &bridge).unwrap().find("sample").unwrap().password.as_deref(), Some("secret"));
        assert!(!dir.path().join("sessions.ini").exists());
        assert!(!dir.path().join("sessions.key").exists());
        let other = tempfile::tempdir().unwrap();
        assert!(SessionStore::load_from_dir(other.path(), &bridge).is_err());
        bridge.lock().unwrap();
        assert!(bridge.read_vault_material(dir.path(), VaultMaterialKind::SshPrivate, id).is_err());
        assert!(SessionStore::load_from_dir(dir.path(), &bridge).is_err());
        assert!(sessions.save_to_dir(dir.path(), &bridge).is_err());
        assert!(!dir.path().join("sessions.ini").exists());
        let reopened = open(dir.path(), "test password").unwrap();
        assert_eq!(SessionStore::load_from_dir(dir.path(), &reopened).unwrap().find("sample").unwrap().password.as_deref(), Some("secret"));
    }

    #[test]
    fn unlocked_session_holds_the_lock_until_locked() {
        let dir = tempfile::tempdir().unwrap();
        let bridge = open(dir.path(), "test password").unwrap();
        assert!(open(dir.path(), "test password").is_err());
        let id = "0123456789abcdef0123456789abcdef";
        assert!(bridge.import_vault_ssh_key(dir.path(), id, b"private", "key", "public").unwrap().is_some());
        bridge.lock().unwrap();
        assert!(open(dir.path(), "wrong password").is_err());
        let reopened = open(dir.path(), "test password").unwrap();
        assert_eq!(reopened.list_vault_ssh_keys(dir.path()).unwrap().unwrap().len(), 1);
    }

    #[test]
    fn material_imports_are_fail_closed() {
        let mut document = Document::fresh().unwrap();
        let id = "0123456789abcdef0123456789abcdef";
        let upper = id.to_ascii_uppercase();
        document.add_material(&VaultMaterialImport::Ssh { id, private: b"private", label: "", public_key: "" }).unwrap();
        for refused in [
            VaultMaterialImport::Ssh { id: &upper, private: b"different", label: "", public_key: "" },
            VaultMaterialImport::PublicKey { id: &upper, public_key: "public" },
            VaultMaterialImport::Tls { id: "not-an-id", data: b"tls" },
            VaultMaterialImport::Tls { id, data: b"" },
            VaultMaterialImport::Tls { id, data: &[0; MAX_TLS_BYTES + 1] },
        ] {
            assert!(document.add_material(&refused).is_err());
        }
        assert_eq!((document.keys.len(), document.public_keys.len(), document.tls.len()), (1, 0, 0));
        // TLS material has its own ID namespace.
        document.add_material(&VaultMaterialImport::Tls { id, data: b"tls" }).unwrap();
        assert_eq!(document.tls.len(), 1);
    }

    #[test]
    fn unreadable_session_secrets_are_rejected() {
        let mut document = Document::fresh().unwrap();
        let mut sessions = SessionStore::new();
        let mut site = StoredSite::new("sample", ProtocolScheme::Sftp, "example.test");
        site.password = Some("secret".into());
        sessions.upsert(site);
        document.sessions_ini = sessions.serialize_ini(Some(&document.session_key().unwrap())).unwrap();
        let other = Document::fresh().unwrap();
        document.session_key_b64 = other.session_key_b64.clone();
        assert!(document.validate().is_err());
    }

    #[test]
    fn sessions_and_ssh_keys_round_trip_in_one_encrypted_file() {
        let dir = tempfile::tempdir().unwrap();
        let bridge = open(dir.path(), "test password").unwrap();
        let mut sessions = SessionStore::new();
        let mut site = StoredSite::new("sample", ProtocolScheme::Sftp, "example.test");
        site.password = Some("secret-password".into());
        sessions.upsert(site);
        let id = "0123456789abcdef0123456789abcdef";
        let key = VaultMaterialImport::Ssh { id, private: b"private-key-material", label: "test", public_key: "public" };
        sessions.save_with_materials(dir.path(), &bridge, &[key]).unwrap();
        let disk = std::fs::read(dir.path().join("vault.dat")).unwrap();
        assert!(!disk.windows(b"secret-password".len()).any(|part| part == b"secret-password"));
        assert!(!disk.windows(b"private-key-material".len()).any(|part| part == b"private-key-material"));
        drop(bridge);
        let reopened = open(dir.path(), "test password").unwrap();
        assert_eq!(SessionStore::load_from_dir(dir.path(), &reopened).unwrap().find("sample").unwrap().password.as_deref(), Some("secret-password"));
        assert_eq!(material(&reopened, VaultMaterialKind::SshPrivate, id).unwrap(), b"private-key-material");
    }

    /// The sidecar lock is released the moment its guard drops, so the next
    /// acquire never waits. One Debian run found an unlock/lock sequence's
    /// last re-acquire blocked with no holder anywhere in the tree (audit
    /// 49700ea, L6); this measures instead of guessing. Every thread runs
    /// that sequence once and then cycles the guard two thousand
    /// times, each vault in its own directory, and a release that needed a
    /// second attempt is reported with the attempts and the delay it took.
    #[test]
    fn container_lock_release_never_lags_across_many_parallel_cycles() {
        const THREADS: usize = 8;
        const CYCLES: usize = 2_000;
        let lagging = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let lagging = &lagging;
                scope.spawn(move || {
                    let dir = tempfile::tempdir().unwrap();
                    let path = dir.path().join(format!("vault-{thread}.dat"));
                    let held = ContainerFile::try_acquire(&path).unwrap();
                    held.create("test password", b"contents").unwrap();
                    assert!(ContainerFile::try_acquire(&path).is_err(), "a held lock excludes a second acquire");
                    drop(held);
                    assert!(ContainerFile::try_acquire(&path).unwrap().unlock("wrong password").is_err());
                    // The sequence the Debian run failed on: acquire, right
                    // after a wrong-password unlock dropped its own guard.
                    drop(ContainerFile::try_acquire(&path).unwrap().unlock("test password").ok().unwrap());
                    let acquire = || {
                        let started = std::time::Instant::now();
                        let mut attempts = 1usize;
                        let held = loop {
                            match ContainerFile::try_acquire(&path) {
                                Ok(held) => break held,
                                Err(_error) if attempts < 500 => {
                                    attempts += 1;
                                    std::thread::sleep(std::time::Duration::from_millis(2));
                                }
                                Err(error) => panic!("the lock was still held after {attempts} attempts: {error}"),
                            }
                        };
                        (held, attempts, started.elapsed())
                    };
                    for _ in 0..CYCLES {
                        let (held, attempts, delay) = acquire();
                        drop(held);
                        if attempts > 1 {
                            lagging.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            eprintln!("thread {thread}: the lock was released only after {attempts} attempts ({delay:?})");
                        }
                    }
                });
            }
        });
        let lagging = lagging.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(lagging, 0, "{lagging} of {} releases lagged behind their guard's drop", THREADS * CYCLES + 2 * THREADS);
    }
}
