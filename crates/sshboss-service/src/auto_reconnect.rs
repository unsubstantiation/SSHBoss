//! Durable restore intentions contain only saved-site identity, never credentials.
use std::collections::BTreeMap;
use std::path::Path;
use sshboss_engine::session_store::StoredSite;
use serde::{Deserialize, Serialize};
use sshboss_platform::SecretVault;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub protocol: String,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub alt_host: String,
    #[serde(default, skip_serializing_if = "is_zero_port")]
    pub alt_port: u16,
    pub username: String,
}

fn is_zero_port(port: &u16) -> bool {
    *port == 0
}

impl Identity {
    pub fn of(site: &StoredSite) -> Self {
        let port = if site.port == 0 { site.protocol.default_port() } else { site.port };
        let alt_host = site
            .extra_fields
            .get("alt_hostname")
            .filter(|host| !host.is_empty())
            .cloned()
            .unwrap_or_default();
        let alt_port = if alt_host.is_empty() {
            0
        } else {
            crate::tabs::effective_site_alt_port(site)
        };
        Self {
            protocol: site.protocol.as_str().to_string(),
            host: site.host.clone(),
            port,
            alt_host,
            alt_port,
            username: site.username.clone(),
        }
    }
}

pub fn enabled(site: &StoredSite) -> bool {
    site.extra_fields.get("auto_reconnect").is_some_and(|value| value == "1")
}

pub fn interval(site: &StoredSite) -> u64 {
    site.extra_fields.get("auto_reconnect_seconds").and_then(|value| value.parse().ok())
        .filter(|seconds| (1..=3600).contains(seconds)).unwrap_or(30)
}

pub type Intentions = BTreeMap<String, Identity>;

pub fn load(root: &Path, vault: &dyn SecretVault) -> Result<Intentions, String> {
    match sshboss_engine::protected_file::read_store(root, "auto-reconnect", vault)? {
        Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("Cannot read auto-reconnect state: {e}")),
        None => Ok(Intentions::new()),
    }
}

pub fn save(root: &Path, vault: &dyn SecretVault, intentions: &Intentions) -> Result<(), String> {
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(intentions).map_err(|e| e.to_string())?);
    sshboss_engine::protected_file::write_store(root, "auto-reconnect", vault, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn container_backend_persists_reconnect_state_without_a_sidecar() {
        use sshboss_engine::container_credentials::{ContainerSessionVault, CredentialContainer};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.dat");
        let vault = CredentialContainer::acquire(&path).unwrap();
        vault.create("test password").unwrap();
        let unlocked = vault.unlock("test password").ok().unwrap();
        let bridge = ContainerSessionVault::new(dir.path(), unlocked).unwrap();
        assert!(load(dir.path(), &bridge).unwrap().is_empty());
        let mut site = StoredSite::new("saved", sshboss_types::ProtocolScheme::Sftp, "private.example");
        site.username = "alice".into();
        let mut expected = Intentions::new();
        expected.insert("saved".into(), Identity::of(&site));
        save(dir.path(), &bridge, &expected).unwrap();
        assert_eq!(load(dir.path(), &bridge).unwrap(), expected);
        assert!(!dir.path().join("auto-reconnect.json").exists());
        let disk = std::fs::read(&path).unwrap();
        assert!(!disk.windows(b"private.example".len()).any(|part| part == b"private.example"));
        let wrong_root = tempfile::tempdir().unwrap();
        assert!(load(wrong_root.path(), &bridge).is_err());
        bridge.lock().unwrap();
        assert!(load(dir.path(), &bridge).is_err());
        assert!(save(dir.path(), &bridge, &expected).is_err());
        assert!(!dir.path().join("auto-reconnect.json").exists());
        let unlocked = CredentialContainer::acquire(&path).unwrap().unlock("test password").ok().unwrap();
        let bridge = ContainerSessionVault::new(dir.path(), unlocked).unwrap();
        assert_eq!(load(dir.path(), &bridge).unwrap(), expected);
        // A corrupted record is not silently interpreted as an empty state.
        bridge.write_protected_file(&dir.path().join("auto-reconnect.json"), "auto-reconnect", b"not-json").unwrap();
        assert!(load(dir.path(), &bridge).is_err());
    }

    #[test]
    fn defaults_and_invalid_values_are_safe() {
        let mut site = StoredSite::new("site", sshboss_types::ProtocolScheme::Sftp, "host");
        assert!(!enabled(&site));
        assert_eq!(interval(&site), 30);
        site.extra_fields.insert("auto_reconnect_seconds".into(), "0".into());
        assert_eq!(interval(&site), 30);
        site.extra_fields.insert("auto_reconnect_seconds".into(), "12".into());
        site.extra_fields.insert("auto_reconnect".into(), "1".into());
        assert!(enabled(&site));
        assert_eq!(interval(&site), 12);
    }
}
