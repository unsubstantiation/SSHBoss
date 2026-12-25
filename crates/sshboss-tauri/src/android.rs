//! Android bridge contracts and Rust-backed host adapters.
//!
//! All domain policy, SAF segment resolution, share staging/quotas/TTL sweeps,
//! durable pending share/link state, outgoing export batch management, external
//! URI validation, biometric credential persistence, keystore envelope framing,
//! and foreground notification formatting live in `sshboss_platform::android::host`.
//! `MobileBridge` wires those pure-Rust stores onto the thin Android OS shim
//! commands exposed by `SSHBossAndroidPlugin.kt`.

/// Vault biometric unlock, shared by Android (Keystore) and the desktop hosts
/// (Windows Hello + DPAPI, fprintd + AES-GCM). The WebView never receives the
/// recovered password; the bridge returns it only to the host, which feeds it
/// to the ordinary vault gate.
pub trait BiometricBridge: Send + Sync {
    fn status(&self) -> Result<serde_json::Value, sshboss_platform::PlatformError>;
    fn enroll(&self, password: &str) -> Result<(), sshboss_platform::PlatformError>;
    fn unlock(&self) -> Result<zeroize::Zeroizing<String>, sshboss_platform::PlatformError>;
    fn disable(&self) -> Result<(), sshboss_platform::PlatformError>;

    /// Desktop hosts supply their Tauri window here. The defaults deliberately
    /// call the original methods so Android retains its Keystore prompt path.
    fn status_with_context(
        &self,
        _context: &sshboss_platform::android::host::BiometricPromptContext,
    ) -> Result<serde_json::Value, sshboss_platform::PlatformError> {
        self.status()
    }

    fn enroll_with_context(
        &self,
        password: &str,
        _context: &sshboss_platform::android::host::BiometricPromptContext,
    ) -> Result<(), sshboss_platform::PlatformError> {
        self.enroll(password)
    }

    fn unlock_with_context(
        &self,
        _context: &sshboss_platform::android::host::BiometricPromptContext,
    ) -> Result<zeroize::Zeroizing<String>, sshboss_platform::PlatformError> {
        self.unlock()
    }
}

#[cfg(target_os = "android")]
mod imp {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, OnceLock};

    use sshboss_platform::android::host::{
        validate_external_uri, BiometricCredentialStore, IncomingIntentStore, OutgoingExportStore,
    };
    use sshboss_platform::android::{
        ClipboardBridge, ExternalUriBridge, ForegroundServiceBridge, KeystoreBridge, SafBridge,
        ShareBridge,
    };
    use sshboss_platform::PlatformError;
    use sshboss_types::{FileEntry, LocalRootEntry};

    pub struct SharedHostStores {
        pub incoming: IncomingIntentStore,
        pub outgoing: OutgoingExportStore,
        pub biometric: BiometricCredentialStore,
    }

    #[derive(Default)]
    pub struct AndroidState {
        saf: Mutex<Option<Arc<dyn SafBridge>>>,
        share: Mutex<Option<Arc<dyn ShareBridge>>>,
        external_uri: Mutex<Option<Arc<dyn ExternalUriBridge>>>,
        fg: Mutex<Option<Arc<dyn ForegroundServiceBridge>>>,
        keystore: Mutex<Option<Arc<dyn KeystoreBridge>>>,
        clipboard: Mutex<Option<Arc<dyn ClipboardBridge>>>,
        biometric: Mutex<Option<Arc<dyn super::BiometricBridge>>>,
        intent_drainer: Mutex<Option<Arc<dyn Fn() -> Result<(), PlatformError> + Send + Sync>>>,
        stores: OnceLock<Arc<SharedHostStores>>,
    }

    impl AndroidState {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn init_stores(
            &self,
            data_dir: &std::path::Path,
            cache_dir: &std::path::Path,
            no_backup_dir: &std::path::Path,
        ) -> Arc<SharedHostStores> {
            self.stores
                .get_or_init(|| {
                    Arc::new(SharedHostStores {
                        incoming: IncomingIntentStore::new(data_dir, cache_dir),
                        outgoing: OutgoingExportStore::new(cache_dir, data_dir),
                        biometric: BiometricCredentialStore::new(no_backup_dir),
                    })
                })
                .clone()
        }
        pub fn set_saf(&self, bridge: Arc<dyn SafBridge>) {
            *self.saf.lock().unwrap() = Some(bridge);
        }
        pub fn saf_bridge_available(&self) -> bool {
            self.saf.lock().unwrap().is_some()
        }
        pub fn set_share(&self, bridge: Arc<dyn ShareBridge>) {
            *self.share.lock().unwrap() = Some(bridge);
        }
        pub fn share_bridge_available(&self) -> bool {
            self.share.lock().unwrap().is_some()
        }
        pub fn set_intent_drainer(
            &self,
            drainer: Arc<dyn Fn() -> Result<(), PlatformError> + Send + Sync>,
        ) {
            *self.intent_drainer.lock().unwrap() = Some(drainer);
        }
        pub fn drain_pending_intents(&self) -> Result<(), PlatformError> {
            let drainer = self.intent_drainer.lock().unwrap().clone();
            match drainer {
                Some(run) => run(),
                None => Ok(()),
            }
        }
        pub fn set_external_uri(&self, bridge: Arc<dyn ExternalUriBridge>) {
            *self.external_uri.lock().unwrap() = Some(bridge);
        }
        pub fn open_external_uri(&self, uri: &str) -> Result<(), PlatformError> {
            validate_external_uri(uri)?;
            match self.external_uri.lock().unwrap().as_deref() {
                Some(bridge) => bridge.open_external_uri(uri),
                None => Err(PlatformError::Unsupported(
                    "Android external URI bridge is not available".to_string(),
                )),
            }
        }
        pub fn set_foreground_service(&self, bridge: Arc<dyn ForegroundServiceBridge>) {
            *self.fg.lock().unwrap() = Some(bridge);
        }
        pub fn foreground_service_available(&self) -> bool {
            self.fg.lock().unwrap().is_some()
        }
        pub fn set_keystore(&self, bridge: Arc<dyn KeystoreBridge>) {
            *self.keystore.lock().unwrap() = Some(bridge);
        }
        pub fn keystore_bridge(&self) -> Option<Arc<dyn KeystoreBridge>> {
            self.keystore.lock().unwrap().clone()
        }
        pub fn set_biometric(&self, bridge: Arc<dyn super::BiometricBridge>) {
            *self.biometric.lock().unwrap() = Some(bridge);
        }
        pub fn biometric_bridge_available(&self) -> bool {
            self.biometric.lock().unwrap().is_some()
        }
        pub fn biometric_bridge(&self) -> Option<Arc<dyn super::BiometricBridge>> {
            self.biometric.lock().unwrap().clone()
        }
        pub fn set_clipboard(&self, bridge: Arc<dyn ClipboardBridge>) {
            *self.clipboard.lock().unwrap() = Some(bridge);
        }
        pub fn read_clipboard_text(&self) -> Result<String, PlatformError> {
            match self.clipboard.lock().unwrap().as_deref() {
                Some(bridge) => bridge.read_text(),
                None => Err(PlatformError::Unsupported(
                    "Android clipboard bridge is not available".to_string(),
                )),
            }
        }
        pub fn write_clipboard_text(&self, text: &str) -> Result<(), PlatformError> {
            match self.clipboard.lock().unwrap().as_deref() {
                Some(bridge) => bridge.write_text(text),
                None => Err(PlatformError::Unsupported(
                    "Android clipboard bridge is not available".to_string(),
                )),
            }
        }
        /// The registered SAF bridge, for the local filesystem to use.
        pub fn saf_bridge(&self) -> Option<Arc<dyn SafBridge>> {
            self.saf.lock().unwrap().clone()
        }
        /// Opens the folder picker; `Ok(None)` when the user cancelled or the
        /// shell has no bridge.
        pub fn pick_saf_tree(&self) -> Result<Option<String>, PlatformError> {
            let guard = self.saf.lock().unwrap();
            match guard.as_deref() {
                Some(bridge) => bridge.request_tree(),
                None => Ok(None),
            }
        }
        pub fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
            let guard = self.saf.lock().unwrap();
            if let Some(bridge) = guard.as_deref() {
                bridge.granted_trees()
            } else {
                Ok(Vec::new())
            }
        }
        pub fn list_tree(&self, tree_uri: &str) -> Result<Vec<FileEntry>, PlatformError> {
            let guard = self.saf.lock().unwrap();
            if let Some(bridge) = guard.as_deref() {
                bridge.list_tree(tree_uri)
            } else {
                Err(PlatformError::UnsupportedUri(tree_uri.to_string()))
            }
        }
        pub fn stage_share_uris(&self, uris: &[String]) -> Result<Vec<PathBuf>, PlatformError> {
            if let Some(bridge) = self.share.lock().unwrap().as_deref() {
                return bridge.stage_uris(uris);
            }
            if uris.is_empty() {
                return Err(PlatformError::SecretVault("No files shared".to_string()));
            }
            Err(PlatformError::UnsupportedUri(
                "Android share integration is not available".to_string(),
            ))
        }
        /// Session URLs received as ACTION_VIEW intents, staged in Rust once
        /// drained from the Android activity; the page takes one for review and
        /// that take acknowledges it.
        pub fn staged_link_uris(&self) -> Result<Vec<String>, PlatformError> {
            let _ = self.drain_pending_intents();
            match self.share.lock().unwrap().as_deref() {
                Some(bridge) => bridge.staged_link_uris(),
                None => Ok(Vec::new()),
            }
        }
        pub fn acknowledge_link_uris(&self, uris: &[String]) -> Result<(), PlatformError> {
            match self.share.lock().unwrap().as_deref() {
                Some(bridge) => bridge.acknowledge_link_uris(uris),
                None if uris.is_empty() => Ok(()),
                None => Err(PlatformError::UnsupportedUri(
                    "Android share integration is not available".to_string(),
                )),
            }
        }
        /// Share files received by ACTION_SEND/ACTION_SEND_MULTIPLE, staged in
        /// Rust when the activity starts or receives a new intent.
        pub fn staged_share_paths(&self) -> Result<Vec<PathBuf>, PlatformError> {
            let _ = self.drain_pending_intents();
            match self.share.lock().unwrap().as_deref() {
                Some(bridge) => bridge.staged_share_paths(),
                None => Ok(Vec::new()),
            }
        }
        pub fn acknowledge_share_paths(&self, paths: &[PathBuf]) -> Result<(), PlatformError> {
            match self.share.lock().unwrap().as_deref() {
                Some(bridge) => bridge.acknowledge_share_paths(paths),
                None if paths.is_empty() => Ok(()),
                None => Err(PlatformError::Unsupported(
                    "Android share integration is not available".into(),
                )),
            }
        }
        pub fn export_bridge(&self) -> Result<Arc<dyn ShareBridge>, PlatformError> {
            self.share.lock().unwrap().clone().ok_or_else(|| {
                PlatformError::Unsupported("Android share integration is not available".to_string())
            })
        }
        pub fn foreground_start(&self, title: &str, ongoing: usize) -> Result<(), PlatformError> {
            if let Some(bridge) = self.fg.lock().unwrap().as_deref() {
                bridge.start(title, ongoing)
            } else {
                Err(PlatformError::UnsupportedUri(
                    "Android foreground service is not available".to_string(),
                ))
            }
        }
        pub fn foreground_update(&self, done: u64, total: u64) -> Result<(), PlatformError> {
            if let Some(bridge) = self.fg.lock().unwrap().as_deref() {
                bridge.update_progress(done, total)
            } else {
                Err(PlatformError::UnsupportedUri(
                    "Android foreground service is not available".to_string(),
                ))
            }
        }
        pub fn foreground_stop(&self) -> Result<(), PlatformError> {
            if let Some(bridge) = self.fg.lock().unwrap().as_deref() {
                bridge.stop()
            } else {
                Err(PlatformError::UnsupportedUri(
                    "Android foreground service is not available".to_string(),
                ))
            }
        }
        pub fn is_foreground_running(&self) -> bool {
            self.fg
                .lock()
                .unwrap()
                .as_deref()
                .map(|b| b.is_running())
                .unwrap_or(false)
        }
    }

    impl SafBridge for AndroidState {
        fn request_tree(&self) -> Result<Option<String>, PlatformError> {
            match self.saf_bridge() {
                Some(b) => b.request_tree(),
                None => Ok(None),
            }
        }
        fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
            match self.saf_bridge() {
                Some(b) => b.granted_trees(),
                None => Ok(Vec::new()),
            }
        }
        fn list_tree(&self, tree_uri: &str) -> Result<Vec<FileEntry>, PlatformError> {
            self.saf_bridge()
                .ok_or_else(|| PlatformError::UnsupportedUri(tree_uri.to_string()))?
                .list_tree(tree_uri)
        }
        fn stat_uri(&self, uri: &str) -> Result<FileEntry, PlatformError> {
            self.saf_bridge()
                .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))?
                .stat_uri(uri)
        }
        fn read_uri_bytes(&self, uri: &str) -> Result<Vec<u8>, PlatformError> {
            self.saf_bridge()
                .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))?
                .read_uri_bytes(uri)
        }
        fn write_uri_bytes(
            &self,
            parent_uri: &str,
            name: &str,
            data: &[u8],
        ) -> Result<String, PlatformError> {
            self.saf_bridge()
                .ok_or_else(|| PlatformError::UnsupportedUri(parent_uri.to_string()))?
                .write_uri_bytes(parent_uri, name, data)
        }
        fn mkdir_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
            self.saf_bridge()
                .ok_or_else(|| PlatformError::UnsupportedUri(parent_uri.to_string()))?
                .mkdir_uri(parent_uri, name)
        }
        fn delete_uri(&self, uri: &str) -> Result<(), PlatformError> {
            self.saf_bridge()
                .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))?
                .delete_uri(uri)
        }
        fn rename_uri(&self, uri: &str, new_name: &str) -> Result<String, PlatformError> {
            self.saf_bridge()
                .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))?
                .rename_uri(uri, new_name)
        }
        fn read_uri_chunk(
            &self,
            uri: &str,
            offset: u64,
            length: usize,
        ) -> Result<Vec<u8>, PlatformError> {
            self.saf_bridge()
                .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))?
                .read_uri_chunk(uri, offset, length)
        }
        fn append_uri_chunk(&self, uri: &str, data: &[u8]) -> Result<(), PlatformError> {
            self.saf_bridge()
                .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))?
                .append_uri_chunk(uri, data)
        }
    }

    impl KeystoreBridge for AndroidState {
        fn wrap_key(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
            self.keystore_bridge()
                .ok_or_else(|| {
                    PlatformError::SecretVault(
                        "Android Keystore bridge is not available".to_string(),
                    )
                })?
                .wrap_key(plaintext)
        }
        fn unwrap_key(&self, wrapped: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, PlatformError> {
            self.keystore_bridge()
                .ok_or_else(|| {
                    PlatformError::SecretVault(
                        "Android Keystore bridge is not available".to_string(),
                    )
                })?
                .unwrap_key(wrapped)
        }
    }

    static SHARED_ANDROID_STATE: OnceLock<Arc<AndroidState>> = OnceLock::new();

    impl AndroidState {
        /// Returns the process-wide `AndroidState` so Activity recreation updates
        /// live plugin handles in place without invalidating `CommanderService`.
        pub fn shared() -> Arc<Self> {
            SHARED_ANDROID_STATE
                .get_or_init(|| Arc::new(Self::new()))
                .clone()
        }
    }
}

#[cfg(not(target_os = "android"))]
mod imp {
    use std::path::PathBuf;

    use sshboss_platform::android::host::validate_external_uri;
    use sshboss_platform::PlatformError;
    use sshboss_types::{FileEntry, LocalRootEntry};

    /// Desktop hosts have no SAF, share, or foreground-service bridges, but
    /// they do register a biometric bridge (Windows Hello, fprintd), so the
    /// state holds that one slot.
    #[derive(Default)]
    pub struct AndroidState {
        biometric: std::sync::Mutex<Option<std::sync::Arc<dyn super::BiometricBridge>>>,
    }

    impl AndroidState {
        pub fn new() -> Self {
            Self::default()
        }
        /// Desktops have no Storage Access Framework; there is no bridge.
        pub fn saf_bridge(
            &self,
        ) -> Option<std::sync::Arc<dyn sshboss_platform::android::SafBridge>> {
            None
        }
        pub fn keystore_bridge(
            &self,
        ) -> Option<std::sync::Arc<dyn sshboss_platform::android::KeystoreBridge>> {
            None
        }
        /// Nothing to pick on a desktop, and that is not an error.
        pub fn pick_saf_tree(&self) -> Result<Option<String>, PlatformError> {
            Ok(None)
        }
        pub fn set_saf(&self, _bridge: std::sync::Arc<dyn sshboss_platform::android::SafBridge>) {}
        pub fn saf_bridge_available(&self) -> bool {
            false
        }
        pub fn share_bridge_available(&self) -> bool {
            false
        }
        pub fn foreground_service_available(&self) -> bool {
            false
        }
        pub fn set_biometric(&self, bridge: std::sync::Arc<dyn super::BiometricBridge>) {
            *self.biometric.lock().unwrap() = Some(bridge);
        }
        pub fn biometric_bridge_available(&self) -> bool {
            self.biometric.lock().unwrap().is_some()
        }
        pub fn biometric_bridge(&self) -> Option<std::sync::Arc<dyn super::BiometricBridge>> {
            self.biometric.lock().unwrap().clone()
        }
        pub fn drain_pending_intents(&self) -> Result<(), PlatformError> {
            Ok(())
        }
        pub fn open_external_uri(&self, uri: &str) -> Result<(), PlatformError> {
            validate_external_uri(uri)?;
            Err(PlatformError::Unsupported(
                "External Android URI intents are only available on Android".to_string(),
            ))
        }
        pub fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
            Ok(Vec::new())
        }
        pub fn list_tree(&self, _tree_uri: &str) -> Result<Vec<FileEntry>, PlatformError> {
            Err(PlatformError::UnsupportedUri(
                "SAF only on Android".to_string(),
            ))
        }
        pub fn staged_share_paths(&self) -> Result<Vec<PathBuf>, PlatformError> {
            Ok(Vec::new())
        }
        pub fn acknowledge_share_paths(&self, _paths: &[PathBuf]) -> Result<(), PlatformError> {
            Ok(())
        }
        pub fn staged_link_uris(&self) -> Result<Vec<String>, PlatformError> {
            Ok(Vec::new())
        }
        pub fn acknowledge_link_uris(&self, _uris: &[String]) -> Result<(), PlatformError> {
            Ok(())
        }
        pub fn stage_share_uris(&self, uris: &[String]) -> Result<Vec<PathBuf>, PlatformError> {
            if uris.is_empty() {
                return Err(PlatformError::SecretVault("No files shared".to_string()));
            }
            let root =
                std::env::temp_dir().join(format!("sshboss-share-stub-{}", std::process::id()));
            std::fs::create_dir_all(&root).map_err(PlatformError::Io)?;
            let mut out = Vec::new();
            for (idx, uri) in uris.iter().enumerate() {
                let name = uri
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("shared-file")
                    .replace(['/', '\\', '\0'], "_");
                let path = root.join(format!("{idx}-{name}"));
                std::fs::write(&path, b"stub").map_err(PlatformError::Io)?;
                out.push(path);
            }
            Ok(out)
        }
        pub fn foreground_start(&self, _title: &str, _ongoing: usize) -> Result<(), PlatformError> {
            Ok(())
        }
        pub fn foreground_update(&self, _done: u64, _total: u64) -> Result<(), PlatformError> {
            Ok(())
        }
        pub fn foreground_stop(&self) -> Result<(), PlatformError> {
            Ok(())
        }
        pub fn is_foreground_running(&self) -> bool {
            false
        }
        pub fn read_clipboard_text(&self) -> Result<String, PlatformError> {
            Err(PlatformError::Unsupported(
                "Android clipboard is only available on Android".to_string(),
            ))
        }
        pub fn write_clipboard_text(&self, _text: &str) -> Result<(), PlatformError> {
            Err(PlatformError::Unsupported(
                "Android clipboard is only available on Android".to_string(),
            ))
        }
    }
}

pub use imp::AndroidState;

#[cfg(all(target_os = "android", feature = "native-shell"))]
mod mobile_plugin {
    use super::imp::SharedHostStores;
    use super::AndroidState;
    use std::path::{Path, PathBuf};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    use base64::Engine as _;
    use serde::{Deserialize, Serialize};
    use sshboss_platform::android::host::{
        format_foreground_notification, KeystoreEnvelopeAdapter, RawBiometricCipher,
        RawContentReader, RawKeystoreCipher, RawSafGrant, RawSafMetadata, RawSafProvider,
        SafProviderAdapter, KEYSTORE_IV_BYTES,
    };
    use sshboss_platform::{
        android::{
            ClipboardBridge, ExternalUriBridge, ForegroundServiceBridge, SafBridge, ShareBridge,
        },
        PlatformError,
    };
    use tauri::{
        plugin::{Builder, PluginHandle, TauriPlugin},
        Manager, Wry,
    };
    use zeroize::Zeroizing;

    #[derive(Clone)]
    struct MobileBridge {
        channel: RawKotlinChannel,
        stores: Arc<SharedHostStores>,
        saf_adapter: Arc<dyn SafBridge>,
        foreground_running: Arc<AtomicBool>,
        foreground_title: Arc<Mutex<String>>,
    }

    #[derive(Clone)]
    struct RawKotlinChannel {
        handle: PluginHandle<Wry>,
    }

    #[derive(Serialize)]
    struct UriArg<'a> {
        uri: &'a str,
    }
    #[derive(Deserialize)]
    struct Base64Result {
        base64: String,
    }
    #[derive(Deserialize)]
    struct HostPathsReply {
        data_dir: PathBuf,
        cache_dir: PathBuf,
        no_backup_dir: PathBuf,
    }
    #[derive(Deserialize)]
    struct DrainedIntentsReply {
        send_batches: Vec<Vec<String>>,
        view_uris: Vec<String>,
    }

    impl RawKotlinChannel {
        fn call<T: serde::de::DeserializeOwned, P: Serialize>(
            &self,
            command: &str,
            payload: P,
        ) -> Result<T, PlatformError> {
            self.handle
                .run_mobile_plugin(command, payload)
                .map_err(|error| PlatformError::Unsupported(error.to_string()))
        }
    }

    #[derive(Deserialize)]
    struct SafMetadataDto {
        doc_id: String,
        display_name: Option<String>,
        size: u64,
        is_dir: bool,
        mtime_secs: i64,
    }

    impl From<SafMetadataDto> for RawSafMetadata {
        fn from(value: SafMetadataDto) -> Self {
            Self {
                doc_id: value.doc_id,
                display_name: value.display_name,
                size: value.size,
                is_dir: value.is_dir,
                mtime_secs: value.mtime_secs,
            }
        }
    }

    #[derive(Deserialize)]
    struct DocIdReply {
        doc_id: String,
    }

    #[derive(Deserialize)]
    struct UriReply {
        uri: String,
    }

    fn decode_base64_field(value: &str) -> Result<Vec<u8>, base64::DecodeError> {
        base64::engine::general_purpose::STANDARD.decode(value)
    }

    impl RawKotlinChannel {
        fn call_for_string_field<P, R, F>(
            &self,
            command: &str,
            payload: P,
            extract: F,
        ) -> Result<String, PlatformError>
        where
            P: Serialize,
            R: serde::de::DeserializeOwned,
            F: FnOnce(R) -> String,
        {
            let reply: R = self.call(command, payload)?;
            Ok(extract(reply))
        }
    }

    impl RawSafProvider for RawKotlinChannel {
        fn pick_tree(&self) -> Result<Option<String>, PlatformError> {
            #[derive(Deserialize)]
            struct Pick {
                uri: Option<String>,
                cancelled: Option<bool>,
            }
            let value: Pick = self.call("pickTree", ())?;
            Ok(if value.cancelled.unwrap_or(false) {
                None
            } else {
                value.uri
            })
        }

        fn persisted_grants(&self) -> Result<Vec<RawSafGrant>, PlatformError> {
            #[derive(Deserialize)]
            struct GrantDto {
                tree_uri: String,
                tree_doc_id: String,
                display_name: Option<String>,
                writable: bool,
            }
            #[derive(Deserialize)]
            struct Reply {
                grants: Vec<GrantDto>,
            }
            let reply: Reply = self.call("safGrants", ())?;
            Ok(reply
                .grants
                .into_iter()
                .map(|g| RawSafGrant {
                    tree_uri: g.tree_uri,
                    tree_doc_id: g.tree_doc_id,
                    display_name: g.display_name,
                    writable: g.writable,
                })
                .collect())
        }

        fn list_children(
            &self,
            tree_uri: &str,
            parent_doc_id: &str,
        ) -> Result<Vec<RawSafMetadata>, PlatformError> {
            #[derive(Serialize)]
            struct Args<'a> {
                tree_uri: &'a str,
                parent_doc_id: &'a str,
            }
            #[derive(Deserialize)]
            struct Reply {
                children: Vec<SafMetadataDto>,
            }
            let reply: Reply = self.call(
                "safChildren",
                Args {
                    tree_uri,
                    parent_doc_id,
                },
            )?;
            Ok(reply.children.into_iter().map(RawSafMetadata::from).collect())
        }

        fn stat_doc(
            &self,
            tree_uri: &str,
            doc_id: &str,
        ) -> Result<RawSafMetadata, PlatformError> {
            #[derive(Serialize)]
            struct Args<'a> {
                tree_uri: &'a str,
                doc_id: &'a str,
            }
            let metadata: SafMetadataDto = self.call("safStat", Args { tree_uri, doc_id })?;
            Ok(metadata.into())
        }

        fn read_doc_chunk(
            &self,
            tree_uri: &str,
            doc_id: &str,
            offset: u64,
            length: usize,
        ) -> Result<Vec<u8>, PlatformError> {
            #[derive(Serialize)]
            struct Args<'a> {
                tree_uri: &'a str,
                doc_id: &'a str,
                offset: u64,
                length: usize,
            }
            let result: Base64Result = self.call(
                "safReadChunk",
                Args {
                    tree_uri,
                    doc_id,
                    offset,
                    length,
                },
            )?;
            if result.base64.is_empty() {
                return Ok(Vec::new());
            }
            decode_base64_field(&result.base64)
                .map_err(|error| PlatformError::Unsupported(error.to_string()))
        }

        fn create_or_truncate_doc(
            &self,
            tree_uri: &str,
            parent_doc_id: &str,
            existing_doc_id: Option<&str>,
            name: &str,
        ) -> Result<String, PlatformError> {
            #[derive(Serialize)]
            struct Args<'a> {
                tree_uri: &'a str,
                parent_doc_id: &'a str,
                existing_doc_id: Option<&'a str>,
                name: &'a str,
            }
            #[derive(Deserialize)]
            struct Reply {
                doc_id: String,
            }
            Ok(self
                .call::<Reply, _>(
                    "safCreateOrTruncate",
                    Args {
                        tree_uri,
                        parent_doc_id,
                        existing_doc_id,
                        name,
                    },
                )?
                .doc_id)
        }

        fn append_doc_chunk(
            &self,
            tree_uri: &str,
            doc_id: &str,
            data: &[u8],
        ) -> Result<(), PlatformError> {
            #[derive(Serialize)]
            struct Args<'a> {
                tree_uri: &'a str,
                doc_id: &'a str,
                data_base64: String,
            }
            let _: serde_json::Value = self.call(
                "safAppendChunk",
                Args {
                    tree_uri,
                    doc_id,
                    data_base64: base64::engine::general_purpose::STANDARD.encode(data),
                },
            )?;
            Ok(())
        }

        fn create_dir_doc(
            &self,
            tree_uri: &str,
            parent_doc_id: &str,
            name: &str,
        ) -> Result<String, PlatformError> {
            #[derive(Serialize)]
            struct Args<'a> {
                tree_uri: &'a str,
                parent_doc_id: &'a str,
                name: &'a str,
            }
            self.call_for_string_field(
                "safCreateDir",
                Args {
                    tree_uri,
                    parent_doc_id,
                    name,
                },
                |reply: DocIdReply| reply.doc_id,
            )
        }

        fn delete_doc(&self, tree_uri: &str, doc_id: &str) -> Result<(), PlatformError> {
            #[derive(Serialize)]
            struct Args<'a> {
                tree_uri: &'a str,
                doc_id: &'a str,
            }
            let _: serde_json::Value = self.call("safDelete", Args { tree_uri, doc_id })?;
            Ok(())
        }

        fn rename_doc(
            &self,
            tree_uri: &str,
            doc_id: &str,
            new_name: &str,
        ) -> Result<String, PlatformError> {
            #[derive(Serialize)]
            struct Args<'a> {
                tree_uri: &'a str,
                doc_id: &'a str,
                new_name: &'a str,
            }
            self.call_for_string_field(
                "safRename",
                Args {
                    tree_uri,
                    doc_id,
                    new_name,
                },
                |reply: UriReply| reply.uri,
            )
        }
    }

    impl RawContentReader for RawKotlinChannel {
        fn display_name(&self, uri: &str) -> Result<Option<String>, PlatformError> {
            #[derive(Deserialize)]
            struct Reply {
                display_name: Option<String>,
            }
            Ok(self.call::<Reply, _>("contentMeta", UriArg { uri })?.display_name)
        }

        fn read_chunk(
            &self,
            uri: &str,
            offset: u64,
            length: usize,
        ) -> Result<Vec<u8>, PlatformError> {
            #[derive(Serialize)]
            struct Args<'a> {
                uri: &'a str,
                offset: u64,
                length: usize,
            }
            let reply: Base64Result = self.call(
                "contentReadChunk",
                Args {
                    uri,
                    offset,
                    length,
                },
            )?;
            if reply.base64.is_empty() {
                return Ok(Vec::new());
            }
            decode_base64_field(&reply.base64)
                .map_err(|e| PlatformError::Unsupported(e.to_string()))
        }
    }

    impl RawBiometricCipher for RawKotlinChannel {
        fn is_available(&self) -> Result<bool, PlatformError> {
            #[derive(Deserialize)]
            struct Reply {
                available: bool,
            }
            Ok(self.call::<Reply, _>("biometricAvailable", ())?.available)
        }

        fn encrypt_with_prompt(&self, plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>), PlatformError> {
            #[derive(Serialize)]
            struct Args {
                encrypting: bool,
                iv_base64: Option<String>,
                payload_base64: String,
            }
            #[derive(Deserialize)]
            struct Reply {
                iv_base64: Option<String>,
                output_base64: String,
            }
            let reply: Reply = self.call(
                "biometricCipher",
                Args {
                    encrypting: true,
                    iv_base64: None,
                    payload_base64: base64::engine::general_purpose::STANDARD.encode(plaintext),
                },
            )?;
            let iv_raw = decode_base64_field(&reply.iv_base64.unwrap_or_default())
                .map_err(|e| PlatformError::SecretVault(e.to_string()))?;
            if iv_raw.len() != 12 {
                return Err(PlatformError::SecretVault(
                    "Invalid biometric IV length".to_string(),
                ));
            }
            let mut iv = [0u8; 12];
            iv.copy_from_slice(&iv_raw);
            let ct = decode_base64_field(&reply.output_base64)
                .map_err(|e| PlatformError::SecretVault(e.to_string()))?;
            Ok((iv, ct))
        }

        fn decrypt_with_prompt(
            &self,
            iv: &[u8; 12],
            ciphertext: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
            #[derive(Serialize)]
            struct Args {
                encrypting: bool,
                iv_base64: Option<String>,
                payload_base64: String,
            }
            #[derive(Deserialize)]
            struct Reply {
                output_base64: String,
            }
            let reply: Reply = self.call(
                "biometricCipher",
                Args {
                    encrypting: false,
                    iv_base64: Some(base64::engine::general_purpose::STANDARD.encode(iv)),
                    payload_base64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
                },
            )?;
            let decoded = decode_base64_field(&reply.output_base64)
                .map_err(|e| PlatformError::SecretVault(e.to_string()))?;
            Ok(Zeroizing::new(decoded))
        }

        fn delete_key(&self) -> Result<(), PlatformError> {
            let _: serde_json::Value = self.call("biometricDeleteKey", ())?;
            Ok(())
        }
    }

    impl RawKeystoreCipher for RawKotlinChannel {
        fn encrypt(&self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PlatformError> {
            #[derive(Serialize)]
            struct Args {
                data_base64: String,
            }
            #[derive(Deserialize)]
            struct Reply {
                iv_base64: String,
                ct_base64: String,
            }
            let reply: Reply = self.call(
                "keystoreEncrypt",
                Args {
                    data_base64: base64::engine::general_purpose::STANDARD.encode(plaintext),
                },
            )?;
            let iv = decode_base64_field(&reply.iv_base64).map_err(|e| {
                PlatformError::SecretVault(format!("Invalid Android Keystore IV encoding: {e}"))
            })?;
            let ct = decode_base64_field(&reply.ct_base64).map_err(|e| {
                PlatformError::SecretVault(format!(
                    "Invalid Android Keystore ciphertext encoding: {e}"
                ))
            })?;
            Ok((iv, ct))
        }

        fn decrypt(
            &self,
            iv: &[u8; KEYSTORE_IV_BYTES],
            ciphertext: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
            #[derive(Serialize)]
            struct Args {
                iv_base64: String,
                ct_base64: String,
            }
            let reply: Base64Result = self.call(
                "keystoreDecrypt",
                Args {
                    iv_base64: base64::engine::general_purpose::STANDARD.encode(iv),
                    ct_base64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
                },
            )?;
            let decoded = decode_base64_field(&reply.base64).map_err(|e| {
                PlatformError::SecretVault(format!(
                    "Invalid Android Keystore unwrap encoding: {e}"
                ))
            })?;
            Ok(Zeroizing::new(decoded))
        }
    }

    impl MobileBridge {
        fn drain_intents(&self) -> Result<(), PlatformError> {
            let drained: DrainedIntentsReply = self.channel.call("drainIntents", ())?;
            self.stores.incoming.record_view_uris(&drained.view_uris)?;
            for send_uris in drained.send_batches {
                if send_uris.is_empty() {
                    continue;
                }
                if self
                    .stores
                    .incoming
                    .stage_and_record_share_intent(&send_uris, &self.channel)
                    .is_err()
                {
                    #[derive(Serialize)]
                    struct ToastArgs<'a> {
                        message: &'a str,
                    }
                    let _: Result<serde_json::Value, _> = self.channel.call(
                        "showToast",
                        ToastArgs {
                            message: "Cannot import shared files",
                        },
                    );
                }
            }
            Ok(())
        }
    }

    impl ShareBridge for MobileBridge {
        fn staged_share_paths(&self) -> Result<Vec<PathBuf>, PlatformError> {
            self.stores.incoming.staged_share_paths()
        }
        fn staged_link_uris(&self) -> Result<Vec<String>, PlatformError> {
            self.stores.incoming.staged_link_uris()
        }
        fn acknowledge_link_uris(&self, uris: &[String]) -> Result<(), PlatformError> {
            self.stores.incoming.acknowledge_link_uris(uris)
        }
        fn acknowledge_share_paths(&self, paths: &[PathBuf]) -> Result<(), PlatformError> {
            self.stores.incoming.acknowledge_share_paths(paths)
        }
        fn stage_uris(&self, uris: &[String]) -> Result<Vec<PathBuf>, PlatformError> {
            self.stores.incoming.stage_uris(uris, &self.channel)
        }
        fn prepare_export(&self) -> Result<PathBuf, PlatformError> {
            self.stores.outgoing.prepare_export()
        }
        fn stage_local_export(
            &self,
            batch: &Path,
            directory: &str,
            names: &[String],
        ) -> Result<(), PlatformError> {
            self.stores.outgoing.stage_local_export(
                batch,
                directory,
                names,
                Some(&*self.saf_adapter),
            )
        }
        fn open_export(&self, batch: &Path, names: &[String]) -> Result<(), PlatformError> {
            self.stores
                .outgoing
                .open_export_with(batch, names, |files, mime| {
                    #[derive(Serialize)]
                    struct Args<'a> {
                        paths: &'a [PathBuf],
                        mime: &'a str,
                    }
                    let _: serde_json::Value = self.channel.call("openExport", Args { paths: files, mime })?;
                    Ok(())
                })
        }
        fn discard_export(&self, batch: &Path) -> Result<(), PlatformError> {
            self.stores.outgoing.discard_export(batch)
        }
    }

    impl ExternalUriBridge for MobileBridge {
        fn open_external_uri(&self, uri: &str) -> Result<(), PlatformError> {
            let _: serde_json::Value = self.channel.call("openExternalUri", UriArg { uri })?;
            Ok(())
        }
    }

    #[derive(Serialize)]
    struct ForegroundArgs<'a> {
        title: &'a str,
        subtitle: &'a str,
        is_transfer: bool,
        progress_max: u32,
        progress_value: u32,
        indeterminate: bool,
    }

    impl ForegroundServiceBridge for MobileBridge {
        fn start(&self, title: &str, ongoing_transfers: usize) -> Result<(), PlatformError> {
            let spec = format_foreground_notification(title, ongoing_transfers, 0, 0);
            *self.foreground_title.lock().unwrap() = spec.title.clone();
            let _: serde_json::Value = self.channel.call(
                "foregroundStart",
                ForegroundArgs {
                    title: &spec.title,
                    subtitle: &spec.subtitle,
                    is_transfer: spec.is_transfer,
                    progress_max: spec.progress_max,
                    progress_value: spec.progress_value,
                    indeterminate: spec.indeterminate,
                },
            )?;
            self.foreground_running.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn update_progress(&self, bytes_done: u64, bytes_total: u64) -> Result<(), PlatformError> {
            if !self.foreground_running.load(Ordering::SeqCst) {
                return Ok(());
            }
            let title = self.foreground_title.lock().unwrap().clone();
            let spec = format_foreground_notification(&title, 1, bytes_done, bytes_total);
            let _: serde_json::Value = self.channel.call(
                "foregroundUpdate",
                ForegroundArgs {
                    title: &spec.title,
                    subtitle: &spec.subtitle,
                    is_transfer: spec.is_transfer,
                    progress_max: spec.progress_max,
                    progress_value: spec.progress_value,
                    indeterminate: spec.indeterminate,
                },
            )?;
            Ok(())
        }
        fn stop(&self) -> Result<(), PlatformError> {
            self.foreground_running.store(false, Ordering::SeqCst);
            let _: serde_json::Value = self.channel.call("foregroundStop", ())?;
            Ok(())
        }
        fn is_running(&self) -> bool {
            self.foreground_running.load(Ordering::SeqCst)
        }
    }

    impl super::BiometricBridge for MobileBridge {
        fn status(&self) -> Result<serde_json::Value, PlatformError> {
            let (available, enabled) = self.stores.biometric.status(&self.channel);
            Ok(serde_json::json!({ "available": available, "enabled": enabled }))
        }
        fn enroll(&self, password: &str) -> Result<(), PlatformError> {
            self.stores.biometric.enroll(password, &self.channel)
        }
        fn unlock(&self) -> Result<Zeroizing<String>, PlatformError> {
            self.stores.biometric.unlock(&self.channel)
        }
        fn disable(&self) -> Result<(), PlatformError> {
            self.stores.biometric.disable(&self.channel)
        }
    }

    impl ClipboardBridge for MobileBridge {
        fn read_text(&self) -> Result<String, PlatformError> {
            #[derive(Deserialize)]
            struct Reply {
                text: Option<String>,
            }
            Ok(self
                .channel
                .call::<Reply, _>("readClipboard", ())?
                .text
                .unwrap_or_default())
        }
        fn write_text(&self, text: &str) -> Result<(), PlatformError> {
            #[derive(Serialize)]
            struct Args<'a> {
                text: &'a str,
            }
            let _: serde_json::Value = self.channel.call("writeClipboard", Args { text })?;
            Ok(())
        }
    }

    pub fn plugin() -> TauriPlugin<Wry> {
        Builder::new("sshboss-android")
            .setup(|app, api| {
                let channel = RawKotlinChannel {
                    handle: api.register_android_plugin(
                        "com.fairuniversal.sshboss",
                        "SSHBossAndroidPlugin",
                    )?,
                };
                let raw = Arc::new(channel.clone());
                let paths: HostPathsReply = raw.call("hostPaths", ())?;
                let state = AndroidState::shared();
                let stores =
                    state.init_stores(&paths.data_dir, &paths.cache_dir, &paths.no_backup_dir);
                let saf_adapter: Arc<dyn SafBridge> =
                    Arc::new(SafProviderAdapter::new(raw.clone()));
                let keystore_adapter = Arc::new(KeystoreEnvelopeAdapter::new(raw));
                let bridge = Arc::new(MobileBridge {
                    channel,
                    stores: stores.clone(),
                    saf_adapter: saf_adapter.clone(),
                    foreground_running: Arc::new(AtomicBool::new(false)),
                    foreground_title: Arc::new(Mutex::new("SSHBoss transfers".to_string())),
                });
                let drainer_bridge = bridge.clone();
                state.set_saf(saf_adapter);
                state.set_share(bridge.clone());
                state.set_intent_drainer(Arc::new(move || drainer_bridge.drain_intents()));
                state.set_external_uri(bridge.clone());
                state.set_foreground_service(bridge.clone());
                state.set_clipboard(bridge.clone());
                state.set_biometric(bridge.clone());
                state.set_keystore(keystore_adapter);
                let startup_state = state.clone();
                let startup_stores = stores;
                std::thread::Builder::new()
                    .name("sshboss-android-startup".to_string())
                    .spawn(move || {
                        startup_stores.outgoing.cleanup_old_exports();
                        let _ = startup_state.drain_pending_intents();
                    })
                    .ok();
                app.manage(state);
                Ok(())
            })
            .build()
    }
}

#[cfg(all(target_os = "android", feature = "native-shell"))]
pub use mobile_plugin::plugin as mobile_plugin;

/// Validates that a SAF tree URI looks like `content://<authority>/tree/<id>...`
/// without dot-segment traversal.
pub fn validate_saf_tree_uri(uri: &str) -> Result<(), String> {
    if !sshboss_platform::is_saf_path(uri) {
        return Err("SAF tree URI must start with content://".to_string());
    }
    sshboss_platform::parse_saf_document_uri(uri)
        .map_err(|_| "Invalid SAF tree URI.".to_string())?;
    Ok(())
}

/// Persists a newly granted SAF tree URI by returning a `LocalRootEntry`.
pub fn register_saf_tree(
    state: &AndroidState,
    uri: &str,
) -> Result<sshboss_types::LocalRootEntry, String> {
    validate_saf_tree_uri(uri).map_err(|e| e.to_string())?;
    match state.list_tree(uri) {
        Ok(_) => {}
        #[cfg(not(target_os = "android"))]
        Err(sshboss_platform::PlatformError::UnsupportedUri(_)) => {}
        Err(e) => return Err(e.to_string()),
    }
    let label = uri
        .rsplit(&['/', ':'][..])
        .next()
        .filter(|s| !s.is_empty())
        .map(urlencoding_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "SAF Folder".to_string());
    Ok(sshboss_types::LocalRootEntry {
        path: uri.to_string(),
        label: format!("{} (SAF)", label),
        kind: "saf_tree".to_string(),
        read_only: false,
    })
}

fn urlencoding_decode(s: &str) -> String {
    let decoded = sshboss_crypto::encoding::percent_decode(s);
    decoded
        .rsplit(['/', ':'])
        .find(|part| !part.is_empty())
        .unwrap_or(decoded.as_ref())
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_state_share_staging_fallback() {
        let state = AndroidState::new();
        let uri = "content://com.android.externalstorage.documents/tree/primary%3ADownload";
        let entry = register_saf_tree(&state, uri).unwrap();
        assert_eq!(entry.kind, "saf_tree");
        assert!(entry.path.starts_with("content://"));
        assert!(entry.label.contains("Download"));
        assert!(validate_saf_tree_uri(uri).is_ok());
        assert!(validate_saf_tree_uri("file:///tmp").is_err());

        // Non-ASCII UTF-8 SAF folder names must decode cleanly instead of Latin-1 mojibake.
        let utf8_uri = "content://com.android.externalstorage.documents/tree/primary%3ADownload%2F%E6%97%A5%E6%9C%AC%E8%AA%9E";
        let utf8_entry = register_saf_tree(&state, utf8_uri).unwrap();
        assert_eq!(utf8_entry.label, "日本語 (SAF)");

        // Consecutive dots in folder names are legal, while dot-segment traversal is rejected.
        assert!(validate_saf_tree_uri(
            "content://com.android.externalstorage.documents/tree/primary%3A2025..2026"
        )
        .is_ok());
        assert!(validate_saf_tree_uri(
            "content://com.android.externalstorage.documents/tree/primary%3A..%2Fsecret"
        )
        .is_err());
        assert!(validate_saf_tree_uri("content://com.android.contacts/contacts/1").is_err());
    }

    #[test]
    fn foreground_noop_when_no_bridge() {
        let state = AndroidState::new();
        assert!(!state.is_foreground_running());
        assert!(state.foreground_start("x", 1).is_ok());
        assert!(state.foreground_update(1, 2).is_ok());
        assert!(state.foreground_stop().is_ok());
    }

    #[cfg(target_os = "android")]
    #[test]
    fn android_bridge_mock() {
        use sshboss_platform::android::SafBridge;
        use sshboss_platform::PlatformError;
        use sshboss_types::{FileEntry, LocalRootEntry};
        use std::sync::Arc;

        struct MockSaf;
        impl SafBridge for MockSaf {
            fn request_tree(&self) -> Result<Option<String>, PlatformError> {
                Ok(Some(
                    "content://com.android.externalstorage.documents/tree/primary%3ADocuments"
                        .to_string(),
                ))
            }
            fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
                Ok(vec![])
            }
            fn list_tree(&self, _tree_uri: &str) -> Result<Vec<FileEntry>, PlatformError> {
                Ok(vec![FileEntry {
                    name: "file.txt".to_string(),
                    size: 3,
                    is_dir: false,
                    is_symlink: false,
                    broken_link: false,
                    date: String::new(),
                    mtime: 0,
                    permissions: String::new(),
                    owner: None,
                    group: None,
                }])
            }
            fn stat_uri(&self, _uri: &str) -> Result<FileEntry, PlatformError> {
                Err(PlatformError::UnsupportedUri("".to_string()))
            }
            fn read_uri_bytes(&self, _uri: &str) -> Result<Vec<u8>, PlatformError> {
                Ok(b"data".to_vec())
            }
            fn read_uri_chunk(&self, uri: &str, offset: u64, length: usize) -> Result<Vec<u8>, PlatformError> {
                Ok(self.read_uri_bytes(uri)?.into_iter().skip(offset as usize).take(length).collect())
            }
            fn append_uri_chunk(&self, _uri: &str, _data: &[u8]) -> Result<(), PlatformError> {
                Ok(())
            }
            fn write_uri_bytes(
                &self,
                _p: &str,
                _n: &str,
                _d: &[u8],
            ) -> Result<String, PlatformError> {
                Ok("content://mock".to_string())
            }
            fn mkdir_uri(&self, _p: &str, _n: &str) -> Result<String, PlatformError> {
                Ok("content://mock".to_string())
            }
            fn delete_uri(&self, _uri: &str) -> Result<(), PlatformError> {
                Ok(())
            }
            fn rename_uri(&self, _uri: &str, _n: &str) -> Result<String, PlatformError> {
                Ok("content://mock".to_string())
            }
        }

        let state = AndroidState::new();
        state.set_saf(Arc::new(MockSaf));
        let uri = "content://com.android.externalstorage.documents/tree/primary%3ADocuments";
        let entry = register_saf_tree(&state, uri).unwrap();
        assert_eq!(entry.kind, "saf_tree");
    }
}
