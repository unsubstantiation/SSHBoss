//! Desktop biometric bridge: the same credential store Android uses, driven
//! by the host's own cipher (Windows Hello + DPAPI, fprintd + AES-GCM).
//!
//! The store owns the on-disk envelope and the busy flag; the cipher owns
//! the prompt and the seal. Registering this bridge is what makes the host
//! report the `biometrics` capability, so a host without a cipher (or without
//! an enrolled biometric) fails closed to the vault password.

use std::sync::Arc;

use sshboss_platform::android::host::{
    BiometricCredentialStore, BiometricPromptContext, RawBiometricCipher,
};
use sshboss_platform::PlatformError;
use zeroize::Zeroizing;

use crate::android::BiometricBridge;

pub struct DesktopBiometricBridge {
    store: BiometricCredentialStore,
    cipher: Box<dyn RawBiometricCipher>,
}

impl DesktopBiometricBridge {
    pub fn new(config_dir: &std::path::Path) -> Option<Self> {
        let cipher = sshboss_platform::desktop_biometric::desktop_cipher(config_dir)?;
        Some(Self {
            store: BiometricCredentialStore::new(config_dir),
            cipher,
        })
    }
}

impl BiometricBridge for DesktopBiometricBridge {
    fn status(&self) -> Result<serde_json::Value, PlatformError> {
        self.status_with_context(&BiometricPromptContext::default())
    }

    fn status_with_context(
        &self,
        context: &BiometricPromptContext,
    ) -> Result<serde_json::Value, PlatformError> {
        let (available, enabled) = self.store.status_with_context(&*self.cipher, context);
        Ok(serde_json::json!({ "available": available, "enabled": enabled }))
    }

    fn enroll(&self, password: &str) -> Result<(), PlatformError> {
        self.enroll_with_context(password, &BiometricPromptContext::default())
    }

    fn enroll_with_context(
        &self,
        password: &str,
        context: &BiometricPromptContext,
    ) -> Result<(), PlatformError> {
        self.store.enroll_with_context(password, &*self.cipher, context)
    }

    fn unlock(&self) -> Result<Zeroizing<String>, PlatformError> {
        self.unlock_with_context(&BiometricPromptContext::default())
    }

    fn unlock_with_context(
        &self,
        context: &BiometricPromptContext,
    ) -> Result<Zeroizing<String>, PlatformError> {
        self.store.unlock_with_context(&*self.cipher, context)
    }

    fn disable(&self) -> Result<(), PlatformError> {
        self.store.disable(&*self.cipher)
    }
}

/// Registers the desktop biometric bridge on `state` when the host has a
/// cipher. Returns whether a bridge was registered.
pub fn register_desktop_biometric(
    state: &Arc<crate::android::AndroidState>,
    config_dir: &std::path::Path,
) -> bool {
    match DesktopBiometricBridge::new(config_dir) {
        Some(bridge) => {
            state.set_biometric(Arc::new(bridge));
            true
        }
        None => false,
    }
}

/// Builds the prompt context from the webview that received the command.
/// Linux/fprintd needs no HWND and therefore uses the default context.
#[cfg(not(windows))]
pub fn prompt_context(
    _window: &tauri::WebviewWindow,
) -> Result<BiometricPromptContext, PlatformError> {
    Ok(BiometricPromptContext::default())
}

#[cfg(windows)]
fn window_alive(window: &tauri::WebviewWindow) -> Arc<std::sync::atomic::AtomicBool> {
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;
    use std::sync::{Mutex, OnceLock};

    static WINDOWS: OnceLock<Mutex<HashMap<String, Arc<std::sync::atomic::AtomicBool>>>> =
        OnceLock::new();
    let registry = WINDOWS.get_or_init(|| Mutex::new(HashMap::new()));
    let label = window.label().to_string();
    let (alive, register_callback) = {
        let mut windows = registry.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(alive) = windows.get(&label).filter(|alive| alive.load(Ordering::Acquire)) {
            (alive.clone(), false)
        } else {
            let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
            windows.insert(label.clone(), alive.clone());
            (alive, true)
        }
    };
    if register_callback {
        let callback_alive = alive.clone();
        let callback_label = label.clone();
        // Register only once per live label. The registry is also the reason a
        // replacement window with the same label gets a fresh flag after destroy.
        window.on_window_event(move |event| {
            if matches!(event, tauri::WindowEvent::Destroyed) {
                callback_alive.store(false, Ordering::Release);
                let registry = WINDOWS.get_or_init(|| Mutex::new(HashMap::new()));
                let mut windows = registry.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                if windows
                    .get(&callback_label)
                    .is_some_and(|current| Arc::ptr_eq(current, &callback_alive))
                {
                    windows.remove(&callback_label);
                }
            }
        });
    }
    alive
}

/// Windows Hello must be parented to the exact Tauri HWND and started on its
/// native UI thread. The strong guard and destroyed flag travel with every
/// asynchronous operation; no foreground-window lookup is permitted.
#[cfg(windows)]
pub fn prompt_context(
    window: &tauri::WebviewWindow,
) -> Result<BiometricPromptContext, PlatformError> {
    use sshboss_platform::android::host::BiometricUiDispatch;

    let hwnd = window.hwnd().map_err(|error| {
        PlatformError::SecretVault(format!("Windows Hello window is unavailable: {error}"))
    })?;
    if hwnd.0.is_null() {
        return Err(PlatformError::SecretVault(
            "Windows Hello window is unavailable; use your vault password".to_string(),
        ));
    }
    let alive = window_alive(window);
    let dispatch_window = window.clone();
    let dispatch: BiometricUiDispatch = Arc::new(move |job| {
        dispatch_window.run_on_main_thread(job).map_err(|error| {
            PlatformError::SecretVault(format!("Windows Hello window dispatch failed: {error}"))
        })
    });
    let window_guard: Arc<dyn Send + Sync> = Arc::new(window.clone());
    Ok(BiometricPromptContext::new(hwnd.0 as usize, dispatch, window_guard)
        .with_alive_flag(alive))
}
