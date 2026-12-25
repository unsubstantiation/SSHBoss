//! Desktop biometric ciphers for vault unlock.
//!
//! Windows gates a DPAPI-protected blob behind Windows Hello consent
//! (`IUserConsentVerifierInterop`); Linux gates an AES-256-GCM blob behind an
//! fprintd fingerprint match, with the wrapping key in an owner-only file.
//! Both implement the [`RawBiometricCipher`] contract the credential store
//! expects, so the Tauri bridge treats every host identically and the WebView
//! never sees the recovered password.
//!
//! The desktop prompts are an application gate, not a hardware-bound key
//! release. In particular, the Linux key file is readable by the same user it
//! protects, and DPAPI can be called by other code running as that user. This
//! stays inside the document's existing user-account trust boundary; see
//! `docs/security.md` for the consequences and the Android Keystore comparison.

use std::path::Path;

use crate::android::host::RawBiometricCipher;
#[cfg(windows)]
use crate::android::host::{BiometricPromptContext, BiometricUiDispatch};
#[cfg(any(windows, target_os = "linux"))]
use crate::PlatformError;
#[cfg(any(windows, target_os = "linux"))]
use zeroize::Zeroizing;

/// Builds the biometric cipher for this desktop host, or `None` on platforms
/// without a desktop biometric integration (Android, for example).
pub fn desktop_cipher(config_dir: &Path) -> Option<Box<dyn RawBiometricCipher>> {
    #[cfg(windows)]
    {
        let _ = config_dir;
        return Some(Box::new(WindowsBiometricCipher));
    }
    #[cfg(target_os = "linux")]
    {
        return Some(Box::new(LinuxBiometricCipher::new(config_dir)));
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = config_dir;
        None
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn credential_unavailable() -> PlatformError {
    PlatformError::SecretVault(
        "Biometric credential unavailable; use your vault password".to_string(),
    )
}

// ---------------------------------------------------------------------------
// Windows: Windows Hello consent + DPAPI
// ---------------------------------------------------------------------------

#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::time::{Duration, Instant};
#[cfg(windows)]
use windows_future::{AsyncOperationCompletedHandler, AsyncStatus, IAsyncOperation};

#[cfg(windows)]
const HELLO_AVAILABILITY_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(windows)]
const HELLO_PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

#[cfg(windows)]
pub struct WindowsBiometricCipher;

#[cfg(windows)]
impl RawBiometricCipher for WindowsBiometricCipher {
    fn is_available(&self) -> Result<bool, PlatformError> {
        // Never run a WinRT wait on an arbitrary caller's thread. In
        // particular, a compatibility caller on the UI thread must fail
        // closed rather than deadlock waiting for its own completion callback.
        Err(windows_window_required())
    }

    fn is_available_with_context(
        &self,
        context: &BiometricPromptContext,
    ) -> Result<bool, PlatformError> {
        windows_availability(context)
    }

    fn encrypt_with_prompt(&self, _plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>), PlatformError> {
        Err(windows_window_required())
    }

    fn encrypt_with_prompt_context(
        &self,
        plaintext: &[u8],
        context: &BiometricPromptContext,
    ) -> Result<([u8; 12], Vec<u8>), PlatformError> {
        verify_windows_hello(context)?;
        let mut iv = [0u8; 12];
        sshboss_crypto::random::fill_secure(&mut iv)
            .map_err(|error| PlatformError::SecretVault(error.to_string()))?;
        let ciphertext = dpapi_protect(plaintext, &iv)?;
        Ok((iv, ciphertext))
    }

    fn decrypt_with_prompt(
        &self,
        _iv: &[u8; 12],
        _ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        Err(windows_window_required())
    }

    fn decrypt_with_prompt_context(
        &self,
        iv: &[u8; 12],
        ciphertext: &[u8],
        context: &BiometricPromptContext,
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        verify_windows_hello(context)?;
        dpapi_unprotect(iv, ciphertext)
    }

    fn delete_key(&self) -> Result<(), PlatformError> {
        // DPAPI has no separate key to delete; the store removes the blob.
        Ok(())
    }
}

#[cfg(windows)]
fn windows_window_required() -> PlatformError {
    PlatformError::SecretVault(
        "Windows Hello requires the SSHBoss window; use your vault password".to_string(),
    )
}

#[cfg(windows)]
fn hello_interop(
) -> Result<windows::Win32::System::WinRT::IUserConsentVerifierInterop, PlatformError> {
    use windows::Security::Credentials::UI::UserConsentVerifier;
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;

    windows::core::factory::<UserConsentVerifier, IUserConsentVerifierInterop>().map_err(|error| {
        PlatformError::SecretVault(format!(
            "Windows Hello desktop verification is unavailable: {error}"
        ))
    })
}

#[cfg(windows)]
fn windows_availability(context: &BiometricPromptContext) -> Result<bool, PlatformError> {
    use windows::Security::Credentials::UI::{
        UserConsentVerifier, UserConsentVerifierAvailability,
    };

    let dispatch = context
        .dispatch
        .clone()
        .ok_or_else(windows_window_required)?;
    let alive = context.alive.clone();
    ensure_window_alive(&alive)?;
    validate_window(context.hwnd.ok_or_else(windows_window_required)?)?;
    let window_guard = context.window_guard.clone();
    let availability = run_bounded(
        &dispatch,
        window_guard,
        "Windows Hello availability check",
        HELLO_AVAILABILITY_TIMEOUT,
        move || -> Result<IAsyncOperation<UserConsentVerifierAvailability>, String> {
            ensure_window_alive(&alive).map_err(|error| error.to_string())?;
            // Query the interop factory as well as the static availability
            // method. Older Windows versions fail closed instead of offering
            // an enrollment whose desktop prompt cannot be shown.
            hello_interop().map_err(|error| error.to_string())?;
            UserConsentVerifier::CheckAvailabilityAsync().map_err(|error| error.to_string())
        },
    )?;
    Ok(availability == UserConsentVerifierAvailability::Available)
}

/// Validates the exact owner HWND and returns its native UI thread id. The
/// caller repeats this check on that thread immediately before starting WinRT.
#[cfg(windows)]
fn validate_window(hwnd_value: usize) -> Result<u32, PlatformError> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::WindowsAndMessaging::{GetWindowThreadProcessId, IsWindow};

    if hwnd_value == 0 {
        return Err(windows_window_required());
    }
    let hwnd = HWND(hwnd_value as *mut core::ffi::c_void);
    // SAFETY: IsWindow and GetWindowThreadProcessId accept an HWND value and
    // do not retain it. The Tauri owner guard keeps the window alive while the
    // asynchronous request is using the value.
    unsafe {
        if IsWindow(Some(hwnd)).0 == 0 {
            return Err(windows_window_required());
        }
        let mut process_id = 0u32;
        let thread_id = GetWindowThreadProcessId(hwnd, Some(&mut process_id));
        if thread_id == 0 || process_id != GetCurrentProcessId() {
            return Err(windows_window_required());
        }
        Ok(thread_id)
    }
}

#[cfg(windows)]
fn ensure_window_alive(
    alive: &Option<Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(), PlatformError> {
    match alive {
        Some(alive) if alive.load(std::sync::atomic::Ordering::Acquire) => Ok(()),
        _ => Err(windows_window_required()),
    }
}

/// Shows Windows Hello consent parented to the exact Tauri HWND. The request
/// is created on that window's native UI thread; this worker waits with a
/// deadline and cancels the operation on every failure path.
#[cfg(windows)]
fn verify_windows_hello(context: &BiometricPromptContext) -> Result<(), PlatformError> {
    use windows::Security::Credentials::UI::UserConsentVerificationResult;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Threading::GetCurrentThreadId;

    let hwnd_value = context.hwnd.ok_or_else(windows_window_required)?;
    let dispatch = context
        .dispatch
        .clone()
        .ok_or_else(windows_window_required)?;
    let alive = context.alive.clone();
    ensure_window_alive(&alive)?;
    validate_window(hwnd_value)?;
    let window_guard = context.window_guard.clone();
    let message = windows::core::HSTRING::from("SSHBoss vault unlock");

    let result = run_bounded(
        &dispatch,
        window_guard,
        "Windows Hello verification",
        HELLO_PROMPT_TIMEOUT,
        move || -> Result<IAsyncOperation<UserConsentVerificationResult>, String> {
            ensure_window_alive(&alive).map_err(|error| error.to_string())?;
            let window_thread = validate_window(hwnd_value).map_err(|error| error.to_string())?;
            // run_on_main_thread is Tauri's event-loop thread. Checking the
            // HWND's thread too prevents a multi-window/runtime mismatch from
            // turning into an unowned or cross-thread prompt.
            if unsafe { GetCurrentThreadId() } != window_thread {
                return Err("Windows Hello window thread is unavailable".to_string());
            }
            let interop = hello_interop().map_err(|error| error.to_string())?;
            let hwnd = HWND(hwnd_value as *mut core::ffi::c_void);
            // SAFETY: the HWND was validated on this thread, the HSTRING is
            // alive for the call, and the returned operation is owned by the
            // bounded wait state.
            unsafe {
                interop.RequestVerificationForWindowAsync::<IAsyncOperation<
                    UserConsentVerificationResult,
                >>(hwnd, &message)
            }
            .map_err(|error| error.to_string())
        },
    )?;

    if result == UserConsentVerificationResult::Verified {
        Ok(())
    } else {
        Err(PlatformError::SecretVault(
            "Windows Hello verification was not completed; use your vault password".to_string(),
        ))
    }
}

/// Starts a WinRT operation through `dispatch` and waits without using
/// windows-future's `join`/`Waiter` (whose destructor can wait forever).
///
/// The UI closure sends the operation to this worker. The completion handler
/// only reports its status; the worker alone calls `GetResults` or `Cancel`.
/// Thus a timeout cannot race a callback calling `GetResults`, and dropping a
/// timed-out waiter can never introduce an infinite wait.
#[cfg(windows)]
fn run_bounded<T, F>(
    dispatch: &BiometricUiDispatch,
    window_guard: Option<Arc<dyn Send + Sync>>,
    description: &'static str,
    timeout: Duration,
    start: F,
) -> Result<T, PlatformError>
where
    T: windows::core::RuntimeType + 'static,
    F: FnOnce() -> Result<IAsyncOperation<T>, String> + Send + 'static,
{
    let deadline = Instant::now() + timeout;
    let remaining = || deadline.saturating_duration_since(Instant::now());
    let (started_tx, started_rx) =
        std::sync::mpsc::channel::<Result<IAsyncOperation<T>, String>>();
    let (completion_tx, completion_rx) = std::sync::mpsc::channel::<AsyncStatus>();
    let ui_completion_tx = completion_tx.clone();
    let cancelled = Arc::new(AtomicBool::new(false));
    let ui_cancelled = cancelled.clone();
    let ui_guard = window_guard.clone();

    let dispatch_result = dispatch(Box::new(move || {
        // If the worker already timed out, do not even create a prompt. The
        // checks after SetCompleted and after sending close the race where
        // cancellation happens while this closure is starting.
        if ui_cancelled.load(Ordering::Acquire) {
            return;
        }
        let operation = match start() {
            Ok(operation) => operation,
            Err(error) => {
                let _ = started_tx.send(Err(error));
                return;
            }
        };
        let callback_tx = ui_completion_tx.clone();
        let callback_guard = ui_guard.clone();
        let handler = AsyncOperationCompletedHandler::<T>::new(move |_operation, status| {
            // Keep the Tauri owner alive until WinRT releases this callback,
            // including when the worker has already timed out. The handler
            // does not capture the operation, so there is no reference cycle.
            let _ = &callback_guard;
            let _ = callback_tx.send(status);
            Ok(())
        });
        if let Err(error) = operation.SetCompleted(&handler) {
            let _ = operation.Cancel();
            let _ = started_tx.send(Err(error.to_string()));
            return;
        }
        if ui_cancelled.load(Ordering::Acquire) {
            let _ = operation.Cancel();
            return;
        }

        // Send a clone and retain one local reference until after the send.
        // If the worker times out between its final receive and this send,
        // the second cancellation check still releases the late operation.
        let send_result = started_tx.send(Ok(operation.clone()));
        if send_result.is_err() || ui_cancelled.load(Ordering::Acquire) {
            let _ = operation.Cancel();
        }
    }));
    drop(completion_tx);

    if let Err(error) = dispatch_result {
        cancelled.store(true, Ordering::Release);
        if let Ok(Ok(operation)) = started_rx.try_recv() {
            let _ = operation.Cancel();
        }
        return Err(PlatformError::SecretVault(format!(
            "{description} could not start: {error}"
        )));
    }

    let operation = match started_rx.recv_timeout(remaining()) {
        Ok(Ok(operation)) => operation,
        Ok(Err(error)) => {
            cancelled.store(true, Ordering::Release);
            return Err(PlatformError::SecretVault(error));
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            cancelled.store(true, Ordering::Release);
            // Cover an operation sent concurrently with the timeout. The UI
            // closure's post-send check covers the opposite ordering.
            if let Ok(Ok(operation)) = started_rx.try_recv() {
                let _ = operation.Cancel();
            }
            return Err(wait_timeout(description));
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            cancelled.store(true, Ordering::Release);
            return Err(credential_unavailable());
        }
    };

    let status = match completion_rx.recv_timeout(remaining()) {
        Ok(status) => status,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            cancelled.store(true, Ordering::Release);
            let _ = operation.Cancel();
            return Err(wait_timeout(description));
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            cancelled.store(true, Ordering::Release);
            let _ = operation.Cancel();
            return Err(credential_unavailable());
        }
    };

    if status != AsyncStatus::Completed {
        cancelled.store(true, Ordering::Release);
        let _ = operation.Cancel();
        return Err(PlatformError::SecretVault(format!(
            "{description} ended with status {status:?}"
        )));
    }

    // Completed is a terminal WinRT state, so GetResults does not wait for
    // the asynchronous operation. Any error still fails closed.
    operation.GetResults().map_err(|error| {
        cancelled.store(true, Ordering::Release);
        let _ = operation.Cancel();
        PlatformError::SecretVault(error.to_string())
    })
}

#[cfg(windows)]
fn wait_timeout(description: &str) -> PlatformError {
    PlatformError::SecretVault(format!(
        "{description} timed out; use your vault password"
    ))
}

/// A DPAPI output allocation which is wiped and freed on every return path.
#[cfg(windows)]
struct DpapiBuffer(windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB);

#[cfg(windows)]
impl DpapiBuffer {
    fn new() -> Self {
        Self(windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB::default())
    }

    fn as_mut_ptr(
        &mut self,
    ) -> *mut windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB {
        &mut self.0
    }

    fn to_vec(&self) -> Result<Vec<u8>, PlatformError> {
        let length = self.0.cbData as usize;
        if length == 0 {
            return Ok(Vec::new());
        }
        if self.0.pbData.is_null() {
            return Err(credential_unavailable());
        }
        // SAFETY: DPAPI reports an allocated buffer of `cbData` bytes. The
        // owner guard keeps it alive until this copy has finished.
        Ok(unsafe { std::slice::from_raw_parts(self.0.pbData, length) }.to_vec())
    }
}

#[cfg(windows)]
impl Drop for DpapiBuffer {
    fn drop(&mut self) {
        use windows::Win32::Foundation::{LocalFree, HLOCAL};

        if self.0.pbData.is_null() {
            return;
        }
        // SAFETY: `pbData` was allocated by DPAPI and is freed exactly once.
        // Plaintext is wiped before LocalFree; wiping ciphertext is harmless.
        unsafe {
            std::ptr::write_bytes(self.0.pbData, 0, self.0.cbData as usize);
            let _ = LocalFree(Some(HLOCAL(self.0.pbData as *mut core::ffi::c_void)));
        }
    }
}

#[cfg(windows)]
fn dpapi_blob(
    bytes: &[u8],
) -> Result<windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB, PlatformError> {
    Ok(windows::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB {
        cbData: bytes
            .len()
            .try_into()
            .map_err(|_| PlatformError::SecretVault("Biometric credential is too large".to_string()))?,
        pbData: bytes.as_ptr() as *mut u8,
    })
}

/// Seals `plaintext` with DPAPI in user scope and the envelope nonce as
/// optional entropy. Only the same user on the same machine can unprotect it,
/// and the ciphertext is bound to the nonce stored beside it.
#[cfg(windows)]
fn dpapi_protect(plaintext: &[u8], iv: &[u8; 12]) -> Result<Vec<u8>, PlatformError> {
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN,
    };

    let input = dpapi_blob(plaintext)?;
    let entropy = dpapi_blob(iv)?;
    let mut output = DpapiBuffer::new();
    unsafe {
        CryptProtectData(
            &input,
            windows::core::w!("SSHBoss vault unlock"),
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            output.as_mut_ptr(),
        )
    }
    .map_err(|error| {
        PlatformError::SecretVault(format!("Windows credential protection failed: {error}"))
    })?;
    output.to_vec()
}

#[cfg(windows)]
fn dpapi_unprotect(
    iv: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN,
    };

    let input = dpapi_blob(ciphertext)?;
    let entropy = dpapi_blob(iv)?;
    let mut output = DpapiBuffer::new();
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            output.as_mut_ptr(),
        )
    }
    .map_err(|_| credential_unavailable())?;
    Ok(Zeroizing::new(output.to_vec()?))
}

// ---------------------------------------------------------------------------
// Linux: fprintd fingerprint verification + AES-256-GCM
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub struct LinuxBiometricCipher {
    key_file: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
impl LinuxBiometricCipher {
    pub fn new(config_dir: &Path) -> Self {
        Self {
            key_file: config_dir.join("biometric-vault-v1.key"),
        }
    }

    fn key_from_slice(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        if bytes.len() != 32 {
            return Err(credential_unavailable());
        }
        let mut key = Zeroizing::new([0u8; 32]);
        (&mut *key).copy_from_slice(bytes);
        Ok(key)
    }

    fn read_key_bytes(&self) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        use std::os::unix::fs::PermissionsExt;

        let mut file = crate::open_private_file_no_follow(&self.key_file)
            .map_err(|_| credential_unavailable())?;
        let mode = file
            .metadata()
            .map_err(|_| credential_unavailable())?
            .permissions()
            .mode();
        // The wrapping key must never be accessible to group/other users.
        if mode & 0o077 != 0 {
            return Err(credential_unavailable());
        }
        let bytes = crate::read_capped(&mut file, 32)
            .map_err(|_| credential_unavailable())?
            .ok_or_else(credential_unavailable)?;
        if bytes.len() != 32 {
            return Err(credential_unavailable());
        }
        Ok(bytes)
    }

    fn load_key(&self) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        let bytes = self.read_key_bytes()?;
        Self::key_from_slice(&bytes)
    }

    fn create_key(&self) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        let mut key = Zeroizing::new([0u8; 32]);
        sshboss_crypto::random::fill_secure(&mut *key)
            .map_err(|error| PlatformError::SecretVault(error.to_string()))?;
        crate::create_private_dir(crate::parent_dir(&self.key_file))?;
        match crate::write_exclusive_private_file(&self.key_file, &*key) {
            Ok(()) => {
                let _ = crate::sync_directory(crate::parent_dir(&self.key_file));
                Ok(key)
            }
            // Never adopt a key another process created during the race. The
            // caller can retry explicitly; silently using it could mix keys
            // from different enrollment attempts.
            Err(error @ crate::PlatformError::AlreadyExists(_)) => Err(error),
            Err(_) => Err(credential_unavailable()),
        }
    }

    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        match std::fs::symlink_metadata(&self.key_file) {
            Ok(_) => self.load_key(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => self.create_key(),
            Err(_) => Err(credential_unavailable()),
        }
    }

    fn remove_key(&self) -> Result<(), PlatformError> {
        match std::fs::symlink_metadata(&self.key_file) {
            Ok(metadata) => {
                if !metadata.file_type().is_file() {
                    return Err(credential_unavailable());
                }
                let file = crate::open_private_file_no_follow(&self.key_file)
                    .map_err(|_| credential_unavailable())?;
                let identity = crate::file_identity(&file).ok_or_else(credential_unavailable)?;
                drop(file);
                crate::remove_private_file_if_same(&self.key_file, identity);
                if std::fs::symlink_metadata(&self.key_file).is_ok() {
                    return Err(credential_unavailable());
                }
                let _ = crate::sync_directory(crate::parent_dir(&self.key_file));
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(credential_unavailable()),
        }
    }
}

#[cfg(target_os = "linux")]
impl RawBiometricCipher for LinuxBiometricCipher {
    fn is_available(&self) -> Result<bool, PlatformError> {
        Ok(fprintd::available())
    }

    fn encrypt_with_prompt(&self, plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>), PlatformError> {
        fprintd::verify()?;
        let key = self.load_or_create_key()?;
        let mut nonce = [0u8; 12];
        sshboss_crypto::random::fill_secure(&mut nonce)
            .map_err(|error| PlatformError::SecretVault(error.to_string()))?;
        let ciphertext = sshboss_crypto::kdf_aead::aes256gcm_seal(
            &*key,
            &nonce,
            plaintext,
            b"sshboss-biometric-v1",
        )
        .map_err(|error| PlatformError::SecretVault(error.to_string()))?;
        Ok((nonce, ciphertext))
    }

    fn decrypt_with_prompt(
        &self,
        iv: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        fprintd::verify()?;
        let key = self.load_key()?;
        sshboss_crypto::kdf_aead::aes256gcm_open(
            &*key,
            iv,
            ciphertext,
            b"sshboss-biometric-v1",
        )
        .map_err(|_| credential_unavailable())
    }

    fn delete_key(&self) -> Result<(), PlatformError> {
        self.remove_key()
    }
}

/// Minimal fprintd client over the system D-Bus.
///
/// The device is claimed exclusively for the duration of a verification and
/// always released, even on failure. `VerifyStatus` signals must match the
/// daemon's unique name, device path, interface, and member, so a forged match
/// from another sender cannot unlock the vault.
#[cfg(target_os = "linux")]
mod fprintd {
    use std::time::{Duration, Instant};

    use dbus::arg::AppendAll;
    use dbus::ffidisp::Connection;
    use dbus::message::MatchRule;
    use dbus::{Message, MessageType, Path as ObjectPath};

    use crate::PlatformError;

    const SERVICE: &str = "net.reactivated.Fprint";
    const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
    const MANAGER_IFACE: &str = "net.reactivated.Fprint.Manager";
    const DEVICE_IFACE: &str = "net.reactivated.Fprint.Device";
    const CALL_TIMEOUT_MS: i32 = 5000;
    const SCAN_TIMEOUT: Duration = Duration::from_secs(60);
    const MAX_MISMATCHES: u8 = 3;

    fn unavailable(message: impl Into<String>) -> PlatformError {
        PlatformError::SecretVault(message.into())
    }

    fn call<A: AppendAll>(
        conn: &Connection,
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        args: A,
    ) -> Result<Message, PlatformError> {
        let message = Message::call_with_args(destination, path, interface, member, args);
        let reply = conn
            .send_with_reply_and_block(message, CALL_TIMEOUT_MS)
            .map_err(|error| unavailable(format!("fprintd {member} failed: {error}")))?;
        if reply.msg_type() == MessageType::Error {
            let detail = reply
                .get1::<String>()
                .unwrap_or_else(|| "unknown D-Bus error".to_string());
            return Err(unavailable(format!("fprintd {member} failed: {detail}")));
        }
        if reply.msg_type() != MessageType::MethodReturn {
            return Err(unavailable(format!("fprintd {member} returned an invalid reply")));
        }
        Ok(reply)
    }

    fn device_call<A: AppendAll>(
        conn: &Connection,
        device: &str,
        member: &str,
        args: A,
    ) -> Result<Message, PlatformError> {
        call(conn, SERVICE, device, DEVICE_IFACE, member, args)
    }

    fn default_device(conn: &Connection) -> Result<String, PlatformError> {
        let reply = call(
            conn,
            SERVICE,
            MANAGER_PATH,
            MANAGER_IFACE,
            "GetDefaultDevice",
            (),
        )?;
        let path: ObjectPath<'_> = reply
            .get1()
            .ok_or_else(|| unavailable("fprintd returned no device"))?;
        Ok(path.to_string())
    }

    fn fprintd_owner(conn: &Connection) -> Result<String, PlatformError> {
        let reply = call(
            conn,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetNameOwner",
            (SERVICE,),
        )?;
        let owner: String = reply
            .get1()
            .ok_or_else(|| unavailable("fprintd returned no bus owner"))?;
        if !owner.starts_with(':') {
            return Err(unavailable("fprintd returned an invalid bus owner"));
        }
        Ok(owner)
    }

    fn claim(conn: &Connection, device: &str) -> Result<(), PlatformError> {
        device_call(conn, device, "Claim", ("",))?;
        Ok(())
    }

    fn release(conn: &Connection, device: &str) {
        let _ = device_call(conn, device, "Release", ());
    }

    fn enrolled_fingers(conn: &Connection, device: &str) -> Result<Vec<String>, PlatformError> {
        let reply = device_call(conn, device, "ListEnrolledFingers", ("",))?;
        reply
            .get1()
            .ok_or_else(|| unavailable("fprintd returned no enrolled-finger list"))
    }

    fn verify_start(conn: &Connection, device: &str) -> Result<(), PlatformError> {
        device_call(conn, device, "VerifyStart", ("any",))?;
        Ok(())
    }

    fn verify_stop(conn: &Connection, device: &str) {
        let _ = device_call(conn, device, "VerifyStop", ());
    }

    /// Whether fprintd is reachable, its default device exists, and at least
    /// one finger is enrolled. The claim is released before returning.
    pub fn available() -> bool {
        let Ok(conn) = Connection::new_system() else {
            return false;
        };
        let Ok(device) = default_device(&conn) else {
            return false;
        };
        if claim(&conn, &device).is_err() {
            return false;
        }
        let fingers = enrolled_fingers(&conn, &device);
        release(&conn, &device);
        matches!(fingers, Ok(fingers) if !fingers.is_empty())
    }

    /// Claims the device, waits for one fingerprint match, and always
    /// releases the claim. `Ok(())` means the daemon itself reported a match.
    pub fn verify() -> Result<(), PlatformError> {
        let conn = Connection::new_system()
            .map_err(|error| unavailable(format!("fprintd unavailable: {error}")))?;
        let device = default_device(&conn)?;
        let owner = fprintd_owner(&conn)?;
        claim(&conn, &device)?;
        let result = verify_claimed(&conn, &device, &owner);
        release(&conn, &device);
        result
    }

    fn verify_claimed(
        conn: &Connection,
        device: &str,
        owner: &str,
    ) -> Result<(), PlatformError> {
        let fingers = enrolled_fingers(conn, device)?;
        if fingers.is_empty() {
            return Err(unavailable(
                "No fingerprint is enrolled; use your vault password",
            ));
        }

        // Watch for the result before starting, so the first one is not missed.
        // The unique sender is resolved through GetNameOwner, not trusted from
        // a well-known name supplied by another connection.
        let rule = MatchRule::new_signal(DEVICE_IFACE, "VerifyStatus")
            .with_path(device.to_string())
            .with_strict_sender(owner.to_string());
        let rule_text = rule.match_str();
        conn.add_match(&rule_text)
            .map_err(|error| unavailable(format!("fprintd signal watch failed: {error}")))?;
        if let Err(error) = verify_start(conn, device) {
            let _ = conn.remove_match(&rule_text);
            return Err(error);
        }
        let outcome = wait_for_match(conn, device, owner);
        verify_stop(conn, device);
        let _ = conn.remove_match(&rule_text);
        outcome
    }

    fn wait_for_match(conn: &Connection, device: &str, owner: &str) -> Result<(), PlatformError> {
        let deadline = Instant::now() + SCAN_TIMEOUT;
        let mut mismatches = 0u8;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait_ms = deadline
                .saturating_duration_since(now)
                .as_millis()
                .clamp(1, 250) as u32;
            let Some(message) = conn.incoming(wait_ms).next() else {
                continue;
            };
            if message.msg_type() != MessageType::Signal
                || message.interface().as_deref() != Some(DEVICE_IFACE)
                || message.member().as_deref() != Some("VerifyStatus")
                || message.path().as_deref() != Some(device)
                || message.sender().as_deref() != Some(owner)
            {
                continue;
            }
            let (result, done) = message.get2::<String, bool>();
            let (Some(result), Some(done)) = (result, done) else {
                continue;
            };
            if apply_verify_status(&result, done, &mut mismatches)? {
                return Ok(());
            }
        }
        Err(unavailable(
            "Fingerprint scan timed out; use your vault password",
        ))
    }

    /// Applies one daemon status. `Ok(true)` is the only successful consent;
    /// `Ok(false)` means that the scan may continue.
    fn apply_verify_status(
        result: &str,
        done: bool,
        mismatches: &mut u8,
    ) -> Result<bool, PlatformError> {
        match result {
            "verify-match" if done => Ok(true),
            "verify-no-match" => {
                *mismatches = mismatches.saturating_add(1);
                if done || *mismatches >= MAX_MISMATCHES {
                    Err(unavailable(
                        "Fingerprint did not match; use your vault password",
                    ))
                } else {
                    Ok(false)
                }
            }
            "verify-disconnected" | "verify-unknown-error" => Err(unavailable(
                "Fingerprint verification failed; use your vault password",
            )),
            // Every documented ongoing retry state keeps waiting. Unknown
            // statuses, and retry states incorrectly marked done, fail closed.
            "verify-retry-scan"
            | "verify-swipe-too-short"
            | "verify-finger-not-centered"
            | "verify-remove-and-retry"
            | "verify-too-fast"
                if !done => Ok(false),
            _ => Err(unavailable(
                "Fingerprint verification failed; use your vault password",
            )),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_a_completed_match_is_consent() {
            let mut mismatches = 0;
            for status in [
                "verify-retry-scan",
                "verify-swipe-too-short",
                "verify-finger-not-centered",
                "verify-remove-and-retry",
                "verify-too-fast",
            ] {
                assert!(!apply_verify_status(status, false, &mut mismatches).unwrap());
                assert!(apply_verify_status(status, true, &mut mismatches).is_err());
            }
            assert!(apply_verify_status("verify-match", false, &mut mismatches).is_err());
            assert!(apply_verify_status("verify-match", true, &mut mismatches).unwrap());
            assert!(apply_verify_status("verify-disconnected", false, &mut mismatches).is_err());
            assert!(apply_verify_status("verify-unknown-error", true, &mut mismatches).is_err());
            assert!(apply_verify_status("forged-status", true, &mut mismatches).is_err());
        }

        #[test]
        fn mismatches_are_capped() {
            let mut mismatches = 0;
            assert!(!apply_verify_status("verify-no-match", false, &mut mismatches).unwrap());
            assert!(!apply_verify_status("verify-no-match", false, &mut mismatches).unwrap());
            assert!(apply_verify_status("verify-no-match", false, &mut mismatches).is_err());
            assert!(apply_verify_status("verify-no-match", true, &mut 0u8).is_err());
        }
    }
}

#[cfg(all(test, windows))]
mod windows_dpapi_tests {
    use super::*;

    #[test]
    fn dpapi_round_trip_is_user_scope_and_tamper_checked() {
        let iv = [0x24u8; 12];
        let ciphertext = dpapi_protect(b"vault password", &iv).unwrap();
        assert_ne!(ciphertext, b"vault password".to_vec());
        let opened = dpapi_unprotect(&iv, &ciphertext).unwrap();
        assert_eq!(&*opened, b"vault password");
        assert!(dpapi_unprotect(&[0x25u8; 12], &ciphertext).is_err());
        let mut tampered = ciphertext;
        let last = tampered.len().saturating_sub(1);
        tampered[last] ^= 1;
        assert!(dpapi_unprotect(&iv, &tampered).is_err());
    }

    #[test]
    fn hello_operations_fail_closed_without_a_native_window() {
        let cipher = WindowsBiometricCipher;
        let context = BiometricPromptContext::default();
        assert!(cipher.is_available().is_err());
        assert!(cipher.is_available_with_context(&context).is_err());
        assert!(cipher.encrypt_with_prompt(b"vault password").is_err());
        assert!(cipher.decrypt_with_prompt(&[0u8; 12], b"ciphertext").is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_key_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct ScopedDir(std::path::PathBuf);

    impl ScopedDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "sshboss-desktop-key-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for ScopedDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn wrapping_keys_are_private_exclusive_and_link_checked() {
        let dir = ScopedDir::new();
        let cipher = LinuxBiometricCipher::new(&dir.0);
        let first = cipher.load_or_create_key().unwrap();
        assert_eq!(first.len(), 32);
        assert_eq!(
            std::fs::metadata(&cipher.key_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(&*cipher.load_or_create_key().unwrap(), &*first);
        assert!(cipher.create_key().is_err());

        let nonce = [0x42u8; 12];
        let ciphertext = sshboss_crypto::kdf_aead::aes256gcm_seal(
            &*first,
            &nonce,
            b"vault password",
            b"sshboss-biometric-v1",
        )
        .unwrap();
        let opened = sshboss_crypto::kdf_aead::aes256gcm_open(
            &*first,
            &nonce,
            &ciphertext,
            b"sshboss-biometric-v1",
        )
        .unwrap();
        assert_eq!(&*opened, b"vault password");
        let mut tampered = ciphertext;
        tampered[0] ^= 1;
        assert!(sshboss_crypto::kdf_aead::aes256gcm_open(
            &*first,
            &nonce,
            &tampered,
            b"sshboss-biometric-v1",
        )
        .is_err());

        let alias = dir.0.join("key-alias");
        std::fs::hard_link(&cipher.key_file, &alias).unwrap();
        assert!(cipher.load_key().is_err());
        assert!(cipher.remove_key().is_err());
        assert!(alias.exists());
        std::fs::remove_file(alias).unwrap();

        std::fs::remove_file(&cipher.key_file).unwrap();
        let outside = dir.0.join("outside");
        std::fs::write(&outside, b"must survive").unwrap();
        std::os::unix::fs::symlink(&outside, &cipher.key_file).unwrap();
        assert!(cipher.load_or_create_key().is_err());
        assert!(cipher.remove_key().is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"must survive");
        std::fs::remove_file(&cipher.key_file).unwrap();

        let replacement = cipher.load_or_create_key().unwrap();
        assert_ne!(&*replacement, &*first);
        cipher.remove_key().unwrap();
        assert!(!cipher.key_file.exists());
        cipher.remove_key().unwrap();
    }
}
