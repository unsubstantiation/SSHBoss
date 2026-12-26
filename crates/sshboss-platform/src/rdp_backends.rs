//! Native RDP session backends: OS clipboard, audio playback and capture,
//! and drive redirection. Isolated here so `sshboss-proto` stays
//! OS-neutral; every entry point attempts the real OS integration and
//! degrades to an inert stub (logged) when the platform cannot provide it.

use std::any::Any;
use std::path::PathBuf;

use ironrdp_cliprdr::backend::{ClipboardMessageProxy, CliprdrBackendFactory};
use ironrdp_rdpsnd::client::RdpsndClientHandler;
use ironrdp_svc::SvcMessage;
use tokio::sync::mpsc;
use tracing::warn;

/// Owns the native clipboard integration on a dedicated parked thread.
/// The platform clipboard object is bound to its creating thread (the
/// Windows STA clipboard cannot be sent between threads), so it must live
/// and die on that thread for the whole session; dropping this handle
/// stops and joins the thread.
pub struct RdpClipboardKeepalive {
    stop: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for RdpClipboardKeepalive {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Build the platform clipboard backend factory on its own owner thread.
/// On failure the attempt is logged and a stub backend keeps the channel
/// negotiated but inert.
pub fn rdp_clipboard_factory<P>(
    proxy: P,
) -> (Box<dyn CliprdrBackendFactory + Send>, Option<RdpClipboardKeepalive>)
where
    P: ClipboardMessageProxy + 'static,
{
    let (factory_tx, factory_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let spawned = std::thread::Builder::new()
        .name("sshboss-rdp-clipboard".to_string())
        .spawn(move || {
            let (factory, _held_clipboard) = create_native_clipboard_factory(proxy);
            if factory_tx.send(factory).is_err() {
                return;
            }
            let _ = stop_rx.recv();
        });
    match spawned {
        Ok(thread) => match factory_rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(factory) => (
                factory,
                Some(RdpClipboardKeepalive { stop: Some(stop_tx), thread: Some(thread) }),
            ),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let _ = stop_tx.send(());
                let _ = thread.join();
                warn!("native clipboard thread exited during setup; clipboard redirection stays inert for this session");
                (ironrdp_cliprdr_native::StubClipboard::new().backend_factory(), None)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // The platform clipboard is taking too long to come up (for
                // example a display server that never answers). Detach the
                // owner thread — its send will fail once the receiver drops
                // and it exits, dropping the clipboard on its own thread —
                // and keep the channel inert rather than blocking the
                // calling async task indefinitely.
                warn!("native clipboard setup timed out; clipboard redirection stays inert for this session");
                (ironrdp_cliprdr_native::StubClipboard::new().backend_factory(), None)
            }
        },
        Err(error) => {
            warn!(%error, "could not start the clipboard thread; clipboard redirection stays inert for this session");
            (ironrdp_cliprdr_native::StubClipboard::new().backend_factory(), None)
        }
    }
}

/// Runs on the clipboard owner thread. The returned factory is `Send`;
/// the platform clipboard object travels back as a type-erased box held by
/// the owner thread's frame for the session's lifetime (it may be `!Send`,
/// e.g. the Windows STA clipboard window state).
fn create_native_clipboard_factory<P>(
    proxy: P,
) -> (Box<dyn CliprdrBackendFactory + Send>, Option<Box<dyn Any>>)
where
    P: ClipboardMessageProxy + 'static,
{
    #[cfg(windows)]
    {
        use ironrdp_cliprdr_native::WinClipboard;
        match WinClipboard::with_file_transfer(proxy, true) {
            Ok(clipboard) => {
                let factory = clipboard.backend_factory();
                return (factory, Some(Box::new(clipboard) as Box<dyn Any>));
            }
            Err(error) => warn!(%error, "Windows clipboard unavailable; clipboard redirection stays inert for this session"),
        }
    }
    #[cfg(target_os = "linux")]
    {
        use ironrdp_cliprdr_native::LinuxClipboard;
        // With no display server there is no OS clipboard to talk to; skip
        // the connection attempt (which can stall for seconds against an
        // unreachable session bus) and degrade to the stub, logged.
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            warn!("no display server detected; clipboard redirection stays inert for this session");
        } else {
            match LinuxClipboard::new(proxy) {
                Ok(clipboard) => {
                    let factory = clipboard.backend_factory();
                    return (factory, Some(Box::new(clipboard) as Box<dyn Any>));
                }
                Err(error) => warn!(%error, "OS clipboard unavailable; clipboard redirection stays inert for this session"),
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        use ironrdp_cliprdr_native::MacClipboard;
        match MacClipboard::new(proxy) {
            Ok(clipboard) => {
                let factory = clipboard.backend_factory();
                return (factory, Some(Box::new(clipboard) as Box<dyn Any>));
            }
            Err(error) => warn!(%error, "OS clipboard unavailable; clipboard redirection stays inert for this session"),
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let _ = &proxy;
    (ironrdp_cliprdr_native::StubClipboard::new().backend_factory(), None)
}

/// The local audio playback backend for RDPSND: real device playback on
/// desktop platforms, a discarding no-op where native audio is unavailable
/// (the second return value reports which one was provided).
pub fn rdp_audio_playback_handler() -> (Box<dyn RdpsndClientHandler>, bool) {
    #[cfg(not(target_os = "android"))]
    {
        (
            Box::new(ironrdp_rdpsnd_native::cpal::RdpsndBackend::with_config(
                ironrdp_rdpsnd_native::cpal::PlaybackConfig::default(),
            )),
            true,
        )
    }
    #[cfg(target_os = "android")]
    {
        (Box::new(ironrdp_rdpsnd::client::NoopRdpsndBackend), false)
    }
}

/// Whether microphone capture can be attempted on this platform.
pub fn rdp_audio_capture_available() -> bool {
    !cfg!(target_os = "android")
}

/// Recreates the microphone capture processor every time the server opens
/// the AUDIO_INPUT dynamic channel, forwarding encoded packets to the
/// session actor.
pub struct RdpAudioCaptureListener {
    // Read only by the capture listener impl, which is compiled out on
    // Android (capture is unavailable there).
    #[allow(dead_code)]
    dvc_tx: mpsc::Sender<Vec<SvcMessage>>,
}

impl RdpAudioCaptureListener {
    pub fn new(dvc_tx: mpsc::Sender<Vec<SvcMessage>>) -> Self {
        Self { dvc_tx }
    }
}

#[cfg(not(target_os = "android"))]
impl ironrdp_dvc::DvcChannelListener for RdpAudioCaptureListener {
    fn channel_name(&self) -> &str {
        ironrdp_rdpeai::CHANNEL_NAME
    }

    fn create(
        &mut self,
        _channel_id: ironrdp_dvc::DynamicChannelId,
    ) -> Option<Box<dyn ironrdp_dvc::DvcClientProcessor>> {
        let tx = self.dvc_tx.clone();
        Some(Box::new(ironrdp_rdpeai::client::RdpeaiClient::new(
            Box::new(ironrdp_rdpsnd_native::RdpeaiCaptureBackend::with_config(
                ironrdp_rdpsnd_native::capture::CaptureConfig {
                    device: ironrdp_rdpsnd_native::DeviceSelector::Default,
                },
            )),
            Box::new(move |_channel_id, messages| {
                if tx.try_send(messages).is_err() {
                    warn!("RDP capture packet dropped: the session queue is full or closed");
                }
                Ok(())
            }),
        )))
    }

    fn is_available(&self) -> bool {
        true
    }
}

#[cfg(target_os = "android")]
impl ironrdp_dvc::DvcChannelListener for RdpAudioCaptureListener {
    fn channel_name(&self) -> &str {
        ironrdp_rdpeai::CHANNEL_NAME
    }

    fn create(
        &mut self,
        _channel_id: ironrdp_dvc::DynamicChannelId,
    ) -> Option<Box<dyn ironrdp_dvc::DvcClientProcessor>> {
        // Microphone capture is unavailable on Android; the listener is
        // never attached there (see `rdp_audio_capture_available`).
        None
    }

    fn is_available(&self) -> bool {
        false
    }
}

/// Build the RDPDR processor for the requested drives, as
/// `(device_id, name, root, read_only)` tuples. Platform backends serve
/// the drives; where a platform has no native backend a no-op backend
/// still announces them.
pub fn rdp_drive_channel(drives: &[(u32, String, PathBuf, bool)]) -> Option<ironrdp_rdpdr::Rdpdr> {
    #[cfg(windows)]
    {
        use ironrdp_rdpdr::backend::RdpdrBackendFactory;
        use ironrdp_rdpdr_native::{RedirectedDrive, WindowsRdpdrBackendFactory};
        let mut redirected = Vec::new();
        for (device_id, name, root, read_only) in drives {
            match RedirectedDrive::new(*device_id, name.clone(), root.clone(), *read_only) {
                Ok(value) => redirected.push(value),
                Err(error) => warn!(%error, "skipping invalid redirected drive '{name}'"),
            }
        }
        match WindowsRdpdrBackendFactory::from_drives(redirected) {
            Ok(factory) => match factory.build_rdpdr_backend() {
                Ok(product) => {
                    let (backend, initial) = product.into_parts();
                    let initial: Vec<(u32, String)> = initial.into_iter().map(|d| d.into_parts()).collect();
                    return Some(ironrdp_rdpdr::Rdpdr::new(backend, "SSHBoss".to_owned()).with_drives(Some(initial)));
                }
                Err(error) => warn!(%error, "RDPDR backend build failed; drives will not be announced"),
            },
            Err(error) => warn!(%error, "RDPDR drive configuration rejected; drives will not be announced"),
        }
        return None;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use ironrdp_rdpdr::backend::RdpdrBackendFactory;
        use ironrdp_rdpdr_native::backend::NixRdpdrBackendFactory;
        // The nix backend resolves every drive beneath one shared base directory.
        let base = drives.first().map(|drive| drive.2.clone()).unwrap_or_default();
        if drives.iter().skip(1).any(|drive| drive.2 != base) {
            warn!("RDPDR on this platform serves all drives from '{}'; additional roots are announced but resolve there", base.display());
        }
        let mut factory = NixRdpdrBackendFactory::new(base.to_string_lossy().into_owned());
        for (device_id, name, _, _) in drives {
            factory = factory.with_drive(*device_id, name.clone());
        }
        return match factory.build_rdpdr_backend() {
            Ok(product) => {
                let (backend, initial) = product.into_parts();
                let initial: Vec<(u32, String)> = initial.into_iter().map(|d| d.into_parts()).collect();
                Some(ironrdp_rdpdr::Rdpdr::new(backend, "SSHBoss".to_owned()).with_drives(Some(initial)))
            }
            Err(error) => {
                warn!(%error, "RDPDR backend build failed; drives will not be announced");
                None
            }
        };
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        warn!("RDPDR has no native backend on this platform; announcing drives with a no-op backend");
        let initial: Vec<(u32, String)> = drives.iter().map(|drive| (drive.0, drive.1.clone())).collect();
        Some(
            ironrdp_rdpdr::Rdpdr::new(Box::new(ironrdp_rdpdr::NoopRdpdrBackend), "SSHBoss".to_owned())
                .with_drives(Some(initial)),
        )
    }
}
