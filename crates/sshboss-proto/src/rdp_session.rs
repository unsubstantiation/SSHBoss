//! Active RDP graphics and input processing for an authenticated connection.
//!
//! This is an in-process primitive, not a service endpoint or viewer. The
//! owner must serialize access, bound queues, and close it with the owning tab.

use std::time::Duration;

use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use ironrdp_pdu::rdp::capability_sets::InputFlags;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{FramedWrite, MovableTokioFramed};
use tokio_rustls::client::TlsStream;

use crate::rdp_connector::RdpConnection;
use crate::rdp_transport::RdpStream;
use crate::ProtoError;

const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_INPUT_BATCH: usize = 64;

/// A complete opaque RGBA framebuffer; contents are sensitive remote data.
/// Owners must not log or retain frames after their viewer closes.
pub struct RdpFrame {
    pub sequence: u64,
    pub width: u16,
    pub height: u16,
    pub pixels: Vec<u8>,
}

/// Output from processing one server packet. No output queue is maintained.
pub enum RdpUpdate {
    Frame(RdpFrame),
    NoFrame,
    Closed,
}

pub struct RdpSession {
    framed: MovableTokioFramed<TlsStream<RdpStream>>,
    stage: ActiveStage,
    image: DecodedImage,
    fastpath_input: bool,
    sequence: u64,
    healthy: bool,
}

impl RdpSession {
    /// Attach to a previously verified and authenticated connection. Geometry
    /// was checked by the connector before allocating the framebuffer.
    pub fn new(connection: RdpConnection) -> Self {
        let RdpConnection { result, framed } = connection;
        let fastpath_input = result.input_flags.intersects(InputFlags::FASTPATH_INPUT | InputFlags::FASTPATH_INPUT_2);
        let size = result.desktop_size;
        let image = DecodedImage::new(PixelFormat::RgbA32, size.width, size.height);
        let stage = ActiveStageBuilder {
            static_channels: result.static_channels,
            user_channel_id: result.user_channel_id,
            io_channel_id: result.io_channel_id,
            message_channel_id: result.message_channel_id,
            share_id: result.share_id,
            compression_type: result.compression_type,
            enable_server_pointer: result.enable_server_pointer,
            pointer_software_rendering: result.pointer_software_rendering,
        }.build();
        Self { framed, stage, image, fastpath_input, sequence: 0, healthy: true }
    }

    /// Process one server packet. Reading is cancellation-safe, permitting an
    /// owner to select between incoming frames and input. If a response write
    /// is cancelled or fails, this session becomes unusable and must be dropped.
    pub async fn next(&mut self) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        let (action, packet) = match self.framed.read_pdu().await {
            Ok(value) => value,
            Err(_) => { self.healthy = false; return Err(error("RDP connection closed while reading.")); }
        };
        self.healthy = false;
        let outputs = self.stage.process(&mut self.image, action, &packet, self.framed.last_read_at())
            .map_err(|_| error("Invalid or unsupported RDP graphics packet."))?;
        if self.stage.take_bitmap_recovery_request() {
            return Err(error("RDP graphics recovery is not supported."));
        }
        self.handle_outputs(outputs).await
    }

    /// Encode already-validated RDP input. The caller must translate and check
    /// browser events and coordinate bounds before calling this method. Fast
    /// path input is refused if the server did not advertise it; slow-path
    /// fallback is not yet implemented. Cancelling a write poisons the session.
    pub async fn send_input(&mut self, events: &[FastPathInputEvent]) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if !self.fastpath_input { return Err(error("Server does not support fast-path RDP input.")); }
        if events.len() > MAX_INPUT_BATCH { return Err(error("RDP input batch is too large.")); }
        self.healthy = false;
        let outputs = self.stage.process_fastpath_input(&mut self.image, events)
            .map_err(|_| error("Could not encode RDP input."))?;
        self.handle_outputs(outputs).await
    }

    /// Translate and send one browser event. The caller owns the translator
    /// per viewer and must not use it after a failed or cancelled write.
    pub async fn send_desktop_input(
        &mut self,
        translator: &mut crate::rdp_input::RdpInputTranslator,
        value: &serde_json::Value,
    ) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if !self.fastpath_input { return Err(error("Server does not support fast-path RDP input.")); }
        let events = translator.translate_json(value, self.image.width(), self.image.height())?;
        self.send_input(&events).await
    }

    /// Release held input on focus loss. Large sets are written in bounded
    /// batches; the owner must drop the session if any batch is interrupted.
    pub async fn release_desktop_input(
        &mut self,
        translator: &mut crate::rdp_input::RdpInputTranslator,
    ) -> Result<(), ProtoError> {
        self.ensure_healthy()?;
        if !self.fastpath_input { return Err(error("Server does not support fast-path RDP input.")); }
        let events = translator.release_all();
        for batch in events.chunks(MAX_INPUT_BATCH) { self.send_input(batch).await?; }
        Ok(())
    }

    fn ensure_healthy(&self) -> Result<(), ProtoError> {
        if self.healthy { Ok(()) } else { Err(error("RDP session is closed or interrupted.")) }
    }

    async fn handle_outputs(&mut self, outputs: Vec<ActiveStageOutput>) -> Result<RdpUpdate, ProtoError> {
        let mut changed = false;
        for output in outputs {
            match output {
                ActiveStageOutput::ResponseFrame(bytes) if !bytes.is_empty() => {
                    tokio::time::timeout(WRITE_TIMEOUT, self.framed.write_all(&bytes)).await
                        .map_err(|_| error("RDP write timed out."))?
                        .map_err(|_| error("RDP connection closed while writing."))?;
                }
                ActiveStageOutput::GraphicsUpdate(_) => changed = true,
                ActiveStageOutput::Terminate(_) => return Ok(RdpUpdate::Closed),
                // Do not follow a server-selected target or silently show a
                // stale desktop after activation or geometry changes.
                ActiveStageOutput::DeactivateAll | ActiveStageOutput::ServerRedirection(_) |
                ActiveStageOutput::MultitransportRequest(_) | ActiveStageOutput::WindowingOrders(_) |
                ActiveStageOutput::WindowSurfaceUpdates(_) => return Err(error("Unsupported RDP session transition.")),
                _ => {}
            }
        }
        let update = if changed {
            self.sequence = self.sequence.checked_add(1).ok_or_else(|| error("RDP frame sequence exhausted."))?;
            let mut pixels = self.image.data().to_vec();
            // The desktop is opaque; unset alpha in untouched pixels must not
            // make parts of a partially painted desktop transparent.
            for pixel in pixels.chunks_exact_mut(4) { pixel[3] = 255; }
            RdpUpdate::Frame(RdpFrame { sequence: self.sequence, width: self.image.width(), height: self.image.height(), pixels })
        } else {
            RdpUpdate::NoFrame
        };
        self.healthy = true;
        Ok(update)
    }
}

fn error(message: &str) -> ProtoError { ProtoError::Transport(message.to_owned()) }
