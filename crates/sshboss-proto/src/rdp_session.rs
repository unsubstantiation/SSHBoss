//! Active RDP graphics and input processing for an authenticated connection.
//!
//! The service actor serializes access, bounds queues and owns its lifetime.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ironrdp_cliprdr::backend::ClipboardMessage;
use ironrdp_connector::connection_activation::{ConnectionActivationFactory, ConnectionActivationState};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use ironrdp_pdu::rdp::capability_sets::InputFlags;
use ironrdp_pdu::rdp::multitransport::MultitransportResponsePdu;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_svc::SvcMessage;
use ironrdp_tokio::{single_sequence_step_read, FramedWrite, MovableTokioFramed};
use tokio_rustls::client::TlsStream;
use tracing::{info, warn};

use crate::rdp_connector::{RdpConnection, MAX_RDP_PIXELS};
use crate::rdp_transport::RdpStream;
use crate::ProtoError;

const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_INPUT_BATCH: usize = 64;
/// Bounds one Deactivation-Reactivation Sequence (capabilities exchange plus
/// connection finalization) so a broken server cannot stall the viewer actor.
const REACTIVATION_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_REACTIVATION_STEPS: usize = 64;
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// A complete opaque RGBA framebuffer; contents are sensitive remote data.
/// Owners must not log or retain frames after their viewer closes.
pub struct RdpFrame {
    pub sequence: u64,
    pub width: u16,
    pub height: u16,
    pub pixels: Vec<u8>,
    /// Whether the server's software-rendered pointer is currently drawn
    /// into `pixels`; the viewer hides its local cursor while it is, so
    /// the two do not double up.
    pub cursor_hidden: bool,
}

/// Output from processing one server packet. No output queue is maintained.
pub enum RdpUpdate {
    Frame(RdpFrame),
    NoFrame,
    Closed,
}

/// Outcome of driving one Deactivation-Reactivation Sequence to completion.
enum ReactivationOutcome {
    /// The server reactivated the session at a (possibly new) desktop size.
    Completed,
    /// The server redirected the session mid-sequence; the viewer closes so
    /// a fresh connection can follow the redirection.
    Redirected,
}

/// A complete packet removed from one session's input stream. It must be
/// processed by that same session before reading another packet.
pub struct RdpPacket {
    owner: u64,
    action: ironrdp_pdu::Action,
    bytes: bytes::BytesMut,
    received_at: Option<ironrdp_connector::MonotonicInstant>,
}

pub struct RdpSession {
    framed: MovableTokioFramed<TlsStream<RdpStream>>,
    stage: ActiveStage,
    image: DecodedImage,
    fastpath_input: bool,
    unicode_input: bool,
    user_channel_id: u16,
    io_channel_id: u16,
    share_id: u32,
    activation_factory: ConnectionActivationFactory,
    refresh_rect_support: bool,
    suppress_output_support: bool,
    cursor_hidden: bool,
    sequence: u64,
    healthy: bool,
    packet_pending: bool,
    id: u64,
}

impl RdpSession {
    /// Attach to a previously verified and authenticated connection. Geometry
    /// was checked by the connector before allocating the framebuffer.
    pub fn new(connection: RdpConnection) -> Self {
        let RdpConnection { result, framed, .. } = connection;
        let fastpath_input = result.input_flags.intersects(InputFlags::FASTPATH_INPUT | InputFlags::FASTPATH_INPUT_2);
        let unicode_input = result.input_flags.contains(InputFlags::UNICODE);
        let size = result.desktop_size;
        let user_channel_id = result.user_channel_id;
        let io_channel_id = result.io_channel_id;
        let share_id = result.share_id;
        let activation_factory = result.activation_factory;
        let refresh_rect_support = result.refresh_rect_support;
        let suppress_output_support = result.suppress_output_support;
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
        Self { framed, stage, image, fastpath_input, unicode_input, user_channel_id, io_channel_id, share_id,
               activation_factory, refresh_rect_support, suppress_output_support, cursor_hidden: false,
               sequence: 0, healthy: true, packet_pending: false,
               id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed) }
    }

    /// Read one complete packet. This operation is cancellation-safe; an actor
    /// may select it against queued input without cancelling response writes.
    /// Process the returned packet before sending input or reading another.
    pub async fn read_packet(&mut self) -> Result<RdpPacket, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending { return Err(error("A previous RDP packet has not been processed.")); }
        let (action, bytes) = match self.framed.read_pdu().await {
            Ok(value) => value,
            Err(_) => { self.healthy = false; return Err(error("RDP connection closed while reading.")); }
        };
        self.packet_pending = true;
        Ok(RdpPacket { owner: self.id, action, bytes, received_at: self.framed.last_read_at() })
    }

    /// Process a packet read by this session, including mandatory protocol
    /// responses. Cancelling or failing a response write poisons the session.
    pub async fn process_packet(&mut self, packet: RdpPacket) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if !self.packet_pending || packet.owner != self.id {
            self.healthy = false;
            return Err(error("RDP packet does not belong to this session."));
        }
        self.packet_pending = false;
        self.healthy = false;
        let mut outputs = self.stage.process(&mut self.image, packet.action, &packet.bytes, packet.received_at)
            .map_err(|_| error("Invalid or unsupported RDP graphics packet."))?;
        if self.stage.take_bitmap_recovery_request() {
            // A malformed bitmap was discarded by the stage. Ask the server
            // for a full redraw with whichever recovery PDU it advertised
            // (Suppress Output toggle preferred, Refresh Rect otherwise);
            // when it advertised neither, the session continues and the
            // region repaints with the next ordinary update.
            match self.stage.request_full_redraw(self.image.width(), self.image.height(), self.refresh_rect_support, self.suppress_output_support) {
                Ok(frames) if frames.is_empty() => {
                    warn!("RDP bitmap recovery requested but the server advertised no redraw mechanism; continuing with the last good frame");
                }
                Ok(frames) => {
                    warn!("RDP requested a full redraw after a malformed bitmap; {} recovery frame(s) queued", frames.len());
                    outputs.extend(frames.into_iter().map(ActiveStageOutput::ResponseFrame));
                }
                Err(err) => {
                    warn!(%err, "could not encode the RDP full-redraw recovery request; closing the session");
                    return Err(error("RDP graphics recovery request could not be encoded."));
                }
            }
        }
        self.handle_outputs(outputs).await
    }

    /// Process one packet without multiplexing; do not select this whole
    /// future against input because response writes are not cancellation-safe.
    pub async fn next(&mut self) -> Result<RdpUpdate, ProtoError> {
        let packet = self.read_packet().await?;
        self.process_packet(packet).await
    }

    /// Encode already-validated RDP input. The caller must translate and check
    /// browser events and coordinate bounds before calling this method. Servers
    /// without fast-path input receive standard slow-path input instead.
    /// Cancelling a write poisons the session.
    pub async fn send_input(&mut self, events: &[FastPathInputEvent]) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending { return Err(error("A previous RDP packet has not been processed.")); }
        if events.len() > MAX_INPUT_BATCH { return Err(error("RDP input batch is too large.")); }
        if !self.unicode_input && events.iter().any(|event| matches!(event, FastPathInputEvent::UnicodeKeyboardEvent(..))) {
            return Err(error("The RDP server does not support Unicode keyboard input."));
        }
        self.healthy = false;
        let outputs = if self.fastpath_input {
            self.stage.process_fastpath_input(&mut self.image, events)
                .map_err(|_| error("Could not encode RDP input."))?
        } else if events.is_empty() {
            Vec::new()
        } else {
            let bytes = encode_slowpath_input(self.user_channel_id, self.io_channel_id, self.share_id, events)?;
            let pointer = self.stage.process_input_pointer(&mut self.image, events)
                .map_err(|_| error("Could not update RDP pointer."))?;
            let mut outputs = vec![ActiveStageOutput::ResponseFrame(bytes)];
            outputs.extend(pointer);
            outputs
        };
        self.handle_outputs(outputs).await
    }

    /// Request a new desktop size over the Display Control dynamic channel.
    /// Returns `Ok(true)` when the request frame was written, `Ok(false)`
    /// when the channel is unavailable or not ready yet (logged). Sizes
    /// outside the protocol range are adjusted to the nearest valid size
    /// and logged rather than refused outright, within the session's
    /// existing pixel bound.
    pub async fn resize(&mut self, width: u32, height: u32) -> Result<bool, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending { return Err(error("A previous RDP packet has not been processed.")); }
        if width == 0 || height == 0 {
            warn!("RDP resize requested with a zero dimension ({width}x{height}); ignoring");
            return Ok(false);
        }
        let mut width = width.clamp(200, 8192);
        let height = height.clamp(200, 8192);
        if width % 2 == 1 {
            warn!("RDP resize width {width} is odd; adjusting down to {} per protocol", width - 1);
            width -= 1;
        }
        if width.saturating_mul(height) > MAX_RDP_PIXELS {
            warn!("RDP resize {width}x{height} exceeds the {MAX_RDP_PIXELS}-pixel session bound; ignoring");
            return Ok(false);
        }
        let Some(encoded) = self.stage.encode_resize(width, height, None, None) else {
            warn!("RDP resize to {width}x{height} could not be encoded: Display Control channel unavailable or awaiting server capabilities");
            return Ok(false);
        };
        let bytes = encoded.map_err(|e| {
            warn!("RDP resize to {width}x{height} failed to encode: {e}");
            error("Could not encode RDP resize.")
        })?;
        self.healthy = false;
        match self.handle_outputs(vec![ActiveStageOutput::ResponseFrame(bytes)]).await? {
            RdpUpdate::Closed => Ok(false),
            _ => Ok(true),
        }
    }

    /// Apply one local-clipboard event produced by the native clipboard
    /// backend. Failures are logged and dropped; the session continues.
    pub async fn apply_clipboard(&mut self, event: ClipboardMessage) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending { return Err(error("A previous RDP packet has not been processed.")); }
        let svc_messages = {
            let Some(client) = self.stage.get_svc_processor_mut::<ironrdp_cliprdr::CliprdrClient>() else {
                warn!("local clipboard event arrived but the CLIPRDR channel is not available; dropping it");
                return Ok(RdpUpdate::NoFrame);
            };
            let needs_ready = matches!(
                event,
                ClipboardMessage::SendInitiateFileCopy(_)
                    | ClipboardMessage::SendFormatData(_)
                    | ClipboardMessage::SendInitiatePaste(_)
                    | ClipboardMessage::SendFileContentsResponse(_)
            );
            if needs_ready && !client.is_ready() {
                warn!("local clipboard event dropped: CLIPRDR channel is not ready yet");
                return Ok(RdpUpdate::NoFrame);
            }
            match event {
                ClipboardMessage::SendInitiateCopy(formats) => client.initiate_copy(&formats),
                ClipboardMessage::SendInitiateFileCopy(files) => client.initiate_file_copy(files),
                ClipboardMessage::SendFormatData(response) => client.submit_format_data(response),
                ClipboardMessage::SendInitiatePaste(format) => client.initiate_paste(format),
                ClipboardMessage::SendFileContentsRequest(request) => client.request_file_contents(request),
                ClipboardMessage::SendFileContentsResponse(response) => client.submit_file_contents(response),
                ClipboardMessage::Error(err) => {
                    warn!("clipboard backend reported an error: {err}");
                    return Ok(RdpUpdate::NoFrame);
                }
            }
        };
        let svc_messages = match svc_messages {
            Ok(messages) => messages,
            Err(err) => {
                warn!("local clipboard event could not be encoded for the server: {err}");
                return Ok(RdpUpdate::NoFrame);
            }
        };
        let bytes = match self.stage.process_svc_processor_messages(svc_messages) {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!("local clipboard event could not be framed for the CLIPRDR channel: {err}");
                return Ok(RdpUpdate::NoFrame);
            }
        };
        self.healthy = false;
        self.handle_outputs(vec![ActiveStageOutput::ResponseFrame(bytes)]).await
    }

    /// Flush dynamic-channel messages produced outside the packet loop
    /// (microphone capture packets). Failures are logged and dropped.
    pub async fn apply_dvc_messages(&mut self, messages: Vec<SvcMessage>) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending { return Err(error("A previous RDP packet has not been processed.")); }
        if messages.is_empty() { return Ok(RdpUpdate::NoFrame); }
        let bytes = match self.stage.encode_dvc_messages(messages) {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!("outbound dynamic-channel messages could not be encoded: {err}");
                return Ok(RdpUpdate::NoFrame);
            }
        };
        self.healthy = false;
        self.handle_outputs(vec![ActiveStageOutput::ResponseFrame(bytes)]).await
    }

    /// Translate and send one browser event. The caller owns the translator
    /// per viewer and must not use it after a failed or cancelled write.
    pub async fn send_desktop_input(
        &mut self,
        translator: &mut crate::rdp_input::RdpInputTranslator,
        value: &serde_json::Value,
    ) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending { return Err(error("A previous RDP packet has not been processed.")); }
        let event = crate::kdrive_input::DesktopInputEvent::from_json(value).map_err(|_| error("Invalid RDP input event."))?;
        self.send_desktop_event(translator, &event).await
    }

    /// Translate a previously parsed event, without retaining arbitrary JSON.
    pub async fn send_desktop_event(
        &mut self,
        translator: &mut crate::rdp_input::RdpInputTranslator,
        value: &crate::kdrive_input::DesktopInputEvent,
    ) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending { return Err(error("A previous RDP packet has not been processed.")); }
        if matches!(value, crate::kdrive_input::DesktopInputEvent::Text { .. }) && !self.unicode_input {
            return Err(error("The RDP server does not support Unicode keyboard input."));
        }
        let events = translator.translate(value, self.image.width(), self.image.height())?;
        self.send_input(&events).await
    }

    /// Release held input on focus loss. Large sets are written in bounded
    /// batches; the owner must drop the session if any batch is interrupted.
    pub async fn release_desktop_input(
        &mut self,
        translator: &mut crate::rdp_input::RdpInputTranslator,
    ) -> Result<(), ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending { return Err(error("A previous RDP packet has not been processed.")); }
        let events = translator.release_all();
        for batch in events.chunks(MAX_INPUT_BATCH) { self.send_input(batch).await?; }
        Ok(())
    }

    fn ensure_healthy(&self) -> Result<(), ProtoError> {
        if self.healthy { Ok(()) } else { Err(error("RDP session is closed or interrupted.")) }
    }

    async fn handle_outputs(&mut self, outputs: Vec<ActiveStageOutput>) -> Result<RdpUpdate, ProtoError> {
        let mut changed = false;
        // Response frames encoded before a mid-batch reactivation belong to
        // the previous activation (old share id); they are dropped, since
        // the reactivated server repaints from scratch.
        let mut reactivated = false;
        for output in outputs {
            match output {
                ActiveStageOutput::ResponseFrame(bytes) if !bytes.is_empty() => {
                    if !reactivated {
                        tokio::time::timeout(WRITE_TIMEOUT, self.framed.write_all(&bytes)).await
                            .map_err(|_| error("RDP write timed out."))?
                            .map_err(|_| error("RDP connection closed while writing."))?;
                    }
                }
                ActiveStageOutput::GraphicsUpdate(_) => changed = true,
                ActiveStageOutput::Terminate(_) => return Ok(RdpUpdate::Closed),
                ActiveStageOutput::PointerHidden => self.cursor_hidden = true,
                ActiveStageOutput::PointerDefault => self.cursor_hidden = false,
                ActiveStageOutput::PointerBitmap(_) => {
                    // Unreachable while software pointer rendering is negotiated
                    // (the stage composites pointer bitmaps into the image);
                    // ignore rather than fail the session if a server selects
                    // accelerated pointers anyway.
                    warn!("RDP server sent an accelerated pointer bitmap; ignoring it (software-rendered pointers are negotiated)");
                }
                ActiveStageOutput::PointerPosition { .. } => {
                    // Software rendering moves the composited pointer and
                    // reports the change as a graphics region.
                }
                ActiveStageOutput::MultitransportRequest(request) => {
                    // UDP sidebands are never attached (the transport here is
                    // a single verified TCP/TLS stream, possibly tunnelled
                    // over SSH). Decline explicitly so the server is not
                    // left waiting; the session continues over TCP.
                    warn!(request_id = request.request_id, "RDP server requested a multitransport UDP sideband; declining it and continuing on the TCP transport");
                    match self.stage.encode_multitransport_response(&MultitransportResponsePdu::abort(request.request_id)) {
                        Ok(bytes) if !bytes.is_empty() => {
                            tokio::time::timeout(WRITE_TIMEOUT, self.framed.write_all(&bytes)).await
                                .map_err(|_| error("RDP write timed out."))?
                                .map_err(|_| error("RDP connection closed while writing."))?;
                        }
                        Ok(_) => {}
                        Err(err) => warn!(%err, "could not encode the multitransport decline; continuing on the TCP transport"),
                    }
                }
                ActiveStageOutput::WindowingOrders(_) | ActiveStageOutput::WindowSurfaceUpdates(_) => {
                    warn!("RDP server sent RemoteApp window updates; the desktop viewer does not render separate windows and is ignoring them");
                }
                ActiveStageOutput::DeactivateAll => {
                    // Deactivation-Reactivation Sequence (MS-RDPBCGR 1.3.1.3):
                    // the server re-runs capabilities exchange and connection
                    // finalization on this same transport, possibly at a new
                    // desktop size and share id.
                    info!("RDP server sent Deactivate All; running the Deactivation-Reactivation sequence");
                    match self.run_reactivation().await? {
                        ReactivationOutcome::Completed => {
                            reactivated = true;
                            changed = true;
                        }
                        ReactivationOutcome::Redirected => return Ok(RdpUpdate::Closed),
                    }
                }
                ActiveStageOutput::ServerRedirection(pdu) => {
                    warn!(
                        session_id = pdu.session_id,
                        target = pdu.target_fqdn.as_deref().or(pdu.target_net_address.as_deref()).unwrap_or("(same server)"),
                        "RDP server redirected the established session; closing so the viewer can reconnect to the target"
                    );
                    return Ok(RdpUpdate::Closed);
                }
                _ => {}
            }
        }
        let update = if changed {
            self.sequence = self.sequence.checked_add(1).ok_or_else(|| error("RDP frame sequence exhausted."))?;
            let mut pixels = self.image.data().to_vec();
            // The desktop is opaque; unset alpha in untouched pixels must not
            // make parts of a partially painted desktop transparent.
            for pixel in pixels.chunks_exact_mut(4) { pixel[3] = 255; }
            RdpUpdate::Frame(RdpFrame { sequence: self.sequence, width: self.image.width(), height: self.image.height(), pixels, cursor_hidden: self.cursor_hidden })
        } else {
            RdpUpdate::NoFrame
        };
        self.healthy = true;
        Ok(update)
    }

    /// Drive one Deactivation-Reactivation Sequence over the existing
    /// transport: fresh capabilities exchange and connection finalization,
    /// then rebuild the framebuffer and fast-path processor for the
    /// reactivated session. Static virtual channels (clipboard, audio,
    /// drives) survive inside the stage; only the share id, desktop size,
    /// input flags and pointer settings are renegotiated.
    ///
    /// Bounded in steps and wall time; any failure poisons the session
    /// (the caller has already marked it unhealthy until this returns).
    async fn run_reactivation(&mut self) -> Result<ReactivationOutcome, ProtoError> {
        let mut sequence = self.activation_factory.create();
        let mut buf = ironrdp_pdu::WriteBuf::new();
        let deadline = tokio::time::Instant::now() + REACTIVATION_TIMEOUT;
        for _step in 0..MAX_REACTIVATION_STEPS {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(error("RDP reactivation timed out."));
            }
            let written = match tokio::time::timeout(remaining, single_sequence_step_read(&mut self.framed, &mut sequence, &mut buf)).await {
                Ok(Ok(written)) => written,
                Ok(Err(_)) => return Err(error("RDP reactivation sequence failed.")),
                Err(_) => return Err(error("RDP reactivation timed out.")),
            };
            if written.size().is_some() {
                tokio::time::timeout(WRITE_TIMEOUT, self.framed.write_all(buf.filled())).await
                    .map_err(|_| error("RDP write timed out."))?
                    .map_err(|_| error("RDP connection closed while writing."))?;
            }
            match sequence.connection_activation_state() {
                ConnectionActivationState::Finalized {
                    desktop_size,
                    share_id,
                    input_flags,
                    static_channel_chunk_size,
                    enable_server_pointer,
                    pointer_software_rendering,
                    refresh_rect_support,
                    suppress_output_support,
                    ..
                } => {
                    let pixels = u32::from(desktop_size.width).saturating_mul(u32::from(desktop_size.height));
                    if desktop_size.width == 0 || desktop_size.height == 0 || desktop_size.width > 8192 || desktop_size.height > 8192 || pixels > MAX_RDP_PIXELS {
                        return Err(error("RDP server selected an excessive desktop size during reactivation."));
                    }
                    self.image = DecodedImage::new(PixelFormat::RgbA32, desktop_size.width, desktop_size.height);
                    if !self.stage.reactivate(
                        sequence.io_channel_id(),
                        sequence.user_channel_id(),
                        share_id,
                        enable_server_pointer,
                        pointer_software_rendering,
                        static_channel_chunk_size,
                    ) {
                        return Err(error("RDP reactivation was rejected (invalid static channel chunk size)."));
                    }
                    self.fastpath_input = input_flags.intersects(InputFlags::FASTPATH_INPUT | InputFlags::FASTPATH_INPUT_2);
                    self.unicode_input = input_flags.contains(InputFlags::UNICODE);
                    self.share_id = share_id;
                    self.refresh_rect_support = refresh_rect_support;
                    self.suppress_output_support = suppress_output_support;
                    self.cursor_hidden = false;
                    info!(width = desktop_size.width, height = desktop_size.height, "RDP session reactivated");
                    return Ok(ReactivationOutcome::Completed);
                }
                ConnectionActivationState::Redirected { .. } => {
                    warn!("RDP server redirected the session during reactivation; closing so the viewer can reconnect to the target");
                    return Ok(ReactivationOutcome::Redirected);
                }
                _ => {}
            }
        }
        Err(error("RDP reactivation did not complete."))
    }
}

fn error(message: &str) -> ProtoError { ProtoError::Transport(message.to_owned()) }

/// Encode bounded slow-path input using IronRDP's MCS and share-data framing.
fn encode_slowpath_input(user: u16, channel: u16, share: u32, events: &[FastPathInputEvent]) -> Result<Vec<u8>, ProtoError> {
    use ironrdp_pdu::input::{InputEvent, InputEventPdu, ScanCodePdu, UnicodePdu, SyncPdu};
    use ironrdp_pdu::input::fast_path::KeyboardFlags as FastFlags;
    use ironrdp_pdu::input::scan_code::KeyboardFlags as ScanFlags;
    use ironrdp_pdu::input::unicode::KeyboardFlags as UnicodeFlags;
    use ironrdp_pdu::input::sync::SyncToggleFlags;
    use ironrdp_pdu::rdp::headers::{encode_share_data, ShareDataPdu};
    if events.is_empty() || events.len() > MAX_INPUT_BATCH { return Err(error("Invalid RDP input batch.")); }
    let mut converted = Vec::with_capacity(events.len());
    for event in events {
        converted.push(match *event {
            FastPathInputEvent::KeyboardEvent(flags, code) => {
                let mut slow = if flags.contains(FastFlags::RELEASE) { ScanFlags::RELEASE } else { ScanFlags::DOWN };
                if flags.contains(FastFlags::EXTENDED) { slow |= ScanFlags::EXTENDED; }
                if flags.contains(FastFlags::EXTENDED1) { slow |= ScanFlags::EXTENDED_1; }
                InputEvent::ScanCode(ScanCodePdu { flags: slow, key_code: u16::from(code) })
            }
            FastPathInputEvent::UnicodeKeyboardEvent(flags, code) => {
                if flags.intersects(FastFlags::EXTENDED | FastFlags::EXTENDED1) { return Err(error("Unsupported RDP Unicode input flags.")); }
                let slow = if flags.contains(FastFlags::RELEASE) { UnicodeFlags::RELEASE } else { UnicodeFlags::empty() };
                InputEvent::Unicode(UnicodePdu { flags: slow, unicode_code: code })
            }
            FastPathInputEvent::MouseEvent(mouse) => InputEvent::Mouse(mouse),
            FastPathInputEvent::MouseEventEx(mouse) => InputEvent::MouseX(mouse),
            FastPathInputEvent::MouseEventRel(mouse) => InputEvent::MouseRel(mouse),
            FastPathInputEvent::SyncEvent(flags) => InputEvent::Sync(SyncPdu { flags: SyncToggleFlags::from_bits_retain(u32::from(flags.bits())) }),
            FastPathInputEvent::QoeEvent(_) => return Err(error("Unsupported RDP input event.")),
        });
    }
    let mut out = ironrdp_pdu::WriteBuf::new();
    encode_share_data(user, channel, share, ShareDataPdu::Input(InputEventPdu(converted)), &mut out)
        .map_err(|_| error("Could not encode slow-path RDP input."))?;
    Ok(out.filled().to_vec())
}

#[cfg(test)]
mod slow_input_tests {
    use super::*;
    use ironrdp_pdu::input::{InputEvent, fast_path::KeyboardFlags, scan_code::KeyboardFlags as ScanFlags};
    use ironrdp_pdu::rdp::headers::{ShareControlHeader, ShareControlPdu, ShareDataPdu};
    use ironrdp_pdu::{decode, mcs, x224::X224};

    #[test]
    fn slow_path_encodes_routed_press_and_release() {
        let mouse = ironrdp_pdu::input::MousePdu {
            flags: ironrdp_pdu::input::mouse::PointerFlags::MOVE,
            number_of_wheel_rotation_units: 0, x_position: 42, y_position: 73,
        };
        let events = [
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED, 0x1d),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE, 0x1d),
            FastPathInputEvent::MouseEvent(mouse),
        ];
        let encoded = encode_slowpath_input(1002, 1003, 0x10000, &events).unwrap();
        let X224(request) = decode::<X224<mcs::SendDataRequest<'_>>>(&encoded).unwrap();
        assert_eq!((request.initiator_id, request.channel_id), (1002, 1003));
        let header = decode::<ShareControlHeader>(&request.user_data).unwrap();
        assert_eq!(header.share_id, 0x10000);
        let ShareControlPdu::Data(data) = header.share_control_pdu else { panic!("not share data") };
        let ShareDataPdu::Input(input) = data.share_data_pdu else { panic!("not input") };
        let [InputEvent::ScanCode(down), InputEvent::ScanCode(up), InputEvent::Mouse(pointer)] = input.0.as_slice() else { panic!("unexpected input") };
        assert_eq!(down.key_code, 0x1d);
        assert_eq!(down.flags, ScanFlags::DOWN | ScanFlags::EXTENDED);
        assert_eq!(up.flags, ScanFlags::RELEASE | ScanFlags::EXTENDED);
        assert_eq!(*pointer, mouse);
    }
}
