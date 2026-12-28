//! Active RDP graphics and input processing for an authenticated connection.
//!
//! The service actor serializes access, bounds queues and owns its lifetime.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ironrdp_cliprdr::backend::ClipboardMessage;
use ironrdp_connector::connection_activation::{ConnectionActivationFactory, ConnectionActivationState};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use ironrdp_pdu::rdp::capability_sets::InputFlags;
use ironrdp_dvc::pdu::SoftSyncTunnelType;
use ironrdp_pdu::rdp::multitransport::{MultitransportRequestPdu, MultitransportResponsePdu, RequestedProtocol};
use ironrdp_pdu::window::{ShowState, WindowOrderBody, WindowingOrder};
use ironrdp_rdpeudp_tokio::UdpTransport;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_svc::SvcMessage;
use ironrdp_tokio::{single_sequence_step_read, FramedWrite, MovableTokioFramed};
use tracing::{info, trace, warn};

use crate::rdp_connector::{bootstrap_udp_transport, RdpConnection, RdpUdpBootstrap, UDP_BOOTSTRAP_TIMEOUT, MAX_RDP_PIXELS};
use crate::rdp_transport::RdpSessionStream;
use crate::ProtoError;

const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_INPUT_BATCH: usize = 64;
/// Bounds one Deactivation-Reactivation Sequence (capabilities exchange plus
/// connection finalization) so a broken server cannot stall the viewer actor.
const REACTIVATION_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_REACTIVATION_STEPS: usize = 64;
/// Bounds RemoteApp window state kept for compositing: number of windows and
/// their total presented surface pixels.
const MAX_REMOTE_WINDOWS: usize = 64;
const MAX_REMOTE_SURFACE_PIXELS: u64 = 16 * 1024 * 1024;
/// Background painted behind RemoteApp windows (there is no desktop).
const REMOTE_APP_BACKGROUND: [u8; 4] = [43, 43, 43, 255];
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

/// One unit of inbound work selected by the service actor: either a primary
/// transport packet to process, or one multitransport tunnel payload.
pub enum RdpReadEvent {
    Packet(RdpPacket),
    Udp(Vec<u8>),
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

/// One RemoteApp window's server-sent state and presented pixels, kept so
/// the session can composite every window into the viewer surface.
#[derive(Clone)]
struct RemoteAppWindow {
    /// Client-area origin in desktop coordinates.
    client_offset: Option<(i32, i32)>,
    /// Client-area size in pixels.
    client_size: Option<(u32, u32)>,
    /// False while the server reports the window hidden or minimized.
    visible: bool,
    /// Server stacking order: larger values paint on top.
    z_order: u64,
    /// Presented surface pixels (RGBA, row-major), sized by the next fields.
    surface: Vec<u8>,
    surface_width: u32,
    surface_height: u32,
}

impl Default for RemoteAppWindow {
    fn default() -> Self {
        Self {
            client_offset: None,
            client_size: None,
            visible: true,
            z_order: 0,
            surface: Vec::new(),
            surface_width: 0,
            surface_height: 0,
        }
    }
}

/// Blit one tightly packed RGBA region into a row-major RGBA surface,
/// clipping to the surface bounds. Malformed regions are ignored.
fn blit_region_into_surface(surface: &mut [u8], surface_width: u32, surface_height: u32,
                            left: u32, top: u32, width: u32, height: u32, data: &[u8]) {
    if surface.len() != (surface_width as usize) * (surface_height as usize) * 4
        || width == 0 || height == 0
        || data.len() != (width as usize) * (height as usize) * 4 {
        return;
    }
    let copy_width = width.min(surface_width.saturating_sub(left));
    let copy_height = height.min(surface_height.saturating_sub(top));
    if copy_width == 0 || copy_height == 0 { return; }
    let row_bytes = (copy_width * 4) as usize;
    for row in 0..copy_height {
        let src_start = (row * width * 4) as usize;
        let dst_start = ((top + row) * surface_width + left) as usize * 4;
        surface[dst_start..dst_start + row_bytes].copy_from_slice(&data[src_start..src_start + row_bytes]);
    }
}

/// Paint one window's presented surface onto the framebuffer at its
/// client-area offset, clipped to the framebuffer, the client area and the
/// surface. Pixels blend over what is already painted by their alpha.
fn blit_window_onto(framebuffer: &mut [u8], fb_width: i32, fb_height: i32, window: &RemoteAppWindow) {
    let (Some((origin_x, origin_y)), Some((client_width, client_height))) =
        (window.client_offset, window.client_size) else { return; };
    if window.surface_width == 0 || window.surface_height == 0 || window.surface.is_empty() {
        return;
    }
    let dst_left = origin_x.max(0);
    let dst_top = origin_y.max(0);
    let dst_right = origin_x.saturating_add(client_width as i32).min(fb_width);
    let dst_bottom = origin_y.saturating_add(client_height as i32).min(fb_height);
    if dst_right <= dst_left || dst_bottom <= dst_top { return; }
    let src_left = (dst_left - origin_x) as u32;
    let src_top = (dst_top - origin_y) as u32;
    let copy_width = ((dst_right - dst_left) as u32)
        .min(client_width)
        .min(window.surface_width.saturating_sub(src_left));
    let copy_height = ((dst_bottom - dst_top) as u32)
        .min(client_height)
        .min(window.surface_height.saturating_sub(src_top));
    if copy_width == 0 || copy_height == 0 { return; }
    let row_bytes = (copy_width * 4) as usize;
    for row in 0..copy_height {
        let src_start = (((src_top + row) * window.surface_width + src_left) * 4) as usize;
        let dst_start = (((dst_top as u32 + row) * fb_width as u32 + dst_left as u32) * 4) as usize;
        let src_row = &window.surface[src_start..src_start + row_bytes];
        let dst_row = &mut framebuffer[dst_start..dst_start + row_bytes];
        for (src_pixel, dst_pixel) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
            match src_pixel[3] {
                255 => dst_pixel.copy_from_slice(src_pixel),
                0 => {}
                alpha => {
                    let alpha = u32::from(alpha);
                    for channel in 0..3 {
                        dst_pixel[channel] =
                            ((u32::from(src_pixel[channel]) * alpha
                                + u32::from(dst_pixel[channel]) * (255 - alpha)) / 255) as u8;
                    }
                    dst_pixel[3] = 255;
                }
            }
        }
    }
}

pub struct RdpSession {
    framed: MovableTokioFramed<RdpSessionStream>,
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
    /// A multitransport payload was read but not yet processed.
    udp_pending: bool,
    /// Established reliable-UDP tunnel transport, when the server accepted
    /// the multitransport sideband (finalization or a late request).
    udp_transport: Option<UdpTransport>,
    /// Bootstrap parameters for honoring a late multitransport request.
    udp_bootstrap: Option<RdpUdpBootstrap>,
    /// Multitransport protocols already attempted; duplicates are refused.
    attempted_protocols: Vec<RequestedProtocol>,
    /// One tunnel payload buffered while its Soft-Sync request is still in
    /// flight over the primary transport (the server may send on UDP first).
    pending_udp_payload: Option<Vec<u8>>,
    id: u64,
    /// RemoteApp mode was requested by the saved site or open options.
    remote_app_requested: bool,
    /// RemoteApp windows are being composited (requested and negotiated).
    remote_app: bool,
    windows: HashMap<u32, RemoteAppWindow>,
    window_z_counter: u64,
    /// Composited RemoteApp framebuffer (desktop-sized RGBA); empty in
    /// desktop sessions, where frames come from the stage image.
    composite: Vec<u8>,
}

impl RdpSession {
    /// Attach to a previously verified and authenticated connection. Geometry
    /// was checked by the connector before allocating the framebuffer.
    pub fn new(connection: RdpConnection) -> Self {
        let RdpConnection {
            result, framed, remote_app: remote_app_requested,
            udp_transport, udp_bootstrap, udp_attempted: attempted_protocols, ..
        } = connection;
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
        let remote_app = remote_app_requested && result.window_support_level.is_some();
        let mut stage = ActiveStageBuilder {
            static_channels: result.static_channels,
            user_channel_id: result.user_channel_id,
            io_channel_id: result.io_channel_id,
            message_channel_id: result.message_channel_id,
            share_id: result.share_id,
            compression_type: result.compression_type,
            enable_server_pointer: result.enable_server_pointer,
            pointer_software_rendering: result.pointer_software_rendering,
        }.build();
        if remote_app {
            stage.set_window_support_level(result.window_support_level);
        }
        let composite = if remote_app {
            let mut buffer = vec![0u8; (size.width as usize) * (size.height as usize) * 4];
            for pixel in buffer.chunks_exact_mut(4) {
                pixel.copy_from_slice(&REMOTE_APP_BACKGROUND);
            }
            buffer
        } else {
            Vec::new()
        };
        let mut udp_transport = udp_transport;
        if udp_transport.is_some() {
            // The Initiate Multitransport Response was already sent during
            // finalization; mark the tunnel available for Soft-Sync routing
            // from the start. Without the DRDYNVC container it cannot be
            // enabled — drop the sideband and continue over TCP.
            if let Err(err) = stage.enable_reliable_udp_dvc_tunnel() {
                warn!(%err, "could not enable the multitransport tunnel; continuing on the TCP transport");
                udp_transport = None;
            }
        }
        Self { framed, stage, image, fastpath_input, unicode_input, user_channel_id, io_channel_id, share_id,
               activation_factory, refresh_rect_support, suppress_output_support, cursor_hidden: false,
               sequence: 0, healthy: true, packet_pending: false, udp_pending: false,
               udp_transport, udp_bootstrap, attempted_protocols, pending_udp_payload: None,
               id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
               remote_app_requested, remote_app, windows: HashMap::new(), window_z_counter: 0, composite }
    }

    /// Read one complete packet. This operation is cancellation-safe; an actor
    /// may select it against queued input without cancelling response writes.
    /// Process the returned packet before sending input or reading another.
    pub async fn read_packet(&mut self) -> Result<RdpPacket, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending || self.udp_pending { return Err(error("A previous RDP packet has not been processed.")); }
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
        outputs.extend(self.bitmap_recovery_outputs()?);
        self.handle_outputs(outputs).await
    }

    /// When the stage discarded a malformed bitmap it queues a recovery
    /// request: ask the server for a full redraw with whichever recovery PDU
    /// it advertised (Suppress Output toggle preferred, Refresh Rect
    /// otherwise). When it advertised neither, no frames are produced and
    /// the region repaints with the next ordinary update. Shared by the TCP
    /// and multitransport-tunnel packet paths.
    fn bitmap_recovery_outputs(&mut self) -> Result<Vec<ActiveStageOutput>, ProtoError> {
        if !self.stage.take_bitmap_recovery_request() {
            return Ok(Vec::new());
        }
        match self.stage.request_full_redraw(self.image.width(), self.image.height(), self.refresh_rect_support, self.suppress_output_support) {
            Ok(frames) if frames.is_empty() => {
                warn!("RDP bitmap recovery requested but the server advertised no redraw mechanism; continuing with the last good frame");
                Ok(Vec::new())
            }
            Ok(frames) => {
                warn!("RDP requested a full redraw after a malformed bitmap; {} recovery frame(s) queued", frames.len());
                Ok(frames.into_iter().map(ActiveStageOutput::ResponseFrame).collect())
            }
            Err(err) => {
                warn!(%err, "could not encode the RDP full-redraw recovery request; closing the session");
                Err(error("RDP graphics recovery request could not be encoded."))
            }
        }
    }

    /// Read the next inbound event from either transport. This operation is
    /// cancellation-safe: the actor may select it against queued input
    /// without cancelling response writes. Tunnel payloads received before
    /// the server's Soft-Sync request switches a channel onto the tunnel
    /// are buffered (one payload) and surface here once the tunnel is in
    /// use; while one is buffered the tunnel is not polled, so further
    /// payloads stay ordered inside the transport.
    pub async fn read_event(&mut self) -> Result<RdpReadEvent, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending || self.udp_pending {
            return Err(error("A previous RDP packet has not been processed."));
        }
        if self.pending_udp_payload.is_some() && self.stage.reliable_udp_dvc_tunnel_in_use() {
            self.udp_pending = true;
            return Ok(RdpReadEvent::Udp(self.pending_udp_payload.take().expect("payload present")));
        }
        loop {
            tokio::select! {
                result = self.framed.read_pdu() => {
                    let (action, bytes) = match result {
                        Ok(value) => value,
                        Err(_) => {
                            self.healthy = false;
                            return Err(error("RDP connection closed while reading."));
                        }
                    };
                    self.packet_pending = true;
                    return Ok(RdpReadEvent::Packet(RdpPacket {
                        owner: self.id, action, bytes, received_at: self.framed.last_read_at(),
                    }));
                }
                message = async {
                    match (self.udp_transport.as_mut(), self.pending_udp_payload.is_none()) {
                        (Some(transport), true) => transport.recv().await,
                        _ => std::future::pending().await,
                    }
                } => {
                    match message {
                        None => {
                            if self.stage.reliable_udp_dvc_tunnel_in_use() {
                                self.healthy = false;
                                return Err(error("Reliable UDP multitransport tunnel closed."));
                            }
                            // The tunnel closed before any Soft-Sync switch:
                            // drop the sideband and continue on TCP.
                            self.udp_transport = None;
                            if let Err(err) = self.stage.disable_reliable_udp_dvc_tunnel() {
                                warn!(%err, "could not disable the reliable UDP tunnel after it closed");
                            }
                            warn!("Reliable UDP tunnel closed before Soft-Sync; continuing with the TCP transport");
                            continue;
                        }
                        Some(payload) if payload.is_empty() => {
                            trace!("ignoring reliable UDP tunnel PDU without higher-layer data");
                            continue;
                        }
                        Some(payload) => {
                            self.udp_pending = true;
                            return Ok(RdpReadEvent::Udp(payload));
                        }
                    }
                }
            }
        }
    }

    /// Process one multitransport tunnel payload read by this session,
    /// including mandatory protocol responses. Payloads arriving before the
    /// tunnel is in use are buffered for [`Self::read_event`] to redeliver
    /// once Soft-Sync switches a channel onto the tunnel. Cancelling or
    /// failing a response write poisons the session.
    pub async fn process_udp_message(&mut self, payload: Vec<u8>) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if !self.udp_pending || self.packet_pending {
            self.healthy = false;
            return Err(error("RDP packet does not belong to this session."));
        }
        self.udp_pending = false;
        if !self.stage.reliable_udp_dvc_tunnel_in_use() {
            // The server sent on the tunnel before its Soft-Sync request
            // arrived over the primary transport; buffer the payload.
            self.pending_udp_payload = Some(payload);
            return Ok(RdpUpdate::NoFrame);
        }
        self.healthy = false;
        let (batch, mut outputs) = self.stage
            .process_dvc_tunnel(&mut self.image, SoftSyncTunnelType::RELIABLE_UDP, &payload)
            .map_err(|_| error("Invalid multitransport tunnel data."))?;
        outputs.extend(self.bitmap_recovery_outputs()?);
        // Dynamic-channel responses travel on the transport Soft-Sync
        // selected for their channel, ahead of the associated outputs.
        self.route_dvc_batch(batch).await?;
        self.handle_outputs(outputs).await
    }

    /// Send one dynamic-channel batch over the transport Soft-Sync selected
    /// for its channel: unframed over the reliable UDP tunnel, or framed
    /// over the primary TCP/TLS stream. The caller owns session health: a
    /// failed write leaves `healthy` false.
    async fn route_dvc_batch(&mut self, batch: ironrdp_dvc::DvcMessageBatch) -> Result<(), ProtoError> {
        let channel_id = batch.channel_id();
        if self.stage.dvc_tunnel_for_channel(channel_id) == Some(SoftSyncTunnelType::RELIABLE_UDP) {
            let transport = self.udp_transport.as_ref()
                .ok_or_else(|| error("Reliable UDP tunnel is unavailable for a Soft-Sync channel."))?;
            for message in batch.into_messages() {
                let payload = message.encode_unframed_pdu()
                    .map_err(|_| error("Could not encode multitransport tunnel data."))?;
                tokio::time::timeout(WRITE_TIMEOUT, transport.send(payload)).await
                    .map_err(|_| error("RDP multitransport write timed out."))?
                    .map_err(|_| error("Reliable UDP tunnel closed while writing."))?;
            }
            return Ok(());
        }
        let bytes = self.stage.encode_dvc_messages(batch.into_messages())
            .map_err(|_| error("Could not encode dynamic-channel response."))?;
        if !bytes.is_empty() {
            tokio::time::timeout(WRITE_TIMEOUT, self.framed.write_all(&bytes)).await
                .map_err(|_| error("RDP write timed out."))?
                .map_err(|_| error("RDP connection closed while writing."))?;
        }
        Ok(())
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
        if self.packet_pending || self.udp_pending { return Err(error("A previous RDP packet has not been processed.")); }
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
        if self.packet_pending || self.udp_pending { return Err(error("A previous RDP packet has not been processed.")); }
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
        let Some(prepared) = self.stage.prepare_resize(width, height, None, None) else {
            warn!("RDP resize to {width}x{height} could not be encoded: Display Control channel unavailable or awaiting server capabilities");
            return Ok(false);
        };
        let batch = prepared.map_err(|e| {
            warn!("RDP resize to {width}x{height} failed to encode: {e}");
            error("Could not encode RDP resize.")
        })?;
        self.healthy = false;
        // Route over whichever transport Soft-Sync selected for the Display
        // Control channel (TCP normally, the reliable UDP tunnel when the
        // server switched it). A failed write poisons the session.
        self.route_dvc_batch(batch).await?;
        self.healthy = true;
        Ok(true)
    }

    /// Apply one local-clipboard event produced by the native clipboard
    /// backend. Failures are logged and dropped; the session continues.
    pub async fn apply_clipboard(&mut self, event: ClipboardMessage) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending || self.udp_pending { return Err(error("A previous RDP packet has not been processed.")); }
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
    /// (microphone capture packets) for one channel. When the server
    /// Soft-Sync'd that channel onto the reliable-UDP tunnel, messages go
    /// out as unframed tunnel PDUs (the same routing inbound batches
    /// use); otherwise they take the TCP-framed path. Failures are
    /// logged and dropped.
    pub async fn apply_dvc_messages(&mut self, channel_id: u32, messages: Vec<SvcMessage>) -> Result<RdpUpdate, ProtoError> {
        self.ensure_healthy()?;
        if self.packet_pending || self.udp_pending { return Err(error("A previous RDP packet has not been processed.")); }
        if messages.is_empty() { return Ok(RdpUpdate::NoFrame); }
        if self.stage.dvc_tunnel_for_channel(channel_id) == Some(SoftSyncTunnelType::RELIABLE_UDP) {
            let Some(transport) = self.udp_transport.as_ref() else {
                warn!("outbound dynamic-channel messages dropped: channel {channel_id} is tunneled but the UDP transport is unavailable");
                return Ok(RdpUpdate::NoFrame);
            };
            // Encode every message to owned bytes first: SvcMessage is
            // not Sync, so references to it must not live across awaits
            // (this future has to stay Send for the bridge driver).
            let mut payloads = Vec::with_capacity(messages.len());
            for message in &messages {
                match message.encode_unframed_pdu() {
                    Ok(payload) => payloads.push(payload),
                    Err(err) => {
                        warn!("outbound dynamic-channel message could not be encoded for the tunnel: {err}");
                        return Ok(RdpUpdate::NoFrame);
                    }
                }
            }
            drop(messages);
            for payload in payloads {
                match tokio::time::timeout(WRITE_TIMEOUT, transport.send(payload)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => {
                        warn!("outbound dynamic-channel messages dropped: reliable UDP tunnel closed while writing");
                        return Ok(RdpUpdate::NoFrame);
                    }
                    Err(_) => {
                        warn!("outbound dynamic-channel messages dropped: reliable UDP tunnel write timed out");
                        return Ok(RdpUpdate::NoFrame);
                    }
                }
            }
            return Ok(RdpUpdate::NoFrame);
        }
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
        if self.packet_pending || self.udp_pending { return Err(error("A previous RDP packet has not been processed.")); }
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
        if self.packet_pending || self.udp_pending { return Err(error("A previous RDP packet has not been processed.")); }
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
        if self.packet_pending || self.udp_pending { return Err(error("A previous RDP packet has not been processed.")); }
        let events = translator.release_all();
        for batch in events.chunks(MAX_INPUT_BATCH) { self.send_input(batch).await?; }
        Ok(())
    }

    fn ensure_healthy(&self) -> Result<(), ProtoError> {
        if self.healthy { Ok(()) } else { Err(error("RDP session is closed or interrupted.")) }
    }

    async fn handle_outputs(&mut self, outputs: Vec<ActiveStageOutput>) -> Result<RdpUpdate, ProtoError> {
        let mut changed = false;
        let mut windows_changed = false;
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
                    self.handle_multitransport_request(request).await?;
                }
                ActiveStageOutput::WindowingOrders(orders) => {
                    if self.remote_app {
                        self.apply_windowing_orders(orders);
                        windows_changed = true;
                    }
                }
                ActiveStageOutput::WindowSurfaceUpdates(updates) => {
                    if self.remote_app {
                        self.apply_window_surfaces(updates);
                        windows_changed = true;
                    }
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
        if windows_changed && self.remote_app {
            self.recomposite_windows();
            changed = true;
        }
        let update = if changed {
            self.sequence = self.sequence.checked_add(1).ok_or_else(|| error("RDP frame sequence exhausted."))?;
            let mut pixels = if self.remote_app { self.composite.clone() } else { self.image.data().to_vec() };
            // The desktop is opaque; unset alpha in untouched pixels must not
            // make parts of a partially painted desktop transparent.
            for pixel in pixels.chunks_exact_mut(4) { pixel[3] = 255; }
            RdpUpdate::Frame(RdpFrame { sequence: self.sequence, width: self.image.width(), height: self.image.height(), pixels, cursor_hidden: self.cursor_hidden && !self.remote_app })
        } else {
            RdpUpdate::NoFrame
        };
        self.healthy = true;
        Ok(update)
    }

    /// Handle a mid-session Initiate Multitransport Request. When no UDP
    /// sideband was advertised for this connection (indirect route, standard
    /// security, or no dynamic channels), decline explicitly so the server
    /// is not left waiting; the session continues over TCP. Otherwise
    /// bootstrap the reliable UDP tunnel (each protocol once), report the
    /// outcome, and only then mark the tunnel available for Soft-Sync
    /// routing. Bootstrap failures never fail the session.
    async fn handle_multitransport_request(&mut self, request: MultitransportRequestPdu) -> Result<(), ProtoError> {
        let Some(bootstrap) = self.udp_bootstrap.clone() else {
            warn!(request_id = request.request_id, "RDP server requested a multitransport UDP sideband; declining it and continuing on the TCP transport");
            let response = MultitransportResponsePdu::abort(request.request_id);
            return self.write_multitransport_response(&response).await;
        };
        if self.attempted_protocols.contains(&request.requested_protocol) {
            warn!(request_id = request.request_id, requested_protocol = ?request.requested_protocol, "Rejecting duplicate multitransport request");
            return self.write_multitransport_outcome(
                ironrdp_connector::MultitransportResult::Failure(MultitransportResponsePdu::E_ABORT),
                request.request_id,
            ).await;
        }
        self.attempted_protocols.push(request.requested_protocol);
        let established = match tokio::time::timeout(UDP_BOOTSTRAP_TIMEOUT, bootstrap_udp_transport(request.clone(), bootstrap)).await {
            Ok(Ok(transport)) => Some(transport),
            Ok(Err(error)) => {
                warn!(request_id = request.request_id, %error, "Reliable UDP bootstrap failed; continuing with TCP");
                None
            }
            Err(_) => {
                warn!(request_id = request.request_id, "Reliable UDP bootstrap timed out; continuing with TCP");
                None
            }
        };
        // Soft-Sync was advertised with the sideband, so the server always
        // expects a response PDU for this request.
        let outcome = if established.is_some() {
            ironrdp_connector::MultitransportResult::Success
        } else {
            ironrdp_connector::MultitransportResult::Failure(MultitransportResponsePdu::E_ABORT)
        };
        self.write_multitransport_outcome(outcome, request.request_id).await?;
        if let Some(transport) = established {
            self.udp_transport = Some(transport);
            self.stage.enable_reliable_udp_dvc_tunnel()
                .map_err(|_| error("Could not enable the multitransport tunnel."))?;
            info!("RDP reliable-UDP multitransport tunnel established");
        }
        Ok(())
    }

    /// Write the Initiate Multitransport Response for one outcome. With
    /// Soft-Sync advertised a response is always required.
    async fn write_multitransport_outcome(&mut self, outcome: ironrdp_connector::MultitransportResult, request_id: u32) -> Result<(), ProtoError> {
        if let Some(response) = outcome.response_pdu(request_id, true) {
            self.write_multitransport_response(&response).await?;
        }
        Ok(())
    }

    /// Encode and write one multitransport response over the primary
    /// transport. Encoding cannot realistically fail for this fixed-size
    /// PDU; if it somehow does, the decline is logged and the session
    /// continues (the server times the request out itself).
    async fn write_multitransport_response(&mut self, response: &MultitransportResponsePdu) -> Result<(), ProtoError> {
        match self.stage.encode_multitransport_response(response) {
            Ok(bytes) if !bytes.is_empty() => {
                tokio::time::timeout(WRITE_TIMEOUT, self.framed.write_all(&bytes)).await
                    .map_err(|_| error("RDP write timed out."))?
                    .map_err(|_| error("RDP connection closed while writing."))?;
                Ok(())
            }
            Ok(_) => Ok(()),
            Err(err) => {
                warn!(%err, "could not encode the multitransport response; continuing on the TCP transport");
                Ok(())
            }
        }
    }

    /// Apply RemoteApp windowing orders: window state, creation and
    /// deletion. Notification-icon and desktop orders have no viewer
    /// surface and are ignored.
    fn apply_windowing_orders(&mut self, orders: Vec<WindowingOrder>) {
        for order in orders {
            let WindowingOrder::Window(order) = order else { continue; };
            match order.body {
                WindowOrderBody::State(state) => {
                    if order.is_new && !self.windows.contains_key(&order.window_id)
                        && self.windows.len() >= MAX_REMOTE_WINDOWS {
                        warn!("RDP server exceeded the RemoteApp window limit; ignoring new windows");
                        continue;
                    }
                    self.window_z_counter = self.window_z_counter.saturating_add(1);
                    let z_order = self.window_z_counter;
                    let window = self.windows.entry(order.window_id).or_default();
                    if order.is_new {
                        window.surface.clear();
                        window.surface_width = 0;
                        window.surface_height = 0;
                    }
                    if let Some(offset) = state.client_offset {
                        window.client_offset = Some((offset.x, offset.y));
                    }
                    if let Some(size) = state.client_area_size {
                        window.client_size = Some((size.width, size.height));
                    }
                    if let Some(show_state) = state.show_state {
                        window.visible = !matches!(show_state, ShowState::Hide | ShowState::Minimized);
                    }
                    window.z_order = z_order;
                }
                WindowOrderBody::Deleted => {
                    self.windows.remove(&order.window_id);
                }
                WindowOrderBody::Icon(_) => {}
            }
        }
    }

    /// Apply RemoteApp window surface updates to per-window pixel buffers.
    fn apply_window_surfaces(&mut self, updates: Vec<ironrdp_egfx::compositor::WindowUpdate>) {
        for update in updates {
            let Ok(window_id) = u32::try_from(update.window_id) else { continue; };
            let width = u32::from(update.width);
            let height = u32::from(update.height);
            if width == 0 || height == 0 || width > 8192 || height > 8192
                || (width as u64) * (height as u64) > MAX_RDP_PIXELS as u64 {
                continue;
            }
            let region = update.region;
            let region_width = region.right.saturating_sub(region.left);
            let region_height = region.bottom.saturating_sub(region.top);
            if region_width == 0 || region_height == 0
                || update.data.len() != (region_width as usize) * (region_height as usize) * 4 {
                warn!("RDP server sent a malformed RemoteApp window surface update; ignoring it");
                continue;
            }
            if !self.windows.contains_key(&window_id) && self.windows.len() >= MAX_REMOTE_WINDOWS {
                warn!("RDP server exceeded the RemoteApp window limit; ignoring window surfaces");
                continue;
            }
            let (old_width, old_height) = self.windows.get(&window_id)
                .map(|window| (window.surface_width, window.surface_height))
                .unwrap_or((0, 0));
            if (old_width, old_height) != (width, height) {
                let new_pixels = (width as u64) * (height as u64);
                let old_pixels = (old_width as u64) * (old_height as u64);
                let total: u64 = self.windows.values()
                    .map(|window| (window.surface_width as u64) * (window.surface_height as u64))
                    .sum();
                if total - old_pixels + new_pixels > MAX_REMOTE_SURFACE_PIXELS {
                    warn!("RDP RemoteApp surfaces exceed the memory bound; ignoring the update");
                    continue;
                }
            }
            let window = self.windows.entry(window_id).or_default();
            if (window.surface_width, window.surface_height) != (width, height) {
                // Resize the presented surface, preserving the overlapping area.
                let mut next = vec![0u8; (width as usize) * (height as usize) * 4];
                let (prev_width, prev_height) = (window.surface_width, window.surface_height);
                if !window.surface.is_empty() && prev_width > 0 && prev_height > 0 {
                    let previous = std::mem::take(&mut window.surface);
                    let copy_width = width.min(prev_width);
                    let copy_height = height.min(prev_height);
                    let row_bytes = (copy_width * 4) as usize;
                    for row in 0..copy_height {
                        let src_start = (row * prev_width * 4) as usize;
                        let dst_start = (row * width * 4) as usize;
                        next[dst_start..dst_start + row_bytes]
                            .copy_from_slice(&previous[src_start..src_start + row_bytes]);
                    }
                }
                window.surface = next;
                window.surface_width = width;
                window.surface_height = height;
            }
            blit_region_into_surface(
                &mut window.surface, window.surface_width, window.surface_height,
                u32::from(region.left), u32::from(region.top),
                u32::from(region_width), u32::from(region_height),
                &update.data,
            );
        }
    }

    /// Repaint the composite RemoteApp framebuffer: background, then every
    /// visible window in server stacking order at its client-area offset.
    fn recomposite_windows(&mut self) {
        let fb_width = self.image.width() as i32;
        let fb_height = self.image.height() as i32;
        if self.composite.len() != (fb_width.max(0) as usize) * (fb_height.max(0) as usize) * 4 {
            return;
        }
        for pixel in self.composite.chunks_exact_mut(4) {
            pixel.copy_from_slice(&REMOTE_APP_BACKGROUND);
        }
        let mut windows: Vec<&RemoteAppWindow> =
            self.windows.values().filter(|window| window.visible).collect();
        windows.sort_by_key(|window| window.z_order);
        for window in windows {
            blit_window_onto(&mut self.composite, fb_width, fb_height, window);
        }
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
                    window_support_level,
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
                    if self.remote_app_requested {
                        // Windows are re-sent after reactivation; start from
                        // an empty composite at the new size with the
                        // renegotiated window support.
                        self.remote_app = window_support_level.is_some();
                        self.stage.set_window_support_level(window_support_level);
                        self.windows.clear();
                        self.window_z_counter = 0;
                        self.composite = vec![0u8; (desktop_size.width as usize) * (desktop_size.height as usize) * 4];
                        for pixel in self.composite.chunks_exact_mut(4) {
                            pixel.copy_from_slice(&REMOTE_APP_BACKGROUND);
                        }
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

#[cfg(test)]
mod remote_app_tests {
    use super::*;

    fn window_with(offset: (i32, i32), size: (u32, u32), surface: Vec<u8>, width: u32, height: u32) -> RemoteAppWindow {
        RemoteAppWindow {
            client_offset: Some(offset),
            client_size: Some(size),
            visible: true,
            z_order: 1,
            surface,
            surface_width: width,
            surface_height: height,
        }
    }

    #[test]
    fn blit_region_clips_to_surface_bounds() {
        let mut surface = vec![0u8; 2 * 2 * 4];
        let data: Vec<u8> = (0..16u8).collect();
        blit_region_into_surface(&mut surface, 2, 2, 1, 1, 2, 2, &data);
        // Only the region's first pixel lands, at surface pixel (1, 1).
        assert_eq!(&surface[12..16], &[0, 1, 2, 3]);
        assert!(surface[..12].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn blit_region_rejects_malformed_data() {
        let mut surface = vec![7u8; 2 * 2 * 4];
        blit_region_into_surface(&mut surface, 2, 2, 0, 0, 2, 2, &[1, 2, 3]);
        assert!(surface.iter().all(|&byte| byte == 7));
    }

    #[test]
    fn composite_paints_windows_over_background() {
        let mut framebuffer = vec![0u8; 4 * 4];
        for pixel in framebuffer.chunks_exact_mut(4) {
            pixel.copy_from_slice(&REMOTE_APP_BACKGROUND);
        }
        let below = window_with((0, 0), (2, 1), vec![255, 0, 0, 255, 255, 0, 0, 255], 2, 1);
        let above = window_with((1, 0), (2, 1), vec![0, 255, 0, 255, 0, 255, 0, 255], 2, 1);
        blit_window_onto(&mut framebuffer, 4, 1, &below);
        blit_window_onto(&mut framebuffer, 4, 1, &above);
        assert_eq!(&framebuffer[0..4], &[255, 0, 0, 255]);
        assert_eq!(&framebuffer[4..8], &[0, 255, 0, 255]);
        assert_eq!(&framebuffer[8..12], &[0, 255, 0, 255]);
        assert_eq!(&framebuffer[12..16], &REMOTE_APP_BACKGROUND);
    }

    #[test]
    fn composite_clips_windows_partly_offscreen() {
        let mut framebuffer = vec![0u8; 2 * 4];
        let window = window_with((-1, 0), (2, 1), vec![10, 0, 0, 255, 20, 0, 0, 255], 2, 1);
        blit_window_onto(&mut framebuffer, 2, 1, &window);
        assert_eq!(&framebuffer[0..4], &[20, 0, 0, 255]);
        assert_eq!(&framebuffer[4..8], &[0, 0, 0, 0]);
    }

    #[test]
    fn composite_blends_translucent_pixels() {
        let mut framebuffer = vec![100u8, 100, 100, 255];
        let window = window_with((0, 0), (1, 1), vec![200, 0, 0, 128], 1, 1);
        blit_window_onto(&mut framebuffer, 1, 1, &window);
        // (200*128 + 100*127) / 255 = 150; (0*128 + 100*127) / 255 = 49.
        assert_eq!(&framebuffer[0..4], &[150, 49, 49, 255]);
    }
}

/// Bitmap-recovery trigger coverage: a Fast-Path bitmap update that is
/// malformed (truncated, or aimed outside the framebuffer) must be
/// discarded by the stage — never an error — with the recovery flag
/// raised so `RdpSession::bitmap_recovery_outputs` can ask the server
/// for a full redraw. The PDUs are built with the IronRDP encoders the
/// same way IronRDP's own stage tests build theirs.
#[cfg(test)]
mod bitmap_recovery_tests {
    use super::*;
    use ironrdp_pdu::fast_path::{EncryptionFlags, FastPathHeader, FastPathUpdatePdu, Fragmentation, UpdateCode};
    use ironrdp_svc::StaticChannelSet;

    fn test_stage() -> ActiveStage {
        ActiveStageBuilder {
            static_channels: StaticChannelSet::new(),
            user_channel_id: 1001,
            io_channel_id: 1003,
            message_channel_id: None,
            share_id: 1,
            compression_type: None,
            enable_server_pointer: true,
            pointer_software_rendering: false,
        }
        .build()
    }

    fn encode_pdu<T: ironrdp_pdu::Encode>(pdu: &T) -> Vec<u8> {
        let mut buf = vec![0u8; pdu.size()];
        let mut cursor = ironrdp_pdu::WriteCursor::new(&mut buf);
        pdu.encode(&mut cursor).expect("encode test PDU");
        buf
    }

    fn fastpath_bitmap_frame(data: &[u8]) -> Vec<u8> {
        let pdu = encode_pdu(&FastPathUpdatePdu {
            fragmentation: Fragmentation::Single,
            update_code: UpdateCode::Bitmap,
            compression_flags: None,
            compression_type: None,
            data,
        });
        let mut frame = encode_pdu(&FastPathHeader::new(EncryptionFlags::empty(), pdu.len()));
        frame.extend_from_slice(&pdu);
        frame
    }

    /// One uncompressed 32-bpp rectangle of TS_FASTPATH_BITMAP_UPDATE data:
    /// updateType, rectangleCount, then TS_BITMAP_DATA (inclusive rect,
    /// width, height, bpp, flags, data length, pixels).
    fn bitmap_update_data(rect: (u16, u16, u16, u16), width: u16, height: u16, pixels: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&1u16.to_le_bytes()); // BITMAP_UPDATE_TYPE
        data.extend_from_slice(&1u16.to_le_bytes()); // rectangle count
        for value in [rect.0, rect.1, rect.2, rect.3] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        data.extend_from_slice(&width.to_le_bytes());
        data.extend_from_slice(&height.to_le_bytes());
        data.extend_from_slice(&32u16.to_le_bytes()); // bitsPerPixel
        data.extend_from_slice(&0u16.to_le_bytes()); // compressionFlags: uncompressed
        data.extend_from_slice(&(pixels.len() as u16).to_le_bytes());
        data.extend_from_slice(pixels);
        data
    }

    #[test]
    fn malformed_fastpath_bitmaps_request_recovery_and_the_session_survives() {
        let valid_pixels = [0x11u8; 16]; // 2x2 at 32 bpp
        let valid = fastpath_bitmap_frame(&bitmap_update_data((0, 0, 1, 1), 2, 2, &valid_pixels));

        // Upstream's recovery flag is one-shot per processor: once a malformed
        // bitmap has requested recovery, later ones do not re-flag it. Each
        // malformed case therefore starts from a fresh stage that has just
        // applied a well-formed bitmap without requesting recovery.
        fn applied_stage(valid: &[u8]) -> (ActiveStage, DecodedImage) {
            let mut stage = test_stage();
            let mut image = DecodedImage::new(PixelFormat::RgbA32, 64, 64);
            assert!(stage.process(&mut image, ironrdp_pdu::Action::FastPath, valid, None).is_ok());
            assert!(!stage.take_bitmap_recovery_request(), "valid bitmap must not request recovery");
            (stage, image)
        }

        // A bitmap aimed outside the framebuffer is discarded and flags
        // recovery; processing continues without error, the flag is consumed
        // once, and the next valid bitmap still applies.
        let (mut stage, mut image) = applied_stage(&valid);
        let out_of_bounds = fastpath_bitmap_frame(&bitmap_update_data((0, 0, 500, 1), 2, 2, &valid_pixels));
        assert!(stage.process(&mut image, ironrdp_pdu::Action::FastPath, &out_of_bounds, None).is_ok());
        assert!(stage.take_bitmap_recovery_request(), "out-of-bounds bitmap must request recovery");
        assert!(!stage.take_bitmap_recovery_request(), "recovery flag is consumed once");
        assert!(stage.process(&mut image, ironrdp_pdu::Action::FastPath, &valid, None).is_ok());

        // A truncated Fast-Path bitmap PDU (the update length field promises
        // far more bytes than the frame carries) is discarded and flags
        // recovery — the same construction upstream's own regression test
        // uses against this stage.
        let (mut stage, mut image) = applied_stage(&valid);
        let mut truncated = encode_pdu(&FastPathHeader::new(EncryptionFlags::empty(), 1 + 2 + 3200));
        truncated.push(UpdateCode::Bitmap.as_u8());
        truncated.extend_from_slice(&48_788u16.to_le_bytes());
        truncated.resize(truncated.len() + 3200, 0);
        assert!(stage.process(&mut image, ironrdp_pdu::Action::FastPath, &truncated, None).is_ok());
        assert!(stage.take_bitmap_recovery_request(), "truncated bitmap must request recovery");
        assert!(stage.process(&mut image, ironrdp_pdu::Action::FastPath, &valid, None).is_ok());

        // A well-formed rectangle whose pixel bytes are missing (the data
        // length field is zero for a 1x1 32-bpp bitmap) likewise flags
        // recovery without ending the session.
        let (mut stage, mut image) = applied_stage(&valid);
        let empty_pixels = fastpath_bitmap_frame(&bitmap_update_data((0, 0, 0, 0), 1, 1, &[]));
        assert!(stage.process(&mut image, ironrdp_pdu::Action::FastPath, &empty_pixels, None).is_ok());
        assert!(stage.take_bitmap_recovery_request(), "empty bitmap payload must request recovery");
        assert!(stage.process(&mut image, ironrdp_pdu::Action::FastPath, &valid, None).is_ok());

        // Redraw preference, mirroring what bitmap_recovery_outputs sends:
        // Suppress Output toggle pair, else one Refresh Rect, else nothing.
        assert_eq!(stage.request_full_redraw(64, 64, true, true).expect("encode redraw").len(), 2);
        assert_eq!(stage.request_full_redraw(64, 64, true, false).expect("encode redraw").len(), 1);
        assert!(stage.request_full_redraw(64, 64, false, false).expect("encode redraw").is_empty());
    }
}
