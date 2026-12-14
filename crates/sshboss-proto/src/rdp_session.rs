//! Active RDP graphics and input processing for an authenticated connection.
//!
//! This is an in-process primitive, not a service endpoint or viewer. The
//! owner must serialize access, bound queues, and close it with the owning tab.

use std::sync::atomic::{AtomicU64, Ordering};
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
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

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
    sequence: u64,
    healthy: bool,
    packet_pending: bool,
    id: u64,
}

impl RdpSession {
    /// Attach to a previously verified and authenticated connection. Geometry
    /// was checked by the connector before allocating the framebuffer.
    pub fn new(connection: RdpConnection) -> Self {
        let RdpConnection { result, framed } = connection;
        let fastpath_input = result.input_flags.intersects(InputFlags::FASTPATH_INPUT | InputFlags::FASTPATH_INPUT_2);
        let unicode_input = result.input_flags.contains(InputFlags::UNICODE);
        let size = result.desktop_size;
        let user_channel_id = result.user_channel_id;
        let io_channel_id = result.io_channel_id;
        let share_id = result.share_id;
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
        Self { framed, stage, image, fastpath_input, unicode_input, user_channel_id, io_channel_id, share_id, sequence: 0, healthy: true, packet_pending: false,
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
        let outputs = self.stage.process(&mut self.image, packet.action, &packet.bytes, packet.received_at)
            .map_err(|_| error("Invalid or unsupported RDP graphics packet."))?;
        if self.stage.take_bitmap_recovery_request() {
            return Err(error("RDP graphics recovery is not supported."));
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
