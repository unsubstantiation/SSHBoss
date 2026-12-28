//! Bounded in-process actor for an already authenticated RDP connection.
//!
//! The service binds each actor to a tab and viewer generation, and closes it
//! on tab shutdown.

use std::future::Future;
use std::time::Duration;

use ironrdp_cliprdr::backend::ClipboardMessage;
use ironrdp_svc::SvcMessage;
use serde_json::Value;
use sshboss_proto::kdrive_input::DesktopInputEvent;
use sshboss_proto::rdp_input::RdpInputTranslator;
use sshboss_proto::rdp_session::{RdpFrame, RdpReadEvent, RdpSession, RdpUpdate};
use sshboss_proto::ProtoError;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

const INPUT_QUEUE: usize = 64;
const OUTPUT_QUEUE: usize = 1;
const VIEWER_LEASE: Duration = Duration::from_secs(60);

enum Command {
    Input(DesktopInputEvent, oneshot::Sender<Result<(), &'static str>>),
    Release(oneshot::Sender<Result<(), &'static str>>),
    Resize { width: u32, height: u32, reply: oneshot::Sender<Result<bool, &'static str>> },
}

// Keeping packet reads separate from response writes is essential: the read
// is cancellation-safe in select!, while a partially written response is not.
trait SessionDriver: Send + 'static {
    type Packet: Send;
    fn read(&mut self) -> impl Future<Output = Result<Self::Packet, ProtoError>> + Send;
    fn process(&mut self, packet: Self::Packet) -> impl Future<Output = Result<RdpUpdate, ProtoError>> + Send;
    fn input(&mut self, translator: &mut RdpInputTranslator, event: &DesktopInputEvent)
        -> impl Future<Output = Result<RdpUpdate, ProtoError>> + Send;
    fn release(&mut self, translator: &mut RdpInputTranslator) -> impl Future<Output = Result<(), ProtoError>> + Send;
    fn resize(&mut self, width: u32, height: u32) -> impl Future<Output = Result<bool, ProtoError>> + Send;
    fn apply_clipboard(&mut self, event: ClipboardMessage) -> impl Future<Output = Result<RdpUpdate, ProtoError>> + Send;
    fn apply_dvc(&mut self, channel_id: u32, messages: Vec<SvcMessage>) -> impl Future<Output = Result<RdpUpdate, ProtoError>> + Send;
}

impl SessionDriver for RdpSession {
    type Packet = RdpReadEvent;
    async fn read(&mut self) -> Result<RdpReadEvent, ProtoError> { self.read_event().await }
    async fn process(&mut self, packet: RdpReadEvent) -> Result<RdpUpdate, ProtoError> {
        // One inbound event at a time from either transport; processing is
        // never selected against input, so response writes stay safe.
        match packet {
            RdpReadEvent::Packet(packet) => self.process_packet(packet).await,
            RdpReadEvent::Udp(payload) => self.process_udp_message(payload).await,
        }
    }
    async fn input(&mut self, translator: &mut RdpInputTranslator, event: &DesktopInputEvent) -> Result<RdpUpdate, ProtoError> {
        self.send_desktop_event(translator, event).await
    }
    async fn release(&mut self, translator: &mut RdpInputTranslator) -> Result<(), ProtoError> {
        self.release_desktop_input(translator).await
    }
    async fn resize(&mut self, width: u32, height: u32) -> Result<bool, ProtoError> { self.resize(width, height).await }
    async fn apply_clipboard(&mut self, event: ClipboardMessage) -> Result<RdpUpdate, ProtoError> {
        self.apply_clipboard(event).await
    }
    async fn apply_dvc(&mut self, channel_id: u32, messages: Vec<SvcMessage>) -> Result<RdpUpdate, ProtoError> {
        self.apply_dvc_messages(channel_id, messages).await
    }
}

/// Outbound queues produced outside the packet loop: local OS clipboard
/// events and microphone-capture dynamic-channel packets.
pub struct RdpOutbound {
    pub clipboard: Option<mpsc::Receiver<ClipboardMessage>>,
    pub dvc: Option<mpsc::Receiver<(u32, Vec<SvcMessage>)>>,
}

impl RdpOutbound {
    pub fn empty() -> Self {
        Self { clipboard: None, dvc: None }
    }
}

/// A clonable command handle; dropping it does not extend viewer ownership.
#[derive(Clone)]
pub struct RdpInput {
    commands: mpsc::Sender<Command>,
    stop: watch::Sender<bool>,
    lease: watch::Sender<Instant>,
}

impl RdpInput {
    pub async fn send(&self, value: &Value) -> Result<(), &'static str> {
        let event = DesktopInputEvent::from_json(value).map_err(|_| "Invalid RDP input event.")?;
        self.lease.send_replace(Instant::now());
        let (reply, result) = oneshot::channel();
        self.enqueue(Command::Input(event, reply))?;
        result.await.map_err(|_| "RDP viewer is closed.")?
    }

    pub async fn release(&self) -> Result<(), &'static str> {
        self.lease.send_replace(Instant::now());
        let (reply, result) = oneshot::channel();
        self.enqueue(Command::Release(reply))?;
        result.await.map_err(|_| "RDP viewer is closed.")?
    }

    /// Ask the server for a new desktop size. `Ok(false)` means the resize
    /// could not be sent yet (Display Control not ready); the attempt is
    /// logged by the session layer.
    pub async fn resize(&self, width: u32, height: u32) -> Result<bool, &'static str> {
        self.lease.send_replace(Instant::now());
        let (reply, result) = oneshot::channel();
        self.enqueue(Command::Resize { width, height, reply })?;
        result.await.map_err(|_| "RDP viewer is closed.")?
    }

    fn enqueue(&self, command: Command) -> Result<(), &'static str> {
        match self.commands.try_send(command) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stop.send_replace(true);
                Err("RDP input queue is full; the viewer was closed.")
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err("RDP viewer is closed."),
        }
    }
}

/// One bridge and its frame receiver belong to exactly one viewer. Frame data
/// is sensitive and must never be logged or exposed to another viewer.
pub struct RdpBridge {
    commands: mpsc::Sender<Command>,
    frames: mpsc::Receiver<RdpFrame>,
    stop: watch::Sender<bool>,
    lease: watch::Sender<Instant>,
    task: Option<JoinHandle<()>>,
}

impl RdpBridge {
    pub fn start(session: RdpSession, outbound: RdpOutbound) -> Self { Self::spawn(session, outbound, VIEWER_LEASE) }

    fn spawn<S: SessionDriver>(session: S, outbound: RdpOutbound, lease_duration: Duration) -> Self {
        let (commands, input) = mpsc::channel(INPUT_QUEUE);
        let (output, frames) = mpsc::channel(OUTPUT_QUEUE);
        let (stop, stop_rx) = watch::channel(false);
        let (lease, lease_rx) = watch::channel(Instant::now());
        let task = tokio::spawn(run(session, outbound, input, output, stop_rx, lease_rx, lease_duration));
        Self { commands, frames, stop, lease, task: Some(task) }
    }

    fn touch(&self) { self.lease.send_replace(Instant::now()); }

    pub fn renew_lease(&self) { self.touch(); }

    /// Nonblocking poll renews the viewer lease. A full image replaces no
    /// earlier delta: consumers can render each frame independently.
    pub fn poll(&mut self) -> Result<Option<RdpFrame>, &'static str> {
        self.touch();
        match self.frames.try_recv() {
            Ok(frame) => Ok(Some(frame)),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err("RDP viewer is closed."),
        }
    }

    pub fn input(&self) -> RdpInput {
        RdpInput { commands: self.commands.clone(), stop: self.stop.clone(), lease: self.lease.clone() }
    }

    pub async fn send_input(&self, value: &Value) -> Result<(), &'static str> { self.input().send(value).await }
    pub async fn release_input(&self) -> Result<(), &'static str> { self.input().release().await }
    pub async fn resize(&self, width: u32, height: u32) -> Result<bool, &'static str> { self.input().resize(width, height).await }

    pub fn is_finished(&self) -> bool { self.task.as_ref().is_none_or(JoinHandle::is_finished) }

    /// Stop the actor and drop its connection. The stop signal survives
    /// cancellation of this waiting future.
    pub async fn close(mut self) {
        self.stop.send_replace(true);
        if let Some(task) = self.task.take() { let _ = task.await; }
    }
}

impl Drop for RdpBridge {
    fn drop(&mut self) { self.stop.send_replace(true); }
}

fn consume_update(update: RdpUpdate, pending: &mut Option<RdpFrame>) -> bool {
    match update {
        // Each frame is complete; replacing an undelivered frame is safe.
        RdpUpdate::Frame(frame) => { *pending = Some(frame); true }
        RdpUpdate::NoFrame => true,
        RdpUpdate::Closed => false,
    }
}

async fn command<S: SessionDriver>(session: &mut S, translator: &mut RdpInputTranslator,
                                  command: Command, pending: &mut Option<RdpFrame>) -> bool {
    match command {
        Command::Input(event, reply) => {
            match session.input(translator, &event).await {
                Ok(update) => {
                    let keep = consume_update(update, pending);
                    let _ = reply.send(if keep { Ok(()) } else { Err("RDP viewer is closed.") });
                    keep
                }
                Err(_) => { let _ = reply.send(Err("RDP input failed; the viewer was closed.")); false }
            }
        }
        Command::Release(reply) => {
            let ok = session.release(translator).await.is_ok();
            let _ = reply.send(if ok { Ok(()) } else { Err("RDP input release failed; the viewer was closed.") });
            ok
        }
        Command::Resize { width, height, reply } => {
            match session.resize(width, height).await {
                Ok(applied) => {
                    let _ = reply.send(Ok(applied));
                    true
                }
                Err(_) => {
                    let _ = reply.send(Err("RDP resize failed; the viewer was closed."));
                    false
                }
            }
        }
    }
}

async fn run<S: SessionDriver>(mut session: S, outbound: RdpOutbound, mut commands: mpsc::Receiver<Command>, output: mpsc::Sender<RdpFrame>,
                               mut stop: watch::Receiver<bool>, mut lease: watch::Receiver<Instant>, lease_duration: Duration) {
    let mut translator = RdpInputTranslator::default();
    let mut clipboard_rx = outbound.clipboard;
    let mut dvc_rx = outbound.dvc;
    let mut pending = None;
    let mut deadline = *lease.borrow_and_update() + lease_duration;
    loop {
        if pending.is_some() {
            // At most one queued frame and one pending full frame. While the
            // viewer is behind, keep accepting input but stop reading the server.
            tokio::select! {
                permit = output.reserve() => match permit {
                    Ok(permit) => permit.send(pending.take().expect("pending frame")),
                    Err(_) => break,
                },
                value = commands.recv() => match value {
                    Some(value) => if !command(&mut session, &mut translator, value, &mut pending).await { break; },
                    None => break,
                },
                event = async { match &mut clipboard_rx { Some(rx) => rx.recv().await, None => std::future::pending().await } } => match event {
                    Some(event) => match session.apply_clipboard(event).await {
                        Ok(update) => if !consume_update(update, &mut pending) { break; },
                        Err(_) => break,
                    },
                    None => clipboard_rx = None,
                },
                messages = async { match &mut dvc_rx { Some(rx) => rx.recv().await, None => std::future::pending().await } } => match messages {
                    Some((channel_id, messages)) => match session.apply_dvc(channel_id, messages).await {
                        Ok(update) => if !consume_update(update, &mut pending) { break; },
                        Err(_) => break,
                    },
                    None => dvc_rx = None,
                },
                changed = stop.changed() => if changed.is_err() || *stop.borrow_and_update() { break; },
                changed = lease.changed() => if changed.is_err() { break; } else { deadline = *lease.borrow_and_update() + lease_duration; },
                _ = tokio::time::sleep_until(deadline) => {
                    deadline = *lease.borrow_and_update() + lease_duration;
                    if Instant::now() >= deadline { break; }
                },
            }
        } else {
            tokio::select! {
                packet = session.read() => {
                    let Ok(packet) = packet else { break; };
                    match session.process(packet).await {
                        Ok(update) => if !consume_update(update, &mut pending) { break; },
                        Err(_) => break,
                    }
                },
                value = commands.recv() => match value {
                    Some(value) => if !command(&mut session, &mut translator, value, &mut pending).await { break; },
                    None => break,
                },
                event = async { match &mut clipboard_rx { Some(rx) => rx.recv().await, None => std::future::pending().await } } => match event {
                    Some(event) => match session.apply_clipboard(event).await {
                        Ok(update) => if !consume_update(update, &mut pending) { break; },
                        Err(_) => break,
                    },
                    None => clipboard_rx = None,
                },
                messages = async { match &mut dvc_rx { Some(rx) => rx.recv().await, None => std::future::pending().await } } => match messages {
                    Some((channel_id, messages)) => match session.apply_dvc(channel_id, messages).await {
                        Ok(update) => if !consume_update(update, &mut pending) { break; },
                        Err(_) => break,
                    },
                    None => dvc_rx = None,
                },
                _ = output.closed() => break,
                changed = stop.changed() => if changed.is_err() || *stop.borrow_and_update() { break; },
                changed = lease.changed() => if changed.is_err() { break; } else { deadline = *lease.borrow_and_update() + lease_duration; },
                _ = tokio::time::sleep_until(deadline) => {
                    deadline = *lease.borrow_and_update() + lease_duration;
                    if Instant::now() >= deadline { break; }
                },
            }
        }
    }
    // Dropping session closes the TLS stream and owned SSH channel. Pending
    // requests fail when their oneshot senders are dropped.
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Fixture {
        updates: mpsc::Receiver<u64>,
        activity: mpsc::UnboundedSender<&'static str>,
        dropped: Option<oneshot::Sender<()>>,
    }
    impl Drop for Fixture {
        fn drop(&mut self) { if let Some(tx) = self.dropped.take() { let _ = tx.send(()); } }
    }
    impl SessionDriver for Fixture {
        type Packet = u64;
        async fn read(&mut self) -> Result<u64, ProtoError> {
            self.updates.recv().await.ok_or_else(|| ProtoError::Transport("closed".into()))
        }
        async fn process(&mut self, packet: u64) -> Result<RdpUpdate, ProtoError> {
            Ok(RdpUpdate::Frame(RdpFrame { sequence: packet, width: 1, height: 1, pixels: vec![1, 2, 3, 255], cursor_hidden: false }))
        }
        async fn input(&mut self, _: &mut RdpInputTranslator, _: &DesktopInputEvent) -> Result<RdpUpdate, ProtoError> {
            let _ = self.activity.send("input");
            Ok(RdpUpdate::NoFrame)
        }
        async fn release(&mut self, _: &mut RdpInputTranslator) -> Result<(), ProtoError> {
            let _ = self.activity.send("release");
            Ok(())
        }
        async fn resize(&mut self, _: u32, _: u32) -> Result<bool, ProtoError> {
            let _ = self.activity.send("resize");
            Ok(true)
        }
        async fn apply_clipboard(&mut self, _: ClipboardMessage) -> Result<RdpUpdate, ProtoError> {
            let _ = self.activity.send("clipboard");
            Ok(RdpUpdate::NoFrame)
        }
        async fn apply_dvc(&mut self, _: u32, _: Vec<SvcMessage>) -> Result<RdpUpdate, ProtoError> {
            let _ = self.activity.send("dvc");
            Ok(RdpUpdate::NoFrame)
        }
    }

    fn fixture() -> (Fixture, mpsc::Sender<u64>, mpsc::UnboundedReceiver<&'static str>, oneshot::Receiver<()>) {
        let (tx, updates) = mpsc::channel(4);
        let (activity, rx) = mpsc::unbounded_channel();
        let (dropped, drop_rx) = oneshot::channel();
        (Fixture { updates, activity, dropped: Some(dropped) }, tx, rx, drop_rx)
    }

    #[tokio::test]
    async fn bridge_delivers_frames_orders_input_and_closes_the_connection() {
        let (session, updates, mut activity, dropped) = fixture();
        let mut bridge = RdpBridge::spawn(session, RdpOutbound::empty(), Duration::from_secs(5));
        updates.send(7).await.unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(2), bridge.frames.recv()).await.unwrap().unwrap();
        assert_eq!(frame.sequence, 7);
        assert_eq!(frame.pixels, [1, 2, 3, 255]);
        bridge.send_input(&json!({"type":"key", "code":"KeyA", "down":true})).await.unwrap();
        bridge.release_input().await.unwrap();
        assert_eq!(activity.recv().await, Some("input"));
        assert_eq!(activity.recv().await, Some("release"));
        bridge.close().await;
        tokio::time::timeout(Duration::from_secs(2), dropped).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn bridge_forwards_resize_and_outbound_clipboard_events() {
        let (session, _updates, mut activity, dropped) = fixture();
        let (clipboard_tx, clipboard_rx) = mpsc::channel(4);
        let outbound = RdpOutbound { clipboard: Some(clipboard_rx), dvc: None };
        let bridge = RdpBridge::spawn(session, outbound, Duration::from_secs(5));
        assert!(bridge.resize(1280, 800).await.unwrap());
        assert_eq!(activity.recv().await, Some("resize"));
        clipboard_tx
            .send(ClipboardMessage::SendInitiateCopy(Vec::new()))
            .await
            .unwrap();
        assert_eq!(activity.recv().await, Some("clipboard"));
        bridge.close().await;
        tokio::time::timeout(Duration::from_secs(2), dropped).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn overflowing_input_closes_the_bridge_instead_of_losing_releases() {
        let (session, _updates, _activity, dropped) = fixture();
        let bridge = RdpBridge::spawn(session, RdpOutbound::empty(), Duration::from_secs(5));
        for _ in 0..INPUT_QUEUE {
            let (reply, _rx) = oneshot::channel();
            assert!(bridge.input().enqueue(Command::Release(reply)).is_ok());
        }
        let (reply, _rx) = oneshot::channel();
        assert!(bridge.input().enqueue(Command::Release(reply)).is_err());
        tokio::time::timeout(Duration::from_secs(2), dropped).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn abandoned_viewer_expires_and_drops_the_connection() {
        let (session, _updates, _activity, dropped) = fixture();
        let _bridge = RdpBridge::spawn(session, RdpOutbound::empty(), Duration::from_millis(50));
        tokio::time::timeout(Duration::from_secs(2), dropped).await.unwrap().unwrap();
    }
}

#[cfg(test)]
pub(crate) fn test_bridge(frame: RdpFrame) -> RdpBridge {
    struct FrameFixture {
        frame: Option<RdpFrame>,
        keep_open: tokio::sync::watch::Sender<bool>,
        wait: tokio::sync::watch::Receiver<bool>,
    }
    impl SessionDriver for FrameFixture {
        type Packet = RdpFrame;
        async fn read(&mut self) -> Result<RdpFrame, ProtoError> {
            if let Some(frame) = self.frame.take() { return Ok(frame); }
            let _keep = &self.keep_open;
            let _ = self.wait.changed().await;
            Err(ProtoError::Transport("closed".into()))
        }
        async fn process(&mut self, frame: RdpFrame) -> Result<RdpUpdate, ProtoError> { Ok(RdpUpdate::Frame(frame)) }
        async fn input(&mut self, _: &mut RdpInputTranslator, _: &DesktopInputEvent) -> Result<RdpUpdate, ProtoError> { Ok(RdpUpdate::NoFrame) }
        async fn release(&mut self, _: &mut RdpInputTranslator) -> Result<(), ProtoError> { Ok(()) }
        async fn resize(&mut self, _: u32, _: u32) -> Result<bool, ProtoError> { Ok(true) }
        async fn apply_clipboard(&mut self, _: ClipboardMessage) -> Result<RdpUpdate, ProtoError> { Ok(RdpUpdate::NoFrame) }
        async fn apply_dvc(&mut self, _: u32, _: Vec<SvcMessage>) -> Result<RdpUpdate, ProtoError> { Ok(RdpUpdate::NoFrame) }
    }
    let (keep_open, wait) = tokio::sync::watch::channel(false);
    RdpBridge::spawn(FrameFixture { frame: Some(frame), keep_open, wait }, RdpOutbound::empty(), Duration::from_secs(60))
}
