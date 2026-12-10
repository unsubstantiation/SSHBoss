//! Bounded service bridge for an already-negotiated X2Go graphics channel.
//!
//! The service owns this bridge and associates it with a tab and viewer
//! generation. It preserves ordered messages and performs guarded cleanup.
//! Authentication and API routing are the service owner's responsibility.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sshboss_proto::desktop_frame_cache::WireFrameTracker;
use sshboss_proto::kdrive_input::{
    encode_control_event, encode_update_event, DesktopInputEvent, KDriveControlEvent,
    KDriveInputAction, KDriveInputOptions, KDriveInputTranslator,
};
use sshboss_proto::kdrive_wire::{Message, CLIENT_EVENT_SIZE};
use sshboss_proto::x2go_transport::{viewer_message_extended, GuardedKDriveSession, KDriveReader, KDriveWriter};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;

const INPUT_QUEUE: usize = 64;
// One queued frame and one pending frame, bounded by the wire parser's 16 MiB
// message limit. Backpressure stops further SSH reads rather than dropping a
// delta and silently corrupting the screen.
const OUTPUT_QUEUE: usize = 1;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
// A viewer that disappears without closing must not leave the agent running.
const VIEWER_LEASE: Duration = Duration::from_secs(60);
// A connected server normally sends keepalives during idle periods. Bound a
// silent/broken SSH graphics channel rather than displaying a frozen desktop.
const SERVER_SILENCE: Duration = Duration::from_secs(45);

fn u32_at(packet: &[u8; CLIENT_EVENT_SIZE], offset: usize) -> u32 {
    u32::from_le_bytes([packet[offset], packet[offset + 1], packet[offset + 2], packet[offset + 3]])
}
fn u16_at(packet: &[u8; CLIENT_EVENT_SIZE], offset: usize) -> u16 {
    u16::from_le_bytes([packet[offset], packet[offset + 1]])
}
fn zero_after(packet: &[u8; CLIENT_EVENT_SIZE], offset: usize) -> bool {
    packet[offset..].iter().all(|byte| *byte == 0)
}

/// Only accept fixed-format input and control events. In particular a browser
/// cannot send a cookie, clipboard payload or arbitrary unframed bytes over
/// the server's authenticated SSH connection.
pub fn validate_input(packet: &[u8; CLIENT_EVENT_SIZE]) -> bool {
    let kind = u32_at(packet, 0);
    let first = u32_at(packet, 4);
    let second = u32_at(packet, 8);
    match kind {
        2 | 3 => first <= 255 && (8..=255).contains(&second) && zero_after(packet, 12),
        4 | 5 => first <= 255 && (1..=9).contains(&second) && zero_after(packet, 12),
        6 => first < 8192 && second < 8192 && zero_after(packet, 12),
        7 => {
            let width = u16_at(packet, 4) as u32;
            let height = u16_at(packet, 6) as u32;
            width > 0 && height > 0 && width <= 8192 && height <= 8192 && width * height <= 16_777_216
                && packet[8] == 0 && u16_at(packet, 9) as u32 == width
                && u16_at(packet, 11) as u32 == height && zero_after(packet, 13)
        }
        8 => {
            let x = u32_at(packet, 12);
            let y = u32_at(packet, 16);
            first > 0 && second > 0 && first <= 8192 && second <= 8192
                && first * second <= 16_777_216 && x <= 8192 - first && y <= 8192 - second
                && zero_after(packet, 20)
        }
        12 | 13 | 15 => zero_after(packet, 4),
        _ => false,
    }
}

const MAX_CLIPBOARD_BYTES: usize = 64 * 1024;

type PacketWriteFuture = Pin<Box<dyn Future<Output = Result<(), &'static str>> + Send>>;
type PacketWriter = Arc<dyn Fn([u8; CLIENT_EVENT_SIZE]) -> PacketWriteFuture + Send + Sync>;

struct PendingBatch {
    actions: Vec<KDriveInputAction>,
    reply: oneshot::Sender<Result<(), &'static str>>,
}

struct InputQueueState {
    pending: VecDeque<PendingBatch>,
    outstanding: usize,
    active: bool,
    stopped: Option<&'static str>,
    waiting: Option<oneshot::Sender<Result<(), &'static str>>>,
    cancel_current: Option<oneshot::Sender<&'static str>>,
}

/// Ordered, bounded writer for translated KDrive input actions.
///
/// A [`KDriveInputAction::Barrier`] writes a `(0, 0, 1, 1)` update request and
/// waits for [`Self::acknowledge_barrier`] before sending subsequent actions.
/// Any write error, timeout, overflow, or explicit [`Self::close`] permanently
/// stops the queue and rejects active and queued batches.
pub struct KDriveInputQueue {
    writer: PacketWriter,
    timeout: Duration,
    max_actions: usize,
    state: Mutex<InputQueueState>,
    notify: Notify,
}

impl KDriveInputQueue {
    pub fn new<W, Fut>(writer: W) -> Arc<Self>
    where
        W: Fn([u8; CLIENT_EVENT_SIZE]) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), &'static str>> + Send + 'static,
    {
        Self::with_limits(writer, WRITE_TIMEOUT, 1024).expect("default queue limits are valid")
    }

    pub fn with_limits<W, Fut>(
        writer: W,
        timeout: Duration,
        max_actions: usize,
    ) -> Result<Arc<Self>, &'static str>
    where
        W: Fn([u8; CLIENT_EVENT_SIZE]) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), &'static str>> + Send + 'static,
    {
        if timeout < Duration::from_millis(1)
            || timeout > Duration::from_secs(120)
            || !(1..=16_384).contains(&max_actions)
        {
            return Err("Invalid KDrive input queue limits.");
        }
        let boxed: PacketWriter = Arc::new(move |pkt| Box::pin(writer(pkt)));
        Ok(Arc::new(Self {
            writer: boxed,
            timeout,
            max_actions,
            state: Mutex::new(InputQueueState {
                pending: VecDeque::new(),
                outstanding: 0,
                active: false,
                stopped: None,
                waiting: None,
                cancel_current: None,
            }),
            notify: Notify::new(),
        }))
    }

    pub async fn enqueue(
        self: &Arc<Self>,
        actions: &[KDriveInputAction],
    ) -> Result<(), &'static str> {
        let (rx, start_pump) = {
            let mut st = self.state.lock().expect("input queue mutex");
            if let Some(reason) = st.stopped {
                return Err(reason);
            }
            if actions.len() > self.max_actions
                || st.outstanding.saturating_add(actions.len()) > self.max_actions
            {
                let reason = "KDrive input queue limit exceeded.";
                Self::stop_locked(&mut st, reason);
                return Err(reason);
            }
            if actions.is_empty() {
                return Ok(());
            }
            st.outstanding += actions.len();
            let (tx, rx) = oneshot::channel();
            st.pending.push_back(PendingBatch {
                actions: actions.to_vec(),
                reply: tx,
            });
            let start = !st.active;
            if start {
                st.active = true;
            }
            (rx, start)
        };
        if start_pump {
            let this = Arc::clone(self);
            tokio::spawn(async move {
                this.pump().await;
            });
        } else {
            self.notify.notify_one();
        }
        rx.await.map_err(|_| "KDrive input queue closed.")?
    }

    pub fn acknowledge_barrier(&self) -> bool {
        let mut st = self.state.lock().expect("input queue mutex");
        if st.stopped.is_some() {
            return false;
        }
        if let Some(tx) = st.waiting.take() {
            let _ = tx.send(Ok(()));
            true
        } else {
            false
        }
    }

    pub fn close(&self) {
        let mut st = self.state.lock().expect("input queue mutex");
        Self::stop_locked(&mut st, "KDrive input queue closed.");
    }

    fn stop_locked(st: &mut InputQueueState, reason: &'static str) {
        if st.stopped.is_some() {
            return;
        }
        st.stopped = Some(reason);
        if let Some(waiter) = st.waiting.take() {
            let _ = waiter.send(Err(reason));
        }
        if let Some(cancel) = st.cancel_current.take() {
            let _ = cancel.send(reason);
        }
        while let Some(batch) = st.pending.pop_front() {
            st.outstanding = st.outstanding.saturating_sub(batch.actions.len());
            let _ = batch.reply.send(Err(reason));
        }
    }

    async fn timed<F>(&self, work: F) -> Result<(), &'static str>
    where
        F: Future<Output = Result<(), &'static str>>,
    {
        let (cancel_tx, cancel_rx) = oneshot::channel();
        {
            let mut st = self.state.lock().expect("input queue mutex");
            if let Some(reason) = st.stopped {
                return Err(reason);
            }
            st.cancel_current = Some(cancel_tx);
        }
        let outcome = tokio::select! {
            res = work => res,
            cancelled = cancel_rx => match cancelled {
                Ok(reason) => Err(reason),
                Err(_) => Err("KDrive input queue closed."),
            },
            _ = tokio::time::sleep(self.timeout) => Err("KDrive input timed out."),
        };
        let mut st = self.state.lock().expect("input queue mutex");
        st.cancel_current = None;
        if let Some(reason) = st.stopped {
            return Err(reason);
        }
        outcome
    }

    async fn send_packet(&self, packet: [u8; CLIENT_EVENT_SIZE]) -> Result<(), &'static str> {
        {
            let st = self.state.lock().expect("input queue mutex");
            if let Some(reason) = st.stopped {
                return Err(reason);
            }
        }
        let fut = (self.writer)(packet);
        self.timed(fut).await
    }

    async fn send_barrier(&self) -> Result<(), &'static str> {
        let (wait_tx, wait_rx) = oneshot::channel();
        {
            let mut st = self.state.lock().expect("input queue mutex");
            if let Some(reason) = st.stopped {
                return Err(reason);
            }
            st.waiting = Some(wait_tx);
        }
        let probe = encode_update_event(0, 0, 1, 1).expect("1x1 barrier probe is valid");
        let write_fut = (self.writer)(probe);
        let res = self
            .timed(async move {
                let wait_fut = async move {
                    wait_rx.await.map_err(|_| "KDrive input queue closed.")?
                };
                tokio::try_join!(write_fut, wait_fut).map(|_| ())
            })
            .await;
        self.state.lock().expect("input queue mutex").waiting = None;
        res
    }

    async fn pump(self: Arc<Self>) {
        loop {
            let next_batch = {
                let mut st = self.state.lock().expect("input queue mutex");
                if st.stopped.is_some() {
                    st.active = false;
                    return;
                }
                match st.pending.pop_front() {
                    Some(batch) => batch,
                    None => {
                        st.active = false;
                        return;
                    }
                }
            };

            let batch_len = next_batch.actions.len();
            let mut batch_err: Option<&'static str> = None;
            for action in &next_batch.actions {
                let step = match action {
                    KDriveInputAction::Packet(pkt) => self.send_packet(*pkt).await,
                    KDriveInputAction::Barrier => self.send_barrier().await,
                };
                if let Err(err) = step {
                    batch_err = Some(err);
                    break;
                }
            }

            let mut st = self.state.lock().expect("input queue mutex");
            st.outstanding = st.outstanding.saturating_sub(batch_len);
            if let Some(reason) = batch_err.or(st.stopped) {
                let _ = next_batch.reply.send(Err(reason));
                Self::stop_locked(&mut st, reason);
                st.active = false;
                return;
            }
            let _ = next_batch.reply.send(Ok(()));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitMode {
    Terminate,
    Suspend,
}

enum Command {
    Write([u8; CLIENT_EVENT_SIZE], oneshot::Sender<Result<(), &'static str>>),
    WriteClipboard(u32, Vec<u8>, oneshot::Sender<Result<(), &'static str>>),
    Touch,
    Close,
    Suspend,
}

/// Cloneable write side so an API request never holds the service state mutex
/// while waiting for a remote write.
#[derive(Clone)]
pub struct X2GoInput {
    commands: mpsc::Sender<Command>,
    allow_clipboard: bool,
    translator: Arc<Mutex<KDriveInputTranslator>>,
    queue: Arc<KDriveInputQueue>,
}

impl X2GoInput {
    pub async fn write(&self, packet: [u8; CLIENT_EVENT_SIZE]) -> Result<(), &'static str> {
        if !validate_input(&packet) { return Err("Invalid KDrive input event."); }
        let (reply, answer) = oneshot::channel();
        self.commands.send(Command::Write(packet, reply)).await.map_err(|_| "KDrive bridge is closed.")?;
        answer.await.map_err(|_| "KDrive bridge is closed.")?
    }

    pub async fn send_desktop_input(&self, event: DesktopInputEvent) -> Result<(), &'static str> {
        let actions = {
            let mut translator = self.translator.lock().expect("input translator mutex");
            translator.translate(&event)?
        };
        if actions.is_empty() {
            return Ok(());
        }
        self.queue.enqueue(&actions).await
    }

    pub async fn write_clipboard(&self, selection: u32, text: &str) -> Result<(), &'static str> {
        if !self.allow_clipboard {
            return Err("X2Go clipboard sharing is disabled for this session.");
        }
        if selection > 1 { return Err("Invalid X2Go clipboard selection."); }
        if text.len() > MAX_CLIPBOARD_BYTES {
            return Err("X2Go clipboard text exceeds the 64 KiB limit.");
        }
        let (reply, answer) = oneshot::channel();
        self.commands.send(Command::WriteClipboard(selection, text.as_bytes().to_vec(), reply)).await.map_err(|_| "KDrive bridge is closed.")?;
        answer.await.map_err(|_| "KDrive bridge is closed.")?
    }
}

/// An ordered bridge bound to one already-authenticated agent. The UI/HTTP
/// owner should never expose its receiver to another tab or viewer.
pub struct X2GoBridge {
    commands: mpsc::Sender<Command>,
    messages: mpsc::Receiver<Value>,
    task: JoinHandle<Result<ExitMode, &'static str>>,
    allow_clipboard: bool,
    translator: Arc<Mutex<KDriveInputTranslator>>,
    queue: Arc<KDriveInputQueue>,
}

impl X2GoBridge {
    pub fn start(session: GuardedKDriveSession) -> Self {
        Self::start_with_options(session, false)
    }

    pub fn start_with_options(session: GuardedKDriveSession, allow_clipboard: bool) -> Self {
        Self::start_with_input_options(session, allow_clipboard, KDriveInputOptions::default())
    }

    pub fn start_with_input_options(
        session: GuardedKDriveSession,
        allow_clipboard: bool,
        input_options: KDriveInputOptions,
    ) -> Self {
        let (reader, writer, agent) = session.into_parts();
        let on_failure = if agent.preserves_session_on_failure() { ExitMode::Suspend } else { ExitMode::Terminate };
        Self::spawn_with_options(reader, writer, allow_clipboard, input_options, on_failure, move |mode| async move {
            match mode {
                ExitMode::Terminate => agent.close().await.map_err(|_| "X2Go agent cleanup failed."),
                ExitMode::Suspend => agent.suspend().await.map_err(|_| "X2Go session suspend failed."),
            }
        })
    }

    #[cfg(test)]
    fn spawn<F>(reader: KDriveReader, writer: KDriveWriter, cleanup: F) -> Self
    where F: Future<Output = Result<(), &'static str>> + Send + 'static {
        Self::spawn_with_mode(reader, writer, false, ExitMode::Terminate, move |_| cleanup)
    }

    #[cfg(test)]
    fn spawn_with_mode<C, F>(reader: KDriveReader, writer: KDriveWriter, allow_clipboard: bool, on_failure: ExitMode, cleanup: C) -> Self
    where
        C: FnOnce(ExitMode) -> F + Send + 'static,
        F: Future<Output = Result<(), &'static str>> + Send + 'static,
    {
        Self::spawn_with_options(reader, writer, allow_clipboard, KDriveInputOptions::default(), on_failure, cleanup)
    }

    fn spawn_with_options<C, F>(
        reader: KDriveReader,
        writer: KDriveWriter,
        allow_clipboard: bool,
        input_options: KDriveInputOptions,
        on_failure: ExitMode,
        cleanup: C,
    ) -> Self
    where
        C: FnOnce(ExitMode) -> F + Send + 'static,
        F: Future<Output = Result<(), &'static str>> + Send + 'static,
    {
        let (commands, input) = mpsc::channel(INPUT_QUEUE);
        let (output, messages) = mpsc::channel(OUTPUT_QUEUE);
        let cmd_for_queue = commands.clone();
        let queue = KDriveInputQueue::new(move |packet| {
            let tx = cmd_for_queue.clone();
            async move {
                if !validate_input(&packet) {
                    return Err("Invalid KDrive input event.");
                }
                let (reply, answer) = oneshot::channel();
                tx.send(Command::Write(packet, reply))
                    .await
                    .map_err(|_| "KDrive bridge is closed.")?;
                answer.await.map_err(|_| "KDrive bridge is closed.")?
            }
        });
        let translator = Arc::new(Mutex::new(KDriveInputTranslator::new(input_options)));
        let queue_for_run = Arc::clone(&queue);
        let task = tokio::spawn(run(
            reader,
            writer,
            input,
            output,
            allow_clipboard,
            on_failure,
            cleanup,
            SERVER_SILENCE,
            queue_for_run,
        ));
        Self { commands, messages, task, allow_clipboard, translator, queue }
    }

    /// Returns the next frame/control message or None when the bridge has ended.
    pub async fn next_message(&mut self) -> Option<Value> { self.messages.recv().await }

    /// A successful write means bytes were flushed, not that the remote server
    /// processed the event or barrier. Calls must be serialized by the viewer.
    pub fn input(&self) -> X2GoInput {
        X2GoInput {
            commands: self.commands.clone(),
            allow_clipboard: self.allow_clipboard,
            translator: Arc::clone(&self.translator),
            queue: Arc::clone(&self.queue),
        }
    }

    /// A finished actor has completed its remote cleanup attempt. The service
    /// can reap an abandoned registration before starting a replacement.
    pub fn is_finished(&self) -> bool { self.task.is_finished() }

    /// Nonblocking poll; touch renews the lease even when no frame is ready.
    pub fn poll(&mut self) -> Result<Option<Value>, &'static str> {
        let received = self.messages.try_recv();
        // Drain the final disconnect even if the actor has already stopped.
        match received {
            Ok(value) => {
                let _ = self.commands.try_send(Command::Touch);
                Ok(Some(value))
            }
            Err(mpsc::error::TryRecvError::Empty) => match self.commands.try_send(Command::Touch) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(None),
                Err(mpsc::error::TrySendError::Closed(_)) => Err("KDrive bridge is closed."),
            },
            Err(mpsc::error::TryRecvError::Disconnected) => Err("KDrive bridge is closed."),
        }
    }

    /// Terminates the bridge and waits for the remote-agent cleanup attempt.
    /// The shutdown task continues if its caller is cancelled.
    pub async fn close(self) -> Result<(), &'static str> {
        self.finish(ExitMode::Terminate).await
    }

    /// Suspends the remote X2Go session without terminating its desktop.
    pub async fn suspend(self) -> Result<(), &'static str> {
        self.finish(ExitMode::Suspend).await
    }

    async fn finish(self, requested: ExitMode) -> Result<(), &'static str> {
        // Own the receiver until the actor exits. Dropping it before the actor
        // processes Suspend makes output.closed() race with the command and
        // can terminate a desktop the user explicitly asked to preserve.
        // Detach this operation so cancelling an HTTP request cannot recreate
        // the same race or abandon a queued lifecycle command.
        tokio::spawn(async move {
            let Self { commands, messages, task, .. } = self;
            let command = match requested {
                ExitMode::Terminate => Command::Close,
                ExitMode::Suspend => Command::Suspend,
            };
            let _ = commands.send(command).await;
            drop(commands);
            let outcome = task.await.map_err(|_| "KDrive bridge task failed.")?;
            drop(messages);
            match outcome {
                Ok(actual) if actual == requested => Ok(()),
                Ok(_) => Err("X2Go session ended before the requested action was applied."),
                Err(error) => Err(error),
            }
        }).await.map_err(|_| "KDrive shutdown task failed.")?
    }

}

#[cfg(test)]
pub(crate) fn test_bridge(client: tokio::io::DuplexStream, cleanup_signal: oneshot::Sender<()>) -> X2GoBridge {
    let channel = sshboss_proto::x2go_transport::KDriveChannel {
        stream: Box::new(client), decoder: sshboss_proto::kdrive_wire::Decoder::new(), server_version: 8,
    };
    let (reader, writer) = channel.into_halves();
    X2GoBridge::spawn(reader, writer, async move { let _ = cleanup_signal.send(()); Ok(()) })
}

#[cfg(test)]
pub(crate) fn test_blocked_bridge(client: tokio::io::DuplexStream, started: oneshot::Sender<()>, release: oneshot::Receiver<()>) -> X2GoBridge {
    let channel = sshboss_proto::x2go_transport::KDriveChannel {
        stream: Box::new(client), decoder: sshboss_proto::kdrive_wire::Decoder::new(), server_version: 8,
    };
    let (reader, writer) = channel.into_halves();
    X2GoBridge::spawn(reader, writer, async move { let _ = started.send(()); let _ = release.await; Ok(()) })
}

async fn run<C, F>(mut reader: KDriveReader, mut writer: KDriveWriter,
                   mut commands: mpsc::Receiver<Command>, output: mpsc::Sender<Value>,
                   allow_clipboard: bool, on_failure: ExitMode, cleanup: C, server_silence: Duration,
                   input_queue: Arc<KDriveInputQueue>) -> Result<ExitMode, &'static str>
where
    C: FnOnce(ExitMode) -> F,
    F: Future<Output = Result<(), &'static str>>,
{
    let mut pending = None;
    let mut remote_closed = false;
    let mut exit_mode = on_failure;
    let mut result = Ok(());
    let mut frame_tracker = WireFrameTracker::default();
    let mut selection_assembler = sshboss_proto::kdrive_image::KDriveSelectionAssembler::new();
    let mut lease = tokio::time::Instant::now() + VIEWER_LEASE;
    let mut keepalive = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut last_server_message = tokio::time::Instant::now();
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(Command::Write(packet, reply)) => {
                    lease = tokio::time::Instant::now() + VIEWER_LEASE;
                    let sent = writer.write_event(&packet, WRITE_TIMEOUT).await.map_err(|_| "KDrive input write failed.");
                    let failed = sent.is_err();
                    let _ = reply.send(sent);
                    if failed { result = Err("KDrive input write failed."); break; }
                }
                Some(Command::WriteClipboard(selection, bytes, reply)) => {
                    lease = tokio::time::Instant::now() + VIEWER_LEASE;
                    let sent = writer.write_selection(selection, &bytes, WRITE_TIMEOUT).await.map_err(|_| "KDrive clipboard write failed.");
                    let failed = sent.is_err();
                    let _ = reply.send(sent);
                    if failed { result = Err("KDrive clipboard write failed."); break; }
                }
                Some(Command::Touch) => { lease = tokio::time::Instant::now() + VIEWER_LEASE; }
                Some(Command::Suspend) => { exit_mode = ExitMode::Suspend; break; }
                Some(Command::Close) => { exit_mode = ExitMode::Terminate; break; }
                None => break,
            },
            permit = output.reserve(), if pending.is_some() => {
                match permit {
                    Ok(permit) => {
                        permit.send(pending.take().expect("pending event"));
                        // Pausing reads can make a stale silence deadline fire
                        // before buffered SSH data gets another read opportunity.
                        last_server_message = tokio::time::Instant::now();
                    }
                    Err(_) => break,
                }
                if remote_closed { break; }
            },
            _ = output.closed() => break,
            _ = tokio::time::sleep_until(lease) => { result = Err("KDrive viewer lease expired."); break; },
            // Do not time out while reads are deliberately paused by output
            // backpressure; the server may already have data waiting for us.
            _ = tokio::time::sleep_until(last_server_message + server_silence), if pending.is_none() => {
                result = Err("KDrive server is not responding.");
                break;
            },
            _ = tokio::time::sleep_until(keepalive) => {
                let packet = encode_control_event(KDriveControlEvent::Keepalive);
                if writer.write_event(&packet, WRITE_TIMEOUT).await.is_err() {
                    result = Err("KDrive keepalive failed.");
                    break;
                }
                keepalive = tokio::time::Instant::now() + Duration::from_secs(5);
            },
            message = reader.next_message(), if pending.is_none() => {
                match message {
                    Ok(message) => {
                        last_server_message = tokio::time::Instant::now();
                        remote_closed = matches!(&message, Message::Disconnect);
                        if let Message::Frame(f) = &message {
                            if f.cache_id == 0 && f.x == 0 && f.y == 0 && f.width == 1 && f.height == 1 {
                                let _ = input_queue.acknowledge_barrier();
                            }
                        }
                        if frame_tracker.observe_message(&message).is_err() {
                            result = Err("Invalid KDrive frame cache reference or geometry.");
                            break;
                        }
                        if allow_clipboard {
                            if let Message::Selection(sel) = &message {
                                if let Some((sel_id, text)) = selection_assembler.push(sel) {
                                    let b64 = base64::Engine::encode(
                                        &base64::engine::general_purpose::STANDARD,
                                        text.as_bytes(),
                                    );
                                    pending = Some(serde_json::json!({
                                        "type": "selection",
                                        "selection": {
                                            "selection": sel_id,
                                            "format": 0,
                                            "chunkSize": text.len(),
                                            "first": true,
                                            "last": true,
                                            "compressedSize": 0,
                                            "total": text.len(),
                                            "data": b64,
                                            "text": text,
                                        }
                                    }));
                                }
                                continue;
                            }
                        }
                        match viewer_message_extended(message, allow_clipboard) {
                            Ok(Some(value)) => pending = Some(value),
                            Ok(None) => {},
                            Err(_) => { result = Err("Unsupported KDrive message."); break; }
                        }
                    }
                    Err(_) => { result = Err("KDrive graphics channel ended."); break; }
                }
            }
        }
    }
    input_queue.close();
    // Drop both halves before termination/suspend, without holding any service mutex.
    drop(reader);
    drop(writer);
    drop(output);
    let cleanup_err = match exit_mode {
        ExitMode::Terminate => "X2Go agent cleanup failed.",
        ExitMode::Suspend => "X2Go session suspend failed.",
    };
    if cleanup(exit_mode).await.is_err() { return Err(cleanup_err); }
    result.map(|()| exit_mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sshboss_proto::kdrive_wire::{Decoder, SERVER_HEADER_SIZE};
    use sshboss_proto::x2go_transport::KDriveChannel;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn event(kind: u32, a: u32, b: u32) -> [u8; CLIENT_EVENT_SIZE] {
        let mut packet = [0; CLIENT_EVENT_SIZE];
        packet[0..4].copy_from_slice(&kind.to_le_bytes());
        packet[4..8].copy_from_slice(&a.to_le_bytes());
        packet[8..12].copy_from_slice(&b.to_le_bytes());
        packet
    }
    fn header(kind: u32) -> [u8; SERVER_HEADER_SIZE] {
        let mut packet = [0; SERVER_HEADER_SIZE];
        packet[0..4].copy_from_slice(&kind.to_le_bytes());
        packet
    }
    fn test_bridge(client: tokio::io::DuplexStream, signal: oneshot::Sender<()>) -> X2GoBridge {
        let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
        let (reader, writer) = channel.into_halves();
        X2GoBridge::spawn(reader, writer, async move { let _ = signal.send(()); Ok(()) })
    }

    #[test]
    fn input_validation_accepts_only_fixed_bounded_packets() {
        assert!(validate_input(&event(2, 4, 38)));
        assert!(validate_input(&event(5, 0, 4)));
        assert!(validate_input(&event(6, 8191, 0)));
        assert!(!validate_input(&event(2, 256, 38)));
        assert!(!validate_input(&event(4, 0, 0)));
        assert!(!validate_input(&event(6, 8192, 0)));
        assert!(!validate_input(&event(9, 0, 0))); // clipboard
        assert!(!validate_input(&event(10, 0, 0))); // handshake
        let mut extra = event(2, 0, 38);
        extra[40] = 1;
        assert!(!validate_input(&extra));
        let mut update = event(8, 1, 1);
        update[12..16].copy_from_slice(&8191u32.to_le_bytes());
        assert!(validate_input(&update));
        update[12..16].copy_from_slice(&8192u32.to_le_bytes());
        assert!(!validate_input(&update));
        let mut geometry = [0; CLIENT_EVENT_SIZE];
        geometry[0..4].copy_from_slice(&7u32.to_le_bytes());
        geometry[4..6].copy_from_slice(&800u16.to_le_bytes());
        geometry[6..8].copy_from_slice(&600u16.to_le_bytes());
        geometry[9..11].copy_from_slice(&800u16.to_le_bytes());
        geometry[11..13].copy_from_slice(&600u16.to_le_bytes());
        assert!(validate_input(&geometry));
        geometry[8] = 1;
        assert!(!validate_input(&geometry));
    }

    #[tokio::test]
    async fn messages_stay_ordered_and_disconnect_runs_cleanup() {
        let (client, mut server) = tokio::io::duplex(1024);
        let (signal, observed) = oneshot::channel();
        let mut bridge = test_bridge(client, signal);
        server.write_all(&header(9)).await.unwrap();
        server.write_all(&header(10)).await.unwrap();
        assert_eq!(bridge.next_message().await.unwrap()["type"], "keepalive");
        assert_eq!(bridge.next_message().await.unwrap()["type"], "disconnect");
        assert!(bridge.next_message().await.is_none());
        assert!(observed.await.is_ok());
        assert!(bridge.close().await.is_ok());
    }

    #[tokio::test]
    async fn blocked_viewer_does_not_prevent_input_writes() {
        let (client, mut server) = tokio::io::duplex(1024);
        let (signal, observed) = oneshot::channel();
        let bridge = test_bridge(client, signal);
        server.write_all(&header(9)).await.unwrap();
        server.write_all(&header(9)).await.unwrap();
        let peer = tokio::spawn(async move {
            let mut packet = [0; CLIENT_EVENT_SIZE];
            server.read_exact(&mut packet).await.unwrap();
            assert_eq!(packet, event(2, 0, 38));
        });
        assert!(tokio::time::timeout(Duration::from_secs(1), bridge.input().write(event(2, 0, 38))).await.unwrap().is_ok());
        peer.await.unwrap();
        // Dropping the viewer releases the bounded output queue and triggers cleanup.
        drop(bridge);
        assert!(tokio::time::timeout(Duration::from_secs(1), observed).await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn suspend_preserves_session_with_full_output_queue() {
        for _ in 0..100 {
            let (client, mut server) = tokio::io::duplex(1024);
            let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
            let (reader, writer) = channel.into_halves();
            let (signal, observed) = oneshot::channel();
            let bridge = X2GoBridge::spawn_with_mode(reader, writer, false, ExitMode::Terminate, move |mode| async move {
                let _ = signal.send(mode);
                Ok(())
            });
            server.write_all(&header(9)).await.unwrap();
            server.write_all(&header(9)).await.unwrap();
            tokio::task::yield_now().await;
            assert!(tokio::time::timeout(Duration::from_secs(1), bridge.suspend()).await.unwrap().is_ok());
            assert_eq!(observed.await.unwrap(), ExitMode::Suspend);
        }
    }

    #[tokio::test]
    async fn cancelled_suspend_still_finishes_suspend_cleanup() {
        let (client, _server) = tokio::io::duplex(1024);
        let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
        let (reader, writer) = channel.into_halves();
        let (started, observed) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let (finished, done) = oneshot::channel();
        let bridge = X2GoBridge::spawn_with_mode(reader, writer, false, ExitMode::Terminate, move |mode| async move {
            let _ = started.send(mode);
            let _ = wait.await;
            let _ = finished.send(());
            Ok(())
        });
        let task = tokio::spawn(bridge.suspend());
        assert_eq!(observed.await.unwrap(), ExitMode::Suspend);
        task.abort();
        let _ = task.await;
        release.send(()).unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), done).await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn suspend_does_not_claim_success_after_remote_disconnect() {
        let (client, mut server) = tokio::io::duplex(1024);
        let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
        let (reader, writer) = channel.into_halves();
        let (signal, observed) = oneshot::channel();
        let mut bridge = X2GoBridge::spawn_with_mode(reader, writer, false, ExitMode::Terminate, move |mode| async move {
            let _ = signal.send(mode);
            Ok(())
        });
        server.write_all(&header(10)).await.unwrap();
        assert_eq!(bridge.next_message().await.unwrap()["type"], "disconnect");
        assert_eq!(observed.await.unwrap(), ExitMode::Terminate);
        assert!(bridge.suspend().await.is_err());
    }

    #[tokio::test]
    async fn clipboard_is_opt_in_bounded_and_preserves_selection() {
        let (client, mut server) = tokio::io::duplex(1024);
        let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
        let (reader, writer) = channel.into_halves();
        let bridge = X2GoBridge::spawn_with_mode(reader, writer, true, ExitMode::Terminate, |_| async { Ok(()) });
        assert!(bridge.input().write_clipboard(2, "no").await.is_err());
        assert!(bridge.input().write_clipboard(0, &"x".repeat(MAX_CLIPBOARD_BYTES + 1)).await.is_err());
        assert!(bridge.input().write_clipboard(1, "hello").await.is_ok());
        let mut packet = [0u8; CLIENT_EVENT_SIZE];
        server.read_exact(&mut packet).await.unwrap();
        assert_eq!(u32_at(&packet, 0), 9);
        assert_eq!(u32_at(&packet, 4), 1);
        assert_eq!(u32_at(&packet, 12), 5);
        let mut text = [0u8; 5];
        server.read_exact(&mut text).await.unwrap();
        assert_eq!(&text, b"hello");
        assert!(bridge.close().await.is_ok());
        let (client, _server) = tokio::io::duplex(1024);
        let (signal, _observed) = oneshot::channel();
        let bridge = test_bridge(client, signal);
        assert!(bridge.input().write_clipboard(0, "private").await.is_err());
        assert!(bridge.close().await.is_ok());
    }

    #[tokio::test]
    async fn resumed_bridge_suspends_on_disconnect_but_explicit_close_terminates() {
        for explicit in [false, true] {
            let (client, mut server) = tokio::io::duplex(1024);
            let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
            let (reader, writer) = channel.into_halves();
            let (signal, observed) = oneshot::channel();
            let mut bridge = X2GoBridge::spawn_with_mode(reader, writer, false, ExitMode::Suspend, move |mode| async move {
                let _ = signal.send(mode);
                Ok(())
            });
            if explicit {
                assert!(bridge.close().await.is_ok());
                assert_eq!(observed.await.unwrap(), ExitMode::Terminate);
            } else {
                server.write_all(&header(10)).await.unwrap();
                assert_eq!(bridge.next_message().await.unwrap()["type"], "disconnect");
                assert_eq!(observed.await.unwrap(), ExitMode::Suspend);
                assert!(bridge.close().await.is_err());
            }
        }
    }

    #[tokio::test]
    async fn silent_server_ends_session_and_attempts_cleanup() {
        let (client, _server) = tokio::io::duplex(1024);
        let channel = KDriveChannel { stream: Box::new(client), decoder: Decoder::new(), server_version: 8 };
        let (reader, writer) = channel.into_halves();
        let (_commands, input) = mpsc::channel(INPUT_QUEUE);
        let (output, _messages) = mpsc::channel(OUTPUT_QUEUE);
        let (signal, observed) = oneshot::channel();
        let cleanup = move |_| async move { let _ = signal.send(()); Ok(()) };
        let queue = KDriveInputQueue::new(|_| async { Ok(()) });
        let result = tokio::time::timeout(Duration::from_secs(1),
            run(reader, writer, input, output, false, ExitMode::Terminate, cleanup, Duration::from_millis(20), queue)).await.unwrap();
        assert_eq!(result, Err("KDrive server is not responding."));
        assert!(observed.await.is_ok());
    }

    #[tokio::test]
    async fn partial_server_message_survives_interleaved_input() {
        let (client, mut server) = tokio::io::duplex(1024);
        let (signal, observed) = oneshot::channel();
        let mut bridge = test_bridge(client, signal);
        let message = header(9);
        server.write_all(&message[..13]).await.unwrap();
        // Give the reader a chance to consume the fragment before the write
        // command interrupts its select branch.
        tokio::task::yield_now().await;
        let input = bridge.input();
        let write = tokio::spawn(async move { input.write(event(2, 0, 38)).await });
        let mut packet = [0; CLIENT_EVENT_SIZE];
        tokio::time::timeout(Duration::from_secs(1), server.read_exact(&mut packet)).await.unwrap().unwrap();
        assert_eq!(packet, event(2, 0, 38));
        assert!(write.await.unwrap().is_ok());
        server.write_all(&message[13..]).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(1), bridge.next_message()).await.unwrap().unwrap();
        assert_eq!(received["type"], "keepalive");
        assert!(bridge.close().await.is_ok());
        assert!(observed.await.is_ok());
    }

    #[tokio::test]
    async fn malformed_server_data_stops_bridge_and_still_cleans_up() {
        let (client, mut server) = tokio::io::duplex(1024);
        let (signal, observed) = oneshot::channel();
        let mut bridge = test_bridge(client, signal);
        server.write_all(&header(u32::MAX)).await.unwrap();
        assert!(bridge.next_message().await.is_none());
        assert!(observed.await.is_ok());
        assert!(bridge.close().await.is_err());
    }

    fn action_packet(kind: u32) -> KDriveInputAction {
        KDriveInputAction::Packet(event(kind, 0, 0))
    }

    fn packet_type(bytes: &[u8; CLIENT_EVENT_SIZE]) -> u32 {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    #[tokio::test]
    async fn writes_batches_in_order_and_waits_for_a_barrier_acknowledgement() {
        let writes: Arc<Mutex<Vec<[u8; CLIENT_EVENT_SIZE]>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&writes);
        let queue = KDriveInputQueue::new(move |pkt| {
            let sink = Arc::clone(&sink);
            async move {
                sink.lock().unwrap().push(pkt);
                Ok(())
            }
        });
        let q1 = Arc::clone(&queue);
        let first = tokio::spawn(async move {
            q1.enqueue(&[action_packet(2), KDriveInputAction::Barrier, action_packet(3)])
                .await
        });
        let q2 = Arc::clone(&queue);
        let second = tokio::spawn(async move { q2.enqueue(&[action_packet(4)]).await });

        tokio::time::sleep(Duration::from_millis(15)).await;
        {
            let seen: Vec<u32> = writes.lock().unwrap().iter().map(packet_type).collect();
            assert_eq!(seen, vec![2, 8]);
        }
        assert!(queue.acknowledge_barrier());
        assert!(!queue.acknowledge_barrier());
        assert!(first.await.unwrap().is_ok());
        assert!(second.await.unwrap().is_ok());
        let recorded = writes.lock().unwrap().clone();
        let seen: Vec<u32> = recorded.iter().map(packet_type).collect();
        assert_eq!(seen, vec![2, 8, 3, 4]);
        assert_eq!(
            &recorded[1][..20],
            &[8, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[tokio::test]
    async fn accepts_a_response_received_before_a_barrier_write_resolves() {
        let (finish_tx, finish_rx) = oneshot::channel::<()>();
        let finish_holder = Arc::new(Mutex::new(Some(finish_rx)));
        let holder = Arc::clone(&finish_holder);
        let queue = KDriveInputQueue::new(move |pkt| {
            let holder = Arc::clone(&holder);
            async move {
                if packet_type(&pkt) == 8 {
                    let rx = holder.lock().unwrap().take().unwrap();
                    let _ = rx.await;
                }
                Ok(())
            }
        });
        let done = Arc::new(Mutex::new(false));
        let done_flag = Arc::clone(&done);
        let q = Arc::clone(&queue);
        let work = tokio::spawn(async move {
            q.enqueue(&[KDriveInputAction::Barrier, action_packet(3)])
                .await
                .unwrap();
            *done_flag.lock().unwrap() = true;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(queue.acknowledge_barrier());
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!*done.lock().unwrap());
        let _ = finish_tx.send(());
        work.await.unwrap();
        assert!(*done.lock().unwrap());
    }

    #[tokio::test]
    async fn timeout_rejects_the_active_and_queued_batches_and_permanently_stops_writes() {
        let writes: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&writes);
        let queue = KDriveInputQueue::with_limits(
            move |pkt| {
                let sink = Arc::clone(&sink);
                async move {
                    sink.lock().unwrap().push(packet_type(&pkt));
                    Ok(())
                }
            },
            Duration::from_millis(20),
            1024,
        )
        .unwrap();
        let qa = Arc::clone(&queue);
        let a = tokio::spawn(async move {
            qa.enqueue(&[KDriveInputAction::Barrier, action_packet(2)])
                .await
        });
        tokio::task::yield_now().await;
        let qb = Arc::clone(&queue);
        let b = tokio::spawn(async move { qb.enqueue(&[action_packet(3)]).await });
        let ra = a.await.unwrap();
        let rb = b.await.unwrap();
        assert_eq!(ra, Err("KDrive input timed out."));
        assert!(rb.is_err());
        assert_eq!(*writes.lock().unwrap(), vec![8]);
        assert_eq!(
            queue.enqueue(&[action_packet(4)]).await,
            Err("KDrive input timed out.")
        );
        assert!(!queue.acknowledge_barrier());
    }

    #[tokio::test]
    async fn close_interrupts_a_stuck_write_and_rejects_queued_work() {
        let written = Arc::new(Mutex::new(0usize));
        let counter = Arc::clone(&written);
        let queue = KDriveInputQueue::with_limits(
            move |_| {
                let counter = Arc::clone(&counter);
                async move {
                    *counter.lock().unwrap() += 1;
                    std::future::pending::<Result<(), &'static str>>().await
                }
            },
            Duration::from_secs(1),
            1024,
        )
        .unwrap();
        let qa = Arc::clone(&queue);
        let a = tokio::spawn(async move { qa.enqueue(&[action_packet(2)]).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let qb = Arc::clone(&queue);
        let b = tokio::spawn(async move { qb.enqueue(&[action_packet(3)]).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        queue.close();
        assert_eq!(a.await.unwrap(), Err("KDrive input queue closed."));
        assert_eq!(b.await.unwrap(), Err("KDrive input queue closed."));
        assert_eq!(*written.lock().unwrap(), 1);
        assert_eq!(
            queue.enqueue(&[action_packet(4)]).await,
            Err("KDrive input queue closed.")
        );
    }

    #[tokio::test]
    async fn overflow_fails_closed_rather_than_silently_losing_a_translated_event() {
        let queue = KDriveInputQueue::with_limits(
            |_| std::future::pending::<Result<(), &'static str>>(),
            Duration::from_secs(1),
            1,
        )
        .unwrap();
        let qa = Arc::clone(&queue);
        let first = tokio::spawn(async move { qa.enqueue(&[action_packet(2)]).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let overflow = queue.enqueue(&[action_packet(3)]).await;
        assert_eq!(overflow, Err("KDrive input queue limit exceeded."));
        assert_eq!(
            first.await.unwrap(),
            Err("KDrive input queue limit exceeded.")
        );
        assert_eq!(
            queue.enqueue(&[action_packet(4)]).await,
            Err("KDrive input queue limit exceeded.")
        );
    }

    #[tokio::test]
    async fn invalid_limits_are_rejected_and_translator_actions_flow_in_order() {
        assert!(KDriveInputQueue::with_limits(|_| async { Ok(()) }, Duration::ZERO, 1).is_err());
        assert!(
            KDriveInputQueue::with_limits(|_| async { Ok(()) }, Duration::from_secs(1), 0).is_err()
        );

        let mut translator = KDriveInputTranslator::new(KDriveInputOptions::default());
        let key = |code: &str, down: bool| DesktopInputEvent::Key {
            code: code.to_string(),
            down,
            alt_graph: false,
        };
        let mut actions = Vec::new();
        for ev in [
            key("ShiftLeft", true),
            key("KeyA", true),
            key("KeyA", false),
            key("ShiftLeft", false),
            key("KeyB", true),
        ] {
            actions.extend(translator.translate(&ev).unwrap());
        }
        let writes: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&writes);
        let queue = KDriveInputQueue::new(move |pkt| {
            let sink = Arc::clone(&sink);
            async move {
                sink.lock().unwrap().push(packet_type(&pkt));
                Ok(())
            }
        });
        let q = Arc::clone(&queue);
        let work = tokio::spawn(async move { q.enqueue(&actions).await.unwrap() });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(*writes.lock().unwrap(), vec![2, 3, 3, 8]);
        assert!(queue.acknowledge_barrier());
        work.await.unwrap();
        assert_eq!(*writes.lock().unwrap(), vec![2, 3, 3, 8, 2]);
    }
}
