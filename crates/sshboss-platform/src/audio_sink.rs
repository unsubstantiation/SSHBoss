//! Shared PCM16 playback sink and microphone source used by protocol audio
//! that arrives as host-decoded samples (X2Go's ESD sound today). The caller
//! owns the sample queues; this module owns the native I/O threads.
//!
//! Real output requires the `rdp-backends` feature (the same gate as the
//! RDPSND native backend, so host tools never acquire audio-device
//! dependencies by linking this crate): CPAL on desktop, AAudio via CPAL
//! on Android. Without the feature the sink is inert: samples stay
//! queued (callers cap the queue) and dropping the guard is a no-op.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Keeps one playback thread alive; dropping it stops and joins the
/// thread.
pub struct AudioSinkGuard {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl AudioSinkGuard {
    /// A guard with no thread (tests, unsupported targets).
    pub fn noop() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(true)),
            thread: None,
        }
    }
}

impl Drop for AudioSinkGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Starts consuming `queue` (source-format PCM16) on a dedicated
/// thread, converting to the output device layout as needed.
pub fn spawn_pcm16_sink(
    queue: Arc<Mutex<VecDeque<i16>>>,
    channels: u16,
    sample_rate: u32,
) -> AudioSinkGuard {
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("sshboss-pcm-playback".to_string())
        .spawn(move || playback_thread_main(queue, thread_stop, channels, sample_rate))
        .ok();
    AudioSinkGuard { stop, thread }
}

#[cfg(all(feature = "rdp-backends"))]
fn playback_thread_main(
    queue: Arc<Mutex<VecDeque<i16>>>,
    stop: Arc<AtomicBool>,
    channels: u16,
    sample_rate: u32,
) {
    // A platform audio backend may panic instead of returning an error
    // when no usable output device/context exists (notably Android's
    // AAudio host before an app context is available). Remote-audio
    // playback is best-effort: never let it take the process down.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        playback_thread_main_cpal(queue, stop, channels, sample_rate);
    }));
    if result.is_err() {
        tracing::warn!("audio playback backend failed; remote audio stays silent for this session");
    }
}

#[cfg(all(feature = "rdp-backends"))]
fn playback_thread_main_cpal(
    queue: Arc<Mutex<VecDeque<i16>>>,
    stop: Arc<AtomicBool>,
    channels: u16,
    sample_rate: u32,
) {
    use cpal::traits::{DeviceTrait, HostTrait};

    let host = cpal::default_host();
    let Some(device) = host.default_output_device() else {
        return;
    };
    // Prefer the stream's own format; fall back to the device default and
    // let the callback convert (mono<->stereo, nearest-neighbour rate).
    let wanted = cpal::StreamConfig {
        channels,
        sample_rate,
        buffer_size: cpal::BufferSize::Default,
    };
    if let Some(stream) = open_pcm_stream(&device, &wanted, channels, sample_rate, &queue) {
        let _stream = stream;
        wait_for_stop(&stop);
        return;
    }
    if let Ok(default_config) = device.default_output_config() {
        let config = default_config.config();
        if let Some(stream) = open_pcm_stream(&device, &config, channels, sample_rate, &queue) {
            let _stream = stream;
            wait_for_stop(&stop);
        }
    }
}

#[cfg(not(all(feature = "rdp-backends")))]
fn playback_thread_main(
    _queue: Arc<Mutex<VecDeque<i16>>>,
    _stop: Arc<AtomicBool>,
    _channels: u16,
    _sample_rate: u32,
) {
    // No native audio on this target/feature set; the queue is drained
    // by nobody and the caller's cap keeps it bounded.
}

#[cfg(all(feature = "rdp-backends"))]
fn open_pcm_stream(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    source_channels: u16,
    source_rate: u32,
    queue: &Arc<Mutex<VecDeque<i16>>>,
) -> Option<cpal::Stream> {
    use cpal::traits::{DeviceTrait, StreamTrait};

    let stream = device
        .build_output_stream_raw(
            config,
            cpal::SampleFormat::I16,
            make_callback(
                Arc::clone(queue),
                source_channels,
                source_rate,
                config.channels,
                config.sample_rate,
            ),
            |_| {},
            None,
        )
        .ok()?;
    stream.play().ok()?;
    Some(stream)
}

#[cfg(all(feature = "rdp-backends"))]
fn wait_for_stop(stop: &AtomicBool) {
    use std::time::Duration;

    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Builds the cpal data callback: pulls source-format frames from the
/// queue and converts them to the device layout with a persistent
/// accumulator (nearest-neighbour rate conversion, mono duplicated /
/// stereo averaged when channel counts differ). Runs on the audio
/// thread; a contended lock yields silence for that period instead of
/// blocking it.
#[cfg(all(feature = "rdp-backends"))]
fn make_callback(
    queue: Arc<Mutex<VecDeque<i16>>>,
    source_channels: u16,
    source_rate: u32,
    device_channels: u16,
    device_rate: u32,
) -> impl FnMut(&mut cpal::Data, &cpal::OutputCallbackInfo) + Send {
    let mut last_frame = [0i16; 2];
    let mut started = false;
    let mut accumulator: u64 = 0;
    move |data: &mut cpal::Data, _info: &cpal::OutputCallbackInfo| {
        let Some(samples) = data.as_slice_mut::<i16>() else {
            return;
        };
        let Ok(mut queue) = queue.try_lock() else {
            samples.fill(0);
            return;
        };
        samples.fill(0);
        let device_channels = usize::from(device_channels.max(1));
        let source_channels = usize::from(source_channels.max(1));
        let total_frames = samples.len() / device_channels;
        for frame in 0..total_frames {
            accumulator += u64::from(source_rate.max(1));
            let mut consumed = false;
            while accumulator >= u64::from(device_rate.max(1)) {
                accumulator -= u64::from(device_rate.max(1));
                if queue.len() >= source_channels {
                    last_frame[0] = queue.pop_front().unwrap_or(0);
                    last_frame[1] = if source_channels > 1 {
                        queue.pop_front().unwrap_or(0)
                    } else {
                        last_frame[0]
                    };
                    consumed = true;
                } else {
                    // Starved mid-period: drop the fractional debt and emit
                    // the held frame (or silence before the first frame).
                    accumulator = 0;
                    break;
                }
            }
            if consumed {
                started = true;
            }
            if !started {
                continue;
            }
            let (left, right) = match (source_channels, device_channels) {
                (2, 1) => {
                    let mixed = (i32::from(last_frame[0]) + i32::from(last_frame[1])) / 2;
                    (mixed as i16, mixed as i16)
                }
                (1, _) => (last_frame[0], last_frame[0]),
                _ => (last_frame[0], last_frame[1]),
            };
            let base = frame * device_channels;
            samples[base] = left;
            if device_channels > 1 {
                samples[base + 1] = right;
            }
        }
    }
}

/// Microphone capture source for ESD record/monitor streams.
///
/// Captures audio from the default input device and pushes PCM16 samples
/// to the provided queue. The caller owns the queue and is responsible for
/// reading from it and encoding to ESD format.
pub struct MicrophoneSource {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MicrophoneSource {
    /// A source with no thread (tests, unsupported targets).
    pub fn noop() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(true)),
            thread: None,
        }
    }
}

impl Drop for MicrophoneSource {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Starts capturing microphone audio and pushing PCM16 samples to `queue`.
///
/// The queue should be bounded by the caller to avoid unbounded growth.
/// Returns a `MicrophoneSource` guard that stops capture when dropped.
pub fn spawn_microphone_source(
    queue: Arc<Mutex<VecDeque<i16>>>,
    channels: u16,
    sample_rate: u32,
) -> MicrophoneSource {
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("sshboss-mic-capture".to_string())
        .spawn(move || microphone_thread_main(queue, thread_stop, channels, sample_rate))
        .ok();
    MicrophoneSource { stop, thread }
}

#[cfg(all(feature = "rdp-backends"))]
fn microphone_thread_main(
    queue: Arc<Mutex<VecDeque<i16>>>,
    stop: Arc<AtomicBool>,
    channels: u16,
    sample_rate: u32,
) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        microphone_thread_main_cpal(queue, stop, channels, sample_rate);
    }));
    if result.is_err() {
        tracing::warn!("microphone capture backend failed; remote microphone stays silent for this session");
    }
}

#[cfg(all(feature = "rdp-backends"))]
fn microphone_thread_main_cpal(
    queue: Arc<Mutex<VecDeque<i16>>>,
    stop: Arc<AtomicBool>,
    channels: u16,
    sample_rate: u32,
) {
    use cpal::traits::{DeviceTrait, HostTrait};

    let host = cpal::default_host();
    let Some(device) = host.default_input_device() else {
        tracing::debug!("no default input device available for microphone capture");
        return;
    };

    // Prefer the requested format; fall back to the device default.
    let wanted = cpal::StreamConfig {
        channels,
        sample_rate,
        buffer_size: cpal::BufferSize::Default,
    };
    if let Some(stream) = open_input_stream(&device, &wanted, channels, sample_rate, &queue) {
        let _stream = stream;
        wait_for_stop(&stop);
        return;
    }
    if let Ok(default_config) = device.default_input_config() {
        let config = default_config.config();
        if let Some(stream) = open_input_stream(&device, &config, channels, sample_rate, &queue) {
            let _stream = stream;
            wait_for_stop(&stop);
        }
    }
}

#[cfg(not(all(feature = "rdp-backends")))]
fn microphone_thread_main(
    _queue: Arc<Mutex<VecDeque<i16>>>,
    _stop: Arc<AtomicBool>,
    _channels: u16,
    _sample_rate: u32,
) {
    // No native audio on this target/feature set; microphone capture is unavailable.
}

#[cfg(all(feature = "rdp-backends"))]
fn open_input_stream(
    device: &cpal::Device,
    config: &cpal::StreamConfig,
    source_channels: u16,
    source_rate: u32,
    queue: &Arc<Mutex<VecDeque<i16>>>,
) -> Option<cpal::Stream> {
    use cpal::traits::{DeviceTrait, StreamTrait};

    let stream = device
        .build_input_stream_raw(
            config,
            cpal::SampleFormat::I16,
            make_input_callback(
                Arc::clone(queue),
                source_channels,
                source_rate,
                config.channels,
                config.sample_rate,
            ),
            |_| {},
            None,
        )
        .ok()?;
    stream.play().ok()?;
    Some(stream)
}

/// Builds the cpal input data callback: captures device-format frames and
/// converts them to source-format samples, pushing to the queue.
///
/// Handles channel count and sample rate conversion similar to playback,
/// but in reverse: device input → source format.
#[cfg(all(feature = "rdp-backends"))]
fn make_input_callback(
    queue: Arc<Mutex<VecDeque<i16>>>,
    source_channels: u16,
    source_rate: u32,
    device_channels: u16,
    device_rate: u32,
) -> impl FnMut(&cpal::Data, &cpal::InputCallbackInfo) + Send {
    let mut accumulator: u64 = 0;
    let mut last_frame = [0i16; 2];

    move |data: &cpal::Data, _info: &cpal::InputCallbackInfo| {
        let Some(samples) = data.as_slice::<i16>() else {
            return;
        };

        let Ok(mut queue) = queue.try_lock() else {
            return;
        };

        let device_channels = usize::from(device_channels.max(1));
        let source_channels = usize::from(source_channels.max(1));
        let total_frames = samples.len() / device_channels;

        // Convert device format to source format with resampling
        for frame in 0..total_frames {
            let base = frame * device_channels;
            let (left, right) = if device_channels == 1 {
                let sample = samples[base];
                (sample, sample)
            } else {
                (samples[base], samples[base + 1])
            };

            last_frame[0] = left;
            last_frame[1] = right;

            // Simple resampling: accumulate fractional frames
            accumulator += u64::from(device_rate.max(1));
            while accumulator >= u64::from(source_rate.max(1)) {
                accumulator -= u64::from(source_rate.max(1));
                // Push source-format samples to queue
                queue.push_back(last_frame[0]);
                if source_channels > 1 {
                    queue.push_back(last_frame[1]);
                }
            }
        }

        // Cap the queue to prevent unbounded growth (4 seconds at 44.1kHz stereo)
        const MAX_QUEUE_SIZE: usize = 44_100 * 2 * 4;
        while queue.len() > MAX_QUEUE_SIZE {
            queue.pop_front();
        }
    }
}
