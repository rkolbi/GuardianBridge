"""
Live NOAA Weather Radio audio for the MAP/MOP "Weather radio" button.

The receiver (noaa_same_receiver.py) runs relay() between rtl_fm and the SAME decoder. Every
block goes to the decoder first, exactly as the direct pipe did; a copy is then offered to
AudioTap.feed(), which never waits. If the encoder or a listener is slow, audio is dropped,
never alert decoding.

    rtl_fm -> relay -> multimon-ng (alerts, unchanged)
                 \\-> AudioTap.feed -> ffmpeg (MP3, only while someone listens) -> listeners

Listeners connect to a Unix socket (data/noaa_audio.sock); map-items/api_noaa_audio.php checks
the MAP/MOP sign-in and passes the MP3 stream to the browser.

SignalMonitor gets the same copy (also never waiting) and tells whether a station is heard at
all: a knocked-over antenna leaves the receiver "listening" to pure static, and alerts silently
stop arriving.
"""
import array
import math
import logging
import os
import select
import socket
import subprocess
import sys
import threading
import time

SAMPLE_RATE = 22050
BYTES_PER_SAMPLE = 2  # s16le mono. A split sample turns everything after it into noise.
MAX_LISTENERS = 8
# A listener this far behind (about 30 s of audio) is disconnected; its browser reconnects.
MAX_CLIENT_BACKLOG = 128 * 1024
# Audio waiting for the encoder (about 1.5 s); beyond this, new blocks are dropped whole.
MAX_PCM_BUFFER = 64 * 1024
# Keep the encoder running this long after the last listener leaves (page reloads, tab switches).
ENCODER_IDLE_SECONDS = 20
# How often the socket file is checked (recreated if something removed it).
SOCKET_CHECK_SECONDS = 30
# After the encoder fails, wait this long before trying again (no restart storm, no log flood).
ENCODER_RETRY_SECONDS = 30
# For listeners only (the SAME decoder gets the raw audio): voice band 250-3400 Hz plus FFT noise
# reduction, like SDR++'s low-pass and "Voice" noise reduction. On a weak station measured
# 2026-12-12 this turned hiss-covered audio into clear speech (pauses between words audible).
LISTEN_FILTER = "highpass=f=250,lowpass=f=3400,afftdn=nr=18:nf=-30:tn=1"
ENCODER_CMD = [
    "ffmpeg", "-hide_banner", "-loglevel", "error", "-nostdin",
    "-f", "s16le", "-ar", str(SAMPLE_RATE), "-ac", "1", "-i", "pipe:0",
    "-af", LISTEN_FILTER,
    "-c:a", "libmp3lame", "-b:a", "32k", "-f", "mp3", "-flush_packets", "1", "pipe:1",
]


# --- is a station heard at all? ---------------------------------------------------------------
# FM-demodulated static has a flat loudness envelope; a station (NOAA voice runs continuously)
# rises and falls with speech. Envelope variation = std/mean of the loudness of 50 ms windows,
# measured 2026-12-12 on this gateway's dongle: pure static 0.02-0.06 at every gain, the real
# (weak) station 0.20-0.41. The ratio does not depend on gain or volume.
SIGNAL_SAMPLE_SECONDS = 8        # length of each sample
SIGNAL_SAMPLE_EVERY = 60         # one sample a minute
SIGNAL_FIRST_SAMPLE_AFTER = 10   # skip the first seconds after tuning
SIGNAL_STATIC_BELOW = 0.10       # a sample below this is static only
SIGNAL_HEARD_FROM = 0.15         # a sample from this is a station (between: no change)
SIGNAL_NONE_AFTER = 5 * 60       # "no station" only after this long of static-only samples (5 in a row)
SIGNAL_MIN_SAMPLES = 5


CLIP_LEVEL = 32000   # a sample this loud or louder counts as clipped (full scale is 32767)


def audio_level(pcm):
    """(level in dBFS, percent of samples clipped) of s16le mono audio; (None, None) if empty.
    This is the demodulated audio, not the antenna signal strength."""
    x = array.array("h")
    x.frombytes(pcm[: len(pcm) // 2 * 2])
    if sys.byteorder != "little":
        x.byteswap()
    if not x:
        return None, None
    power = (math.sumprod(x, x) if hasattr(math, "sumprod") else sum(v * v for v in x)) / len(x)
    clipped = 0
    if max(x) >= CLIP_LEVEL or min(x) <= -CLIP_LEVEL:   # usually not: skip the count
        clipped = sum(1 for v in x if v >= CLIP_LEVEL or v <= -CLIP_LEVEL)
    dbfs = 20 * math.log10(max(math.sqrt(power) / 32768, 1e-6))
    return round(dbfs, 1), round(100 * clipped / len(x), 3)


def envelope_variation(pcm, window=SAMPLE_RATE // 20):
    """std/mean of the RMS of 50 ms windows of s16le mono audio (0 for silence or too little)."""
    x = array.array("h")
    x.frombytes(pcm[: len(pcm) // 2 * 2])
    if sys.byteorder != "little":
        x.byteswap()
    levels = []
    for i in range(0, len(x) - window + 1, window):
        seg = x[i:i + window]
        levels.append(math.sqrt(sum(v * v for v in seg) / window))
    if len(levels) < 4:
        return 0.0
    mean = sum(levels) / len(levels)
    if mean < 1.0:
        return 0.0   # digital silence: nothing to judge
    return math.sqrt(sum((v - mean) ** 2 for v in levels) / len(levels)) / mean


def _biquad(x, b, a):
    out = [0.0] * len(x)
    x1 = x2 = y1 = y2 = 0.0
    b0, b1, b2 = b
    a1, a2 = a
    for i, v in enumerate(x):
        y = b0 * v + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2
        x2, x1, y2, y1 = x1, v, y1, y
        out[i] = y
    return out


def _filter_coeffs(kind, freq, rate=SAMPLE_RATE, q=0.7071):
    w = 2 * math.pi * freq / rate
    c, alpha = math.cos(w), math.sin(w) / (2 * q)
    b = [(1 - c) / 2, 1 - c, (1 - c) / 2] if kind == "lowpass" else [(1 + c) / 2, -(1 + c), (1 + c) / 2]
    a0 = 1 + alpha
    return [v / a0 for v in b], [-2 * c / a0, (1 - alpha) / a0]


def voice_band(pcm):
    """The 250-3400 Hz band of s16le mono audio (the band listeners hear, see LISTEN_FILTER).
    On a weak station the raw audio is mostly hiss, which hides the speech from
    envelope_variation; in the voice band the speech stands out while static stays flat
    (measured 2026-12-20: static 0.02-0.03 either way; speech under hiss 14 dB louder 0.19
    instead of 0.03). About 0.1 s of arithmetic for an 8-second sample."""
    x = array.array("h")
    x.frombytes(pcm[: len(pcm) // 2 * 2])
    if sys.byteorder != "little":
        x.byteswap()
    y = _biquad(_biquad(x, *_filter_coeffs("highpass", 250)), *_filter_coeffs("lowpass", 3400))
    out = array.array("h", (max(-32768, min(32767, int(v))) for v in y))
    if sys.byteorder != "little":
        out.byteswap()
    return out.tobytes()


class SignalMonitor:
    """Samples the audio now and then and decides: "checking", "heard" or "none" (static only).

    feed() runs in the relay thread and never waits; poll() runs in the receiver's loop and does
    the arithmetic (about 50 ms a minute).
    """

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._buf = bytearray()
        self._ready = None
        self.levels_taken = 0   # level readings so far (never reset: the receiver tracks new ones)
        self.reset()

    def reset(self):
        """New station or new pipeline: judge afresh."""
        now = self._clock()
        with self._lock:
            self._buf = bytearray()
            self._ready = None
            self._next_at = now + SIGNAL_FIRST_SAMPLE_AFTER
        self._started = now
        self._last_signal = None
        self._samples = 0
        self.state = "checking"
        self.variation = None
        self.level_dbfs = self.clipped_percent = None   # of the latest sample

    def feed(self, pcm):
        if not self._lock.acquire(blocking=False):
            return
        try:
            if self._ready is not None or self._clock() < self._next_at:
                return
            want = SIGNAL_SAMPLE_SECONDS * SAMPLE_RATE * BYTES_PER_SAMPLE
            self._buf.extend(pcm[: want - len(self._buf)])
            if len(self._buf) >= want:
                self._ready, self._buf = bytes(self._buf), bytearray()
                self._next_at = self._clock() + SIGNAL_SAMPLE_EVERY
        except Exception:
            pass
        finally:
            self._lock.release()

    def poll(self):
        """Judge a finished sample, if any. Returns the new state when it changed, else None."""
        with self._lock:
            pcm, self._ready = self._ready, None
        if pcm is None:
            return None
        self.level_dbfs, self.clipped_percent = audio_level(pcm)
        self.levels_taken += 1
        return self.judge(envelope_variation(voice_band(pcm)))   # judged on what listeners hear

    def judge(self, variation):
        now = self._clock()
        self._samples += 1
        self.variation = variation
        before = self.state
        if variation >= SIGNAL_HEARD_FROM:
            self._last_signal = now
            self.state = "heard"
        elif variation >= SIGNAL_STATIC_BELOW:
            self._last_signal = now          # weak: not "no station", but not proof of recovery
            if self.state == "checking":
                self.state = "heard"
        elif (now - (self._last_signal or self._started) >= SIGNAL_NONE_AFTER
              and self._samples >= SIGNAL_MIN_SAMPLES):
            self.state = "none"
        return self.state if self.state != before else None


class AudioTap:
    def __init__(self, socket_path, encoder_cmd=None, max_listeners=MAX_LISTENERS):
        self.socket_path = socket_path
        self.encoder_cmd = list(encoder_cmd or ENCODER_CMD)
        self.max_listeners = max_listeners
        self._lock = threading.Lock()   # guards _pcm (relay thread appends, server thread writes out)
        self._pcm = bytearray()         # whole samples waiting for the encoder
        self._wanted = False            # an encoder is running: feed() keeps the audio
        self._encoder = None
        self._clients = {}              # socket -> bytearray of MP3 not yet sent
        self._last_listener = 0.0
        self._encoder_retry_at = 0.0     # monotonic time before which no new encoder is started
        self._server = None
        self._inode = None              # our socket file, to recognise it (and never delete another's)
        self._next_socket_check = 0.0
        self._stop = False
        self._thread = None
        self.dropped_blocks = 0

    # --- called by the receiver ------------------------------------------------------------
    def start(self):
        if self._socket_in_use():
            logging.error(f"Weather radio audio: {self.socket_path} is served by another running receiver; "
                          "live audio is off in this one.")
            return False
        if not self._bind():
            return False
        self._thread = threading.Thread(target=self._serve, name="noaa-audio", daemon=True)
        self._thread.start()
        return True

    def stop(self):
        self._stop = True
        if self._thread:
            self._thread.join(timeout=5)

    def _socket_in_use(self):
        """Another live process answers on the socket path (a stale file does not)."""
        if not os.path.exists(self.socket_path):
            return False
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(1)
        try:
            probe.connect(self.socket_path)
            return True
        except OSError:
            return False
        finally:
            probe.close()

    def _bind(self):
        try:
            if os.path.exists(self.socket_path):
                os.unlink(self.socket_path)   # stale: nobody answers on it
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(self.socket_path)
            os.chmod(self.socket_path, 0o660)   # the web server's group may connect
            server.listen(4)
            server.setblocking(False)
            self._inode = os.stat(self.socket_path).st_ino
        except OSError as e:
            logging.error(f"Weather radio audio unavailable (socket {self.socket_path}): {e}")
            return False
        old, self._server = self._server, server
        if old is not None:
            try:
                old.close()
            except OSError:
                pass
        return True

    def _ours(self):
        try:
            return os.stat(self.socket_path).st_ino == self._inode
        except OSError:
            return False

    def _check_socket(self):
        """Recreate the socket file if something removed it; leave it alone if another process
        now serves that path."""
        now = time.monotonic()
        if now < self._next_socket_check:
            return
        self._next_socket_check = now + SOCKET_CHECK_SECONDS
        if self._ours():
            return
        if os.path.exists(self.socket_path) and self._socket_in_use():
            logging.error("Weather radio audio: another process took over the audio socket.")
            return
        logging.warning("Weather radio audio socket was removed; recreating it.")
        self._bind()

    def feed(self, pcm):
        """Offer whole samples of audio. Never blocks and never raises: alerts come first."""
        if not self._wanted:
            return
        if not self._lock.acquire(blocking=False):
            self.dropped_blocks += 1   # whole samples dropped: the stream stays aligned
            return
        try:
            if len(self._pcm) + len(pcm) > MAX_PCM_BUFFER:
                self.dropped_blocks += 1
            else:
                self._pcm.extend(pcm)
        except Exception:
            self.dropped_blocks += 1
        finally:
            self._lock.release()

    @property
    def listeners(self):
        return len(self._clients)

    # --- server thread ---------------------------------------------------------------------
    def _serve(self):
        while not self._stop:
            try:
                self._serve_once()
            except Exception as e:
                logging.error(f"Weather radio audio error: {e}", exc_info=True)
                self._stop_encoder()
                time.sleep(1)
        self._stop_encoder()
        for client in list(self._clients):
            self._drop(client)
        try:
            self._server.close()
        except OSError:
            pass
        if self._ours():   # never delete another receiver's socket
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass

    def _serve_once(self):
        self._check_socket()
        enc = self._encoder
        enc_out = enc.stdout.fileno() if enc else None
        enc_in = enc.stdin.fileno() if enc else None
        readers = [self._server] + list(self._clients) + ([enc_out] if enc else [])
        writers = [c for c, pending in self._clients.items() if pending]
        if enc and self._pcm:
            writers.append(enc_in)
        readable, writable, _ = select.select(readers, writers, [], 0.1)
        # Encoder pipes are handled before new listeners are accepted, and only while that same
        # encoder still runs: a closed pipe's number may be reused by a new listener's socket.
        if enc is not None and enc_out in readable and self._encoder is enc:
            self._read_encoder()
        if enc is not None and enc_in in writable and self._encoder is enc:
            self._write_encoder(enc_in)
        for r in readable:
            if r is self._server:
                self._accept()
            elif isinstance(r, socket.socket):
                self._client_readable(r)
        for w in writable:
            if isinstance(w, socket.socket):
                self._send(w)
        now = time.monotonic()
        if self._encoder is not None and self._encoder.poll() is not None:
            self._encoder_failed("the audio encoder stopped unexpectedly")
        if self._clients:
            self._last_listener = now
            if self._encoder is None:
                if now >= self._encoder_retry_at:
                    self._start_encoder()
                else:
                    for client in list(self._clients):
                        self._drop(client)   # their browsers retry; status shows the station meanwhile
        elif self._encoder is not None and now - self._last_listener > ENCODER_IDLE_SECONDS:
            self._stop_encoder()

    def _encoder_failed(self, why):
        logging.warning(f"Weather radio audio: {why}; listeners disconnected, retrying in "
                        f"{ENCODER_RETRY_SECONDS} s.")
        self._stop_encoder()
        self._encoder_retry_at = time.monotonic() + ENCODER_RETRY_SECONDS
        for client in list(self._clients):
            self._drop(client)

    def _accept(self):
        try:
            client, _ = self._server.accept()
        except (BlockingIOError, InterruptedError):
            return
        if len(self._clients) >= self.max_listeners:
            client.close()
            return
        client.setblocking(False)
        self._clients[client] = bytearray()
        logging.info(f"Weather radio listener connected ({len(self._clients)} listening).")

    def _client_readable(self, client):
        try:
            if client.recv(1024):
                return  # listeners have nothing to say; ignore
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            pass
        self._drop(client)

    def _send(self, client):
        pending = self._clients.get(client)
        if not pending:
            return
        try:
            sent = client.send(pending)
            del pending[:sent]
        except (BlockingIOError, InterruptedError):
            pass
        except OSError:
            self._drop(client)

    def _drop(self, client):
        self._clients.pop(client, None)
        try:
            client.close()
        except OSError:
            pass
        logging.info(f"Weather radio listener left ({len(self._clients)} listening).")

    def _write_encoder(self, fd):
        with self._lock:
            chunk = bytes(self._pcm[:65536])
        if not chunk:
            return
        try:
            written = os.write(fd, chunk)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._encoder_failed("the audio encoder stopped taking audio")
            return
        with self._lock:
            del self._pcm[:written]   # a partial write keeps the rest: the byte stream stays continuous

    def _read_encoder(self):
        try:
            data = os.read(self._encoder.stdout.fileno(), 16384)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            data = b""
        if not data:
            self._encoder_failed("the audio encoder closed its output")
            return
        for client, pending in list(self._clients.items()):
            if len(pending) + len(data) > MAX_CLIENT_BACKLOG:
                self._drop(client)   # far behind: its browser reconnects and starts fresh
            else:
                pending.extend(data)

    def _start_encoder(self):
        try:
            proc = subprocess.Popen(self.encoder_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL)
        except OSError as e:
            logging.error(f"Could not start the weather radio audio encoder (is ffmpeg installed?): {e}")
            self._encoder_retry_at = time.monotonic() + ENCODER_RETRY_SECONDS
            for client in list(self._clients):
                self._drop(client)
            return
        os.set_blocking(proc.stdin.fileno(), False)
        os.set_blocking(proc.stdout.fileno(), False)
        with self._lock:
            self._pcm.clear()   # starts on a sample boundary: feed() only ever adds whole samples
            self._encoder = proc
            self._wanted = True
        logging.info("Weather radio audio encoder started.")

    def _stop_encoder(self):
        with self._lock:
            proc, self._encoder, self._wanted = self._encoder, None, False
            self._pcm.clear()
        if proc is None:
            return
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        except OSError:
            pass
        logging.info("Weather radio audio encoder stopped.")


class AudioFlow:
    """When audio last reached the SAME decoder, for the receiver's stall watchdog: rtl_fm can stay
    running yet stop producing audio (a USB hiccup), and a decoder can hang. Either way the
    receiver used to wait silently while its status still looked healthy."""

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self.last = clock()

    def mark(self):
        self.last = self._clock()

    def silent_for(self):
        return self._clock() - self.last


def relay(src, dst, tap, chunk=4096, monitor=None, flow=None):
    """Copy rtl_fm's audio to the SAME decoder, offering each block to the audio tap and the
    signal monitor (either may be None). flow (AudioFlow) is marked each time audio reaches the
    decoder.

    Writing to the decoder blocks exactly as the direct pipe did. Reads may end mid-sample, so
    the tap gets whole samples only (counted from the start of this rtl_fm stream). When either
    side closes, the decoder's input is closed so the receiver sees the pipeline stop.
    """
    src_fd = src.fileno()
    carry = b""
    try:
        while True:
            data = os.read(src_fd, chunk)
            if not data:
                break
            dst.write(data)
            dst.flush()
            if flow is not None:
                flow.mark()
            try:
                block = carry + data
                whole = len(block) - (len(block) % BYTES_PER_SAMPLE)
                carry = block[whole:]
                if whole:
                    for sink in (tap, monitor):
                        if sink is not None:
                            try:
                                sink.feed(block[:whole])
                            except Exception:
                                pass  # feed() does not raise; even if it did, alerts must keep flowing
            except Exception:
                pass
    except (OSError, ValueError):
        pass
    finally:
        for stream in (dst, src):
            try:
                stream.close()
            except (OSError, ValueError):
                pass
