"""Live NOAA audio: alert decoding never waits for listeners; listeners get the station audio."""
import array
import io
import math
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
import noaa_audio  # noqa: E402


def _wait(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


class RelayTests(unittest.TestCase):
    def _pipe_relay(self, payload, tap):
        r, w = os.pipe()
        os.write(w, payload)
        os.close(w)
        out = io.BytesIO()
        out.close = lambda: None  # keep the contents readable after relay closes it
        noaa_audio.relay(os.fdopen(r, "rb", buffering=0), out, tap, chunk=1000)
        return out.getvalue()

    def test_decoder_gets_every_byte_even_if_the_tap_fails(self):
        payload = os.urandom(50_000)

        class BrokenTap:
            def feed(self, data):
                raise RuntimeError("encoder exploded")

        self.assertEqual(self._pipe_relay(payload, BrokenTap()), payload)

    def test_decoder_gets_every_byte_while_the_tap_is_busy(self):
        payload = os.urandom(50_000)
        tap = noaa_audio.AudioTap("/nonexistent/sock")
        tap._wanted = True           # pretend an encoder is running ...
        tap._lock.acquire()          # ... and busy: every block is skipped, none waits
        try:
            started = time.time()
            self.assertEqual(self._pipe_relay(payload, tap), payload)
            self.assertLess(time.time() - started, 2)
        finally:
            tap._lock.release()
        self.assertEqual(tap.dropped_blocks, 50)

    def test_tap_gets_whole_samples_in_order_whatever_the_read_sizes(self):
        payload = os.urandom(30_001)   # odd length: the last half-sample is never sent
        r, w = os.pipe()
        got = []

        class Tap:
            def feed(self, data):
                got.append(bytes(data))

        def writer():
            pos = 0
            for size in (1, 3, 4095, 7, 2, 999) * 100:
                if pos >= len(payload):
                    break
                os.write(w, payload[pos:pos + size])
                pos += size
                time.sleep(0.0005)   # separate reads: blocks end mid-sample
            os.write(w, payload[pos:])
            os.close(w)

        t = threading.Thread(target=writer)
        t.start()
        out = io.BytesIO()
        out.close = lambda: None
        noaa_audio.relay(os.fdopen(r, "rb", buffering=0), out, Tap(), chunk=4096)
        t.join()
        self.assertEqual(out.getvalue(), payload)               # decoder: every byte
        self.assertTrue(all(len(b) % 2 == 0 for b in got))     # tap: whole samples only
        self.assertEqual(b"".join(got), payload[:30_000])       # ... in order, none lost
        self.assertGreater(len(got), 10)

    def test_feed_without_listeners_does_nothing(self):
        tap = noaa_audio.AudioTap("/nonexistent/sock")
        tap.feed(b"\x00" * 4096)
        self.assertEqual(tap.dropped_blocks, 0)


class AudioTapTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "noaa_audio.sock")
        self.tap = noaa_audio.AudioTap(self.path, encoder_cmd=["cat"], max_listeners=2)
        self.assertTrue(self.tap.start())
        self.addCleanup(self.tap.stop)

    def _listener(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self.path)
        s.settimeout(3)
        self.addCleanup(s.close)
        return s

    def _recv(self, s, n):
        got = b""
        while len(got) < n:
            chunk = s.recv(n - len(got))
            if not chunk:
                break
            got += chunk
        return got

    def test_listener_receives_the_audio_and_encoder_runs_only_while_listening(self):
        self.assertIsNone(self.tap._encoder)
        s = self._listener()
        self.assertTrue(_wait(lambda: self.tap._wanted))
        data = os.urandom(20_000)
        for i in range(0, len(data), 4000):
            self.tap.feed(data[i:i + 4000])
        self.assertEqual(self._recv(s, len(data)), data)
        self.assertEqual(oct(os.stat(self.path).st_mode & 0o777), "0o660")
        s.close()
        with mock.patch.object(noaa_audio, "ENCODER_IDLE_SECONDS", 0.1):
            self.assertTrue(_wait(lambda: self.tap._encoder is None))

    def test_two_listeners_get_the_same_audio_and_extra_ones_are_refused(self):
        a, b = self._listener(), self._listener()
        self.assertTrue(_wait(lambda: self.tap.listeners == 2 and self.tap._wanted))
        c = self._listener()
        self.assertEqual(c.recv(10), b"")  # over the limit: closed at once
        self.tap.feed(b"hello weather")
        self.assertEqual(self._recv(a, 13), b"hello weather")
        self.assertEqual(self._recv(b, 13), b"hello weather")

    def test_a_listener_that_stops_reading_is_disconnected_not_waited_for(self):
        self._listener()  # connected, never reads
        fast = self._listener()
        self.assertTrue(_wait(lambda: self.tap._wanted))
        with mock.patch.object(noaa_audio, "MAX_CLIENT_BACKLOG", 64 * 1024):
            received = bytearray()
            fast.settimeout(0.05)
            for _ in range(400):  # ~1.6 MB; the slow one never reads
                self.tap.feed(b"\x01" * 4000)
                try:
                    received += fast.recv(65536)
                except socket.timeout:
                    pass
            self.assertTrue(_wait(lambda: self.tap.listeners == 1))
        self.assertGreater(len(received), 100_000)

    def test_encoder_that_cannot_start_does_not_stop_the_tap(self):
        self.tap.encoder_cmd = ["/nonexistent/ffmpeg"]
        s = self._listener()
        self.assertEqual(s.recv(10), b"")   # dropped: nothing to play
        self.tap.feed(b"\x00" * 100)         # still safe to call
        self.tap.encoder_cmd = ["cat"]
        self.assertGreater(self.tap._encoder_retry_at, time.monotonic())   # waits before retrying
        self.tap._encoder_retry_at = 0                                      # (the wait, shortened)
        s2 = self._listener()
        self.assertTrue(_wait(lambda: self.tap._wanted))
        self.tap.feed(b"back")
        self.assertEqual(self._recv(s2, 4), b"back")


class EncoderFailureTests(unittest.TestCase):
    def test_encoder_that_exits_at_once_is_not_restarted_in_a_storm(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        path = os.path.join(d.name, "a.sock")
        tap = noaa_audio.AudioTap(path, encoder_cmd=["sh", "-c", "exit 1"])
        starts = []
        real = tap._start_encoder
        tap._start_encoder = lambda: (starts.append(1), real())
        self.assertTrue(tap.start()); self.addCleanup(tap.stop)
        for _ in range(3):   # browsers keep reconnecting
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(path); self.addCleanup(s.close)
            time.sleep(0.5)
        self.assertEqual(len(starts), 1)
        self.assertEqual(tap.listeners, 0)


class SocketSafetyTests(unittest.TestCase):
    """A second receiver (or a test) must never take over or delete the live audio socket."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "noaa_audio.sock")
        self.live = noaa_audio.AudioTap(self.path, encoder_cmd=["cat"])
        self.assertTrue(self.live.start())
        self.addCleanup(self.live.stop)

    def _listen(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self.path)
        s.settimeout(3)
        self.addCleanup(s.close)
        return s

    def test_second_receiver_does_not_take_over_or_delete_the_socket(self):
        inode = os.stat(self.path).st_ino
        other = noaa_audio.AudioTap(self.path, encoder_cmd=["cat"])
        self.assertFalse(other.start())
        other.stop()
        self.assertEqual(os.stat(self.path).st_ino, inode)
        s = self._listen()
        self.assertTrue(_wait(lambda: self.live._wanted))
        self.live.feed(b"still live")
        self.assertEqual(s.recv(10), b"still live")

    def test_stale_socket_file_is_replaced(self):
        self.live.stop()
        open(self.path, "a").close() if not os.path.exists(self.path) else None
        fresh = noaa_audio.AudioTap(self.path, encoder_cmd=["cat"])
        self.assertTrue(fresh.start())
        self.addCleanup(fresh.stop)

    def test_removed_socket_is_recreated(self):
        with mock.patch.object(noaa_audio, "SOCKET_CHECK_SECONDS", 0.2):
            self.live._next_socket_check = 0
            os.unlink(self.path)
            self.assertTrue(_wait(lambda: os.path.exists(self.path) and self.live._ours()))
            s = self._listen()
            self.assertTrue(_wait(lambda: self.live._wanted))
            self.live.feed(b"back again")
            self.assertEqual(s.recv(10), b"back again")


class ReceiverPipelineTests(unittest.TestCase):
    def setUp(self):
        import noaa_same_receiver
        self.r = noaa_same_receiver

    def _listen_with(self, audio, signal=None):
        """Run Receiver.listen with stand-in programs: 'rtl_fm' prints a SAME line, 'multimon-ng' is cat."""
        rx = self.r.Receiver.__new__(self.r.Receiver)
        rx.status = mock.Mock(data_written_at=time.time())
        rx.fips_codes = []
        rx.audio = audio
        rx.signal = signal
        lines = []
        rx.handle_line = lines.append
        rtl = [sys.executable, "-c", "import sys; sys.stdout.write('EAS: ZCZC-WXR-RWT-019163+0015-3451000-KDVN/NWS-\\n')"]
        with mock.patch.object(self.r, "build_pipeline", return_value=(rtl, ["cat"])), \
             mock.patch.object(self.r, "live_config", return_value={"fips_codes": []}), \
             mock.patch.object(self.r, "tuning_key", return_value="k"):
            rx.listen(162.4)
        return lines

    def test_alert_lines_reach_the_decoder_with_and_without_live_audio(self):
        expected = ["EAS: ZCZC-WXR-RWT-019163+0015-3451000-KDVN/NWS-"]
        self.assertEqual(self._listen_with(None), expected)   # direct pipe
        fed = []
        tap = mock.Mock(feed=fed.append)
        self.assertEqual(self._listen_with(tap), expected)    # through the relay
        self.assertEqual(b"".join(fed).decode().strip(), expected[0])

    def test_signal_check_alone_uses_the_relay_and_alerts_still_arrive(self):
        expected = ["EAS: ZCZC-WXR-RWT-019163+0015-3451000-KDVN/NWS-"]
        fed = []
        monitor = mock.Mock(feed=fed.append, poll=mock.Mock(return_value=None), variation=None)
        self.assertEqual(self._listen_with(None, signal=monitor), expected)
        self.assertEqual(b"".join(fed).decode().strip(), expected[0])
        monitor.reset.assert_called_once()


def _noise(seconds, level=8000, seed=1):
    import random
    rnd = random.Random(seed)
    return array.array("h", (max(-32768, min(32767, int(rnd.gauss(0, level)))) for _ in range(int(seconds * 22050)))).tobytes()


def _speech_like(seconds, seed=2):
    # loudness that rises and falls like speech (syllables ~4 per second, pauses)
    import random
    rnd = random.Random(seed)
    out = array.array("h")
    for i in range(int(seconds * 22050)):
        env = abs(math.sin(i / 22050 * 2 * math.pi * 2)) * (1 if (i // 22050) % 3 else 0.2)
        out.append(int(max(-32000, min(32000, rnd.gauss(0, 6000 * env + 300)))))
    return out.tobytes()


class SignalMonitorTests(unittest.TestCase):
    def setUp(self):
        self.t = [1000.0]
        self.m = noaa_audio.SignalMonitor(clock=lambda: self.t[0])

    def test_variation_tells_static_from_a_station(self):
        self.assertLess(noaa_audio.envelope_variation(_noise(4)), noaa_audio.SIGNAL_STATIC_BELOW)
        self.assertLess(noaa_audio.envelope_variation(_noise(4, level=500)), noaa_audio.SIGNAL_STATIC_BELOW)  # any gain
        self.assertGreater(noaa_audio.envelope_variation(_speech_like(4)), noaa_audio.SIGNAL_HEARD_FROM)
        self.assertEqual(noaa_audio.envelope_variation(b"\x00" * 44100), 0.0)
        self.assertEqual(noaa_audio.envelope_variation(b""), 0.0)

    def _minutes(self, n, variation):
        changes = []
        for _ in range(n):
            self.t[0] += 60
            c = self.m.judge(variation)
            if c:
                changes.append(c)
        return changes

    def test_no_station_only_after_15_minutes_of_static(self):
        self.assertEqual(self.m.state, "checking")
        self.assertEqual(self._minutes(14, 0.03), [])
        self.assertEqual(self._minutes(1, 0.03), ["none"])
        self.assertEqual(self._minutes(1, 0.12), [])          # weak: not proof of recovery
        self.assertEqual(self._minutes(1, 0.25), ["heard"])

    def test_a_station_with_pauses_never_reads_as_none(self):
        self.assertEqual(self._minutes(1, 0.3), ["heard"])
        for _ in range(10):   # mostly static-looking samples, a station sample every 10 minutes
            self.assertEqual(self._minutes(9, 0.03) + self._minutes(1, 0.3), [])
        self.assertEqual(self.m.state, "heard")

    def test_retune_starts_over(self):
        self._minutes(16, 0.03)
        self.assertEqual(self.m.state, "none")
        self.m.reset()
        self.assertEqual(self.m.state, "checking")
        self.assertEqual(self._minutes(5, 0.03), [])

    def test_feed_samples_now_and_then_and_never_blocks(self):
        sample = noaa_audio.SIGNAL_SAMPLE_SECONDS * 22050 * 2
        self.m.feed(_noise(1))                       # first seconds after tuning: skipped
        self.assertIsNone(self.m.poll())
        self.t[0] += noaa_audio.SIGNAL_FIRST_SAMPLE_AFTER
        noise = _noise(noaa_audio.SIGNAL_SAMPLE_SECONDS + 1)
        for i in range(0, len(noise), 4096):
            self.m.feed(noise[i:i + 4096])
        self.assertEqual(self.m.poll(), None)        # judged (static), still "checking"
        self.assertLess(self.m.variation, noaa_audio.SIGNAL_STATIC_BELOW)
        self.m.feed(noise[:4096])                    # next sample not due yet
        self.assertIsNone(self.m._ready)
        self.assertEqual(len(self.m._buf), 0)
        with self.m._lock:                           # busy: feed returns at once
            self.m.feed(noise[:4096])
        self.assertLessEqual(sample, len(noise))

    def test_relay_feeds_the_monitor_whole_samples(self):
        src_r, src_w = os.pipe()
        dst = io.BytesIO(); dst.close = lambda: None
        got = []
        mon = mock.Mock(feed=got.append)
        data = bytes(range(256)) * 41 + b"\x01"   # odd length
        os.write(src_w, data); os.close(src_w)
        with os.fdopen(src_r, "rb", buffering=0) as src:
            noaa_audio.relay(src, dst, None, chunk=333, monitor=mon)
        self.assertEqual(dst.getvalue(), data)
        joined = b"".join(got)
        self.assertEqual(joined, data[:len(data) // 2 * 2])
        self.assertTrue(all(len(b) % 2 == 0 for b in got))


if __name__ == "__main__":
    unittest.main()
