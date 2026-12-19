"""The system-clock check (dispatcher/clock.py) and its MAP warning."""
import importlib
import json
import os
import sys
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402

HOUR = 3600


class ClockTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.clock = importlib.import_module("dispatcher.clock")
        self.clock._mesh_offsets.clear()
        self.clock._behind_at_start = None
        self.clock._last_suspect = False
        self.clock._wall_minus_mono = None
        self._patch(self.clock, "kernel_synced", lambda: False)  # offline unless a test says otherwise

    def _radio_says(self, offset_seconds, n=2):
        now = time.time()
        for _ in range(n):
            self.clock.note_mesh_time(now - offset_seconds, now)

    def test_kernel_flag_is_read_on_linux(self):
        importlib.reload(self.clock)  # the real function, not the stub
        self.assertIn(self.clock.kernel_synced(), (True, False) if sys.platform.startswith("linux") else (None,))

    def test_offline_with_no_evidence_is_not_reported(self):
        # A desktop or server with a clock battery and no internet: unsynchronized but right.
        self.assertFalse(self.clock.status()["suspect"])
        self._radio_says(30)  # radio agrees within a minute
        self.assertFalse(self.clock.status()["suspect"])

    def test_radio_clock_disagreeing_while_unsynchronized_is_reported(self):
        self._radio_says(-3 * HOUR)  # system clock 3 h behind the mesh
        st = self.clock.status()
        self.assertTrue(st["suspect"])
        self.assertIn("3.0 h behind the gateway radio's clock", st["message"])
        self.assertEqual(st["mesh_offset_seconds"], -3 * HOUR)

    def test_synchronized_clock_is_trusted_over_the_radio(self):
        self._patch(self.clock, "kernel_synced", lambda: True)
        self._radio_says(-3 * HOUR)
        self.assertFalse(self.clock.status()["suspect"])

    def test_too_few_or_unset_radio_times_are_ignored(self):
        self._radio_says(-3 * HOUR, n=1)
        self.assertFalse(self.clock.status()["suspect"])
        self.clock._mesh_offsets.clear()
        for bad in (0, None, 86400, "x"):  # radio without time: 0 or 1970
            self.clock.note_mesh_time(bad)
        self.assertIsNone(self.clock.mesh_offset())

    def test_clock_earlier_than_last_activity_at_startup(self):
        db = self.dispatcher.settings.DB_PATH
        open(db, "a").close()
        future = time.time() + 2 * HOUR  # written before a power cut; the clock restarted earlier
        os.utime(db, (future, future))
        self.assertGreater(self.clock.mark_startup(), 1.9 * HOUR)
        st = self.clock.status()
        self.assertTrue(st["suspect"])
        self.assertIn("earlier than the gateway's last recorded activity", st["message"])
        self._radio_says(10)  # the mesh says the clock is right after all: no warning
        self.assertFalse(self.clock.status()["suspect"])
        os.utime(db, None)
        self.assertIsNone(self.clock.mark_startup())

    def test_dispatcher_status_carries_the_warning(self):
        self._radio_says(5 * HOUR)
        self.core.update_dispatcher_status()
        with open(self.dispatcher.settings.DISPATCHER_STATUS_FILE) as f:
            status = json.load(f)
        self.assertTrue(status["clock"]["suspect"])
        self.assertIn("clock_suspect", [a["code"] for a in status["alerts"]])

    def test_radio_packets_feed_the_check(self):
        msg = importlib.import_module("dispatcher.messaging")
        now = time.time()
        with mock.patch.object(msg.core, "inbound_queue"):
            for i in range(3):
                msg.on_meshtastic_message({"fromId": f"!a{i}", "rxTime": int(now - 4 * HOUR), "decoded": {}}, None)
        self.assertAlmostEqual(self.clock.mesh_offset(), 4 * HOUR, delta=5)

    def test_a_quiet_mesh_is_enough(self):
        # Two packets an hour apart (a quiet mesh) are enough; a clock error does not drift.
        base = time.time()

        def at(hours):  # both clocks move together, as they do when nobody changes the time
            return mock.patch.multiple(self.clock.time, time=lambda: base + hours * HOUR,
                                       monotonic=lambda: 1000.0 + hours * HOUR)
        with at(0):
            self.clock.note_mesh_time(base - 3 * HOUR)
        with at(1):
            self.clock.note_mesh_time(base + HOUR - 3 * HOUR)
        with at(2):
            self.assertTrue(self.clock.status()["suspect"])
        with at(8):
            self.assertIsNone(self.clock.mesh_offset())  # older than 6 h: no longer used

    def test_samples_from_before_a_clock_change_are_dropped(self):
        self._radio_says(-3 * HOUR)
        self.assertTrue(self.clock.status()["suspect"])
        real = time.time
        with mock.patch.object(self.clock.time, "time", lambda: real() + 3 * HOUR):  # clock set right
            self.clock.note_mesh_time(real() + 3 * HOUR, real() + 3 * HOUR)
            self.assertIsNone(self.clock.mesh_offset())  # one fresh sample only: no verdict yet
            self.assertFalse(self.clock.status()["suspect"])
