"""NOAA Weather Radio headers damaged by static.

A SAME header is sent 3 times. multimon-ng reports it only when two copies match exactly; with
-v 1 it also prints every copy ("EAS (part): ..."), and the receiver works out the rest: a
character-by-character vote, or else one complete copy that passes strict checks. Neutral test
location: New York (036061, KOKX).
"""
import importlib
import json
import math
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def header(event="TOR", loc="036061", when=None, sender="KOKX/NWS"):
    when = when or datetime.now(timezone.utc)
    return f"ZCZC-WXR-{event}-{loc}+0030-{when.timetuple().tm_yday:03d}{when.hour:02d}{when.minute:02d}-{sender}-"


def damage(text, pos, char):
    return text[:pos] + char + text[pos + 1:]


class VoteTests(unittest.TestCase):
    def setUp(self):
        self.r = importlib.import_module("noaa_same_receiver")

    def test_vote_mends_different_errors_in_each_copy(self):
        good = header()
        self.assertEqual(self.r.vote_header([good, damage(good, 8, "="), damage(good, 37, "P")]), good)
        self.assertEqual(self.r.vote_header([damage(good, 8, "="), damage(good, 37, "P"), good]), good)

    def test_vote_needs_two_agreeing_copies_for_every_character(self):
        good = header()
        self.assertIsNone(self.r.vote_header([good, damage(good, 37, "P")]))          # a tie
        self.assertIsNone(self.r.vote_header([good]))
        self.assertIsNone(self.r.vote_header([good, good[:13]]))                       # cut short

    def test_vote_keeps_a_padded_callsign(self):
        good = header(sender="WXL57   ")
        h, how = self.r.recover_header([good, damage(good, 8, "="), damage(good, 20, "7")], ["036061"])
        self.assertEqual((h["raw"], h["sender"]), (good, "WXL57"))

    def test_a_cut_copy_still_helps_where_it_has_characters(self):
        good = header()
        self.assertEqual(self.r.vote_header([good[:20], good, damage(good, 8, "=")]), good)

    def test_strict_checks_for_a_lone_copy(self):
        now = datetime.now(timezone.utc)
        ok = lambda text: self.r.header_is_sane(self.r.parse_same_header(text, now), now)
        self.assertTrue(ok(header()))
        self.assertFalse(ok(header(sender="KOKX/NW")))                    # cut inside the sender
        self.assertTrue(ok(header(sender="WXL57   ")))                    # short callsigns are padded
        self.assertTrue(ok(header(sender="LABTEST ")))
        self.assertFalse(ok(header(sender="WXL57")))                       # padding cut off
        self.assertFalse(ok(header(sender="        ")))                    # no callsign at all
        self.assertFalse(ok(header(event="TQR")))                         # no such event
        self.assertFalse(ok(header(loc="096061")))                        # no such state
        self.assertFalse(ok(header(when=now - timedelta(hours=9))))       # not sent now
        self.assertFalse(ok(header().replace("+0030", "+0037")))          # no such purge time
        self.assertFalse(ok(header().replace("ZCZC-WXR", "ZCZC-WQR")))    # no such originator

    def test_recover_prefers_the_vote_then_a_copy_for_our_area(self):
        good = header()
        h, how = self.r.recover_header([good, damage(good, 8, "="), damage(good, 37, "P")], ["036061"])
        self.assertEqual((h["raw"], how), (good, "comparing the copies character by character"))
        other = header(loc="036047")
        h, how = self.r.recover_header([other, good], ["036061"])        # two complete copies disagree
        self.assertEqual((h["raw"], how), (good, "one complete copy"))
        self.assertEqual(self.r.recover_header([good[:20], "ZCZC-WXR=TOR-0"], ["036061"]), (None, None))

    def test_decoder_prints_every_copy(self):
        _, decoder = self.r.build_pipeline(162.55, {"gain": "", "ppm": 0})
        self.assertEqual(decoder[decoder.index("-v") + 1], "1")


class _ReceiverBase(unittest.TestCase):
    def setUp(self):
        self.r = importlib.import_module("noaa_same_receiver")
        self.dir = tempfile.mkdtemp(prefix="gb-same-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        patcher = mock.patch.multiple(self.r.settings, SAME_ALERTS_FILE=os.path.join(self.dir, "a.json"),
                                      SAME_RECEIVER_STATUS_FILE=os.path.join(self.dir, "s.json"), SAME_FIPS_CODES=["036061"])
        patcher.start()
        self.addCleanup(patcher.stop)
        self.rec = self.r.Receiver()

    def _saved(self):
        path = os.path.join(self.dir, "a.json")
        return json.load(open(path)) if os.path.exists(path) else []


class ReceiverTests(_ReceiverBase):

    def test_matching_pair_is_the_normal_path_and_records_nothing(self):
        good = header()
        self.rec.handle_line("EAS (part): " + good)
        self.rec.handle_line("EAS (part): " + good)
        self.assertIsNotNone(self.rec.handle_line("EAS: " + good))
        self.rec.handle_line("EAS (part): " + good)
        self.assertIsNone(self.rec.finish_header_set(force=True))
        self.assertNotIn("damaged_header", self.rec.status.data)
        self.assertEqual(len(self._saved()), 1)

    def test_copies_with_no_matching_pair_are_still_read(self):
        good = header()
        for copy in (good[:13], good, damage(good, 8, "=")):     # what multimon-ng dropped (tested)
            self.rec.handle_line("EAS (part): " + copy)
        self.assertIsNone(self.rec.finish_header_set())          # set not over yet: wait for more
        with self.assertLogs(level="WARNING") as logs:
            alert = self.rec.finish_header_set(force=True)
        self.assertEqual(alert["event"], "Tornado Warning")
        self.assertIn("character by character", "\n".join(logs.output))   # the cut copy breaks the tie
        self.assertEqual([a["event"] for a in self._saved()], ["Tornado Warning"])
        record = self.rec.status.data["damaged_header"]
        self.assertEqual((record["recovered"], self.rec.status.data["damaged_headers"]), (good, 1))
        self.assertIsNone(self.rec.handle_line("EAS: " + good))  # a late matching pair is not sent twice

    def test_unreadable_copies_are_logged_and_recorded(self):
        with self.assertLogs(level="ERROR") as logs:
            for copy in ("ZCZC-WXR-TOR-0360", "ZCZC-WXR=TOR-036061+00"):
                self.rec.handle_line("EAS (part): " + copy)
            self.assertIsNone(self.rec.finish_header_set(force=True))
        self.assertIn("too damaged to read", "\n".join(logs.output))
        record = self.rec.status.data["damaged_header"]
        self.assertIsNone(record["recovered"])
        self.assertEqual(len(record["copies"]), 2)
        self.assertEqual(self._saved(), [])

    def test_a_readable_copy_for_another_area_is_not_sent(self):
        other = header(loc="036047")
        self.rec.handle_line("EAS (part): " + other)
        self.assertIsNone(self.rec.finish_header_set(force=True))
        self.assertEqual(self._saved(), [])
        self.assertEqual(self.rec.status.data["damaged_header"]["recovered"], other)


# --- the real decoder, fed synthesized headers ------------------------------------------------
RATE, BAUD, MARK, SPACE = 22050, 520.83, 2083.3, 1562.5


def same_audio(text, copies):
    """22050 Hz s16le audio of a header sent once per entry: "ok", "cut" (second half lost) or
    "flip" (one bit sent wrong)."""
    rnd, out, phase = random.Random(7), [0.0] * RATE, 0.0
    spb = RATE / BAUD
    for kind in copies:
        burst, n = [], 0.0
        for byte in bytes([0xAB] * 16) + text.encode():
            for i in range(8):
                bit = (byte >> i) & 1
                n += spb
                for _ in range(int(round(n)) - len(burst)):
                    phase += 2 * math.pi * (MARK if bit else SPACE) / RATE
                    burst.append(math.sin(phase))
        if kind == "cut":
            burst = burst[: len(burst) // 2] + [0.0] * (len(burst) - len(burst) // 2)
        elif kind == "flip":
            start = int((16 * 8 + rnd.randrange(len(text) * 8)) * spb)
            for j in range(start, start + int(spb)):
                burst[j] = math.sin(2 * math.pi * 1800 * j / RATE)
        out += burst + [0.0] * RATE
    return b"".join(struct.pack("<h", int(0.5 * s * 32767)) for s in out + [0.0] * RATE)


@unittest.skipUnless(shutil.which("multimon-ng"), "multimon-ng not installed")
class RealDecoderTests(_ReceiverBase):
    def _decode(self, copies):
        _, decoder = self.r.build_pipeline(162.55, {"gain": "", "ppm": 0})
        out = subprocess.run(decoder, input=same_audio(header(), copies), capture_output=True, timeout=60).stdout
        return out.decode().splitlines()

    def test_cut_good_and_damaged_copy(self):
        lines = self._decode(["cut", "ok", "flip"])
        self.assertFalse(any(l.startswith("EAS: ZCZC") and l.endswith("/NWS-") for l in lines))  # no matching pair
        for line in lines:
            self.rec.handle_line(line)
        with self.assertLogs(level="WARNING"):
            alert = self.rec.finish_header_set(force=True)
        self.assertEqual(alert["event"], "Tornado Warning")

    def test_three_good_copies_still_take_the_normal_path(self):
        for line in self._decode(["ok", "ok", "ok"]):
            self.rec.handle_line(line)
        self.assertIsNone(self.rec.finish_header_set(force=True))
        self.assertNotIn("damaged_header", self.rec.status.data)
        self.assertEqual([a["event"] for a in self._saved()], ["Tornado Warning"])


if __name__ == "__main__":
    unittest.main()
