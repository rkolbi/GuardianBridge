"""A NOAA Weather Radio alert, once decoded, must always go out (2026-12-19): not lost to a failed
file write, not dropped as "expired" by a wrong clock, and sent within seconds, not a minute."""
import importlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402


def header(event="TOR", when=None, purge="0030"):
    when = when or datetime.now(timezone.utc)
    return f"ZCZC-WXR-{event}-036061+{purge}-{when.timetuple().tm_yday:03d}{when.hour:02d}{when.minute:02d}-KOKX/NWS-"


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.r = importlib.import_module("noaa_same_receiver")
        self.dir = tempfile.mkdtemp(prefix="gb-never-missed-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "same_alerts.json")
        rx = self.r.Receiver.__new__(self.r.Receiver)
        rx.store = self.r.AlertStore(self.path)
        rx.status = self.r.Status(os.path.join(self.dir, "status.json"))
        rx.fips_codes, rx.recent, rx.audio_health = ["036061"], {}, None
        rx.copies, rx.copies_started, rx.copies_at, rx.confirmed_at = [], 0.0, 0.0, 0.0
        self.rx = rx

    def saved(self):
        with open(self.path) as f:
            return json.load(f)

    def test_a_failed_write_keeps_the_alert_and_tries_again(self):
        real = self.r._write_json
        failing = mock.Mock(side_effect=OSError("No space left on device"))
        with mock.patch.object(self.r, "_write_json", failing), self.assertLogs(level="ERROR") as logs:
            alert = self.rx.handle_line("EAS: " + header())
        self.assertIsNotNone(alert)
        self.assertIn("trying again", "\n".join(logs.output))
        self.assertEqual(self.saved(), [])                     # not on disk yet
        self.assertTrue(self.rx.store.unsaved)
        self.rx.store.flush()                                  # too soon: not tried
        self.rx.store._next_try = 0.0
        with mock.patch.object(self.r, "_write_json", side_effect=real), self.assertLogs(level="WARNING"):
            self.rx.store.flush()
        self.assertEqual([a["event_code"] for a in self.saved()], ["TOR"])
        self.assertFalse(self.rx.store.unsaved)
        # The repeat of the same header is still recognised (not added twice).
        self.assertIsNone(self.rx.handle_line("EAS: " + header()))
        self.assertEqual(len(self.saved()), 1)

    def test_prune_also_retries(self):
        with mock.patch.object(self.r, "_write_json", side_effect=OSError("read-only")), self.assertLogs(level="ERROR"):
            self.rx.handle_line("EAS: " + header())
        with self.assertLogs(level="WARNING"):
            self.rx.store.prune()
        self.assertEqual(len(self.saved()), 1)

    def test_an_alert_that_looks_expired_on_arrival_still_goes_out(self):
        """This computer's clock ahead (no internet to set it after a power cut), or the station's
        behind: the header's end time is already past, but the alert was broadcast just now."""
        old = datetime.now(timezone.utc) - timedelta(hours=2)
        with self.assertLogs(level="WARNING") as logs:
            alert = self.rx.handle_line("EAS: " + header(when=old, purge="0030"))
        self.assertIn("clock", "\n".join(logs.output))
        saved = self.saved()
        self.assertEqual(len(saved), 1)
        expires = datetime.fromisoformat(saved[0]["expires"])
        self.assertGreater(expires, datetime.now(timezone.utc) + timedelta(minutes=25))
        self.assertEqual(saved[0]["expires_as_sent"], alert["expires_as_sent"])
        self.rx.store.prune()
        self.assertEqual(len(self.saved()), 1)                 # not pruned straight away

    def test_a_current_alert_keeps_its_own_end_time(self):
        alert = self.rx.handle_line("EAS: " + header())
        self.assertNotIn("expires_as_sent", alert)


class DispatcherPickupTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.weather = importlib.import_module("dispatcher.weather")
        self._patch(self.weather, "_radio_file_seen", None)
        self.sent = []
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning",
                    lambda m, k, **kw: self.sent.append(m))
        self.settings = self.dispatcher.settings

    def _write_radio(self, alerts):
        with open(self.settings.SAME_ALERTS_FILE, "w") as f:
            json.dump(alerts, f)
        os.utime(self.settings.SAME_ALERTS_FILE, ns=(time.time_ns(), time.time_ns()))

    def test_a_new_radio_alert_goes_out_within_seconds(self):
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self._write_radio([])
        self.weather.check_radio_alerts_file()                 # first look: just remember it
        self.weather.check_radio_alerts_file()                 # unchanged: nothing
        self.assertEqual(self.sent, [])
        self._write_radio([{"headline": "Tornado Warning until 5 PM (NOAA Weather Radio)", "event": "Tornado Warning",
                            "expires": future, "source": "NOAA Weather Radio"}])
        self.weather.check_radio_alerts_file()
        self.assertEqual(len(self.sent), 1)
        self.assertIn("Tornado Warning", self.sent[0])
        self.weather.handle_new_alert_broadcast()             # the minute check: not sent again
        self.assertEqual(len(self.sent), 1)

    def test_weekly_test_is_sent_every_week_during_an_internet_outage(self):
        """NWS unreadable for a week: its sent headlines are kept, but the radio's are not, so
        next week's test (the same headline every week) still goes out."""
        r = importlib.import_module("noaa_same_receiver")
        self._patch(self.core, "alert_sent_source", {})
        self._patch(self.core, "broadcasted_alert_headlines", set())
        os.remove(self.settings.WEATHER_ALERTS_FILE) if os.path.exists(self.settings.WEATHER_ALERTS_FILE) else None
        week = timedelta(days=7)
        start = datetime.now(timezone.utc)
        for n in range(2):
            t = start + n * week
            test = {"headline": r.WEEKLY_TEST_HEADLINE, "event": "Required Weekly Test", "source": "NOAA Weather Radio",
                    "issued": t.isoformat(), "expires": (t + timedelta(minutes=15)).isoformat()}
            self._write_radio([test])
            self.weather.handle_new_alert_broadcast(t + timedelta(minutes=1))
            self._write_radio([])                                  # the receiver pruned it
            self.weather.handle_new_alert_broadcast(t + timedelta(minutes=20))
        self.assertEqual(len([m for m in self.sent if "Weekly Test" in m]), 2)

    def test_weekly_test_saved_by_the_older_version_is_not_kept(self):
        """State from before sources were recorded: the radio headline is recognised by its wording."""
        r = importlib.import_module("noaa_same_receiver")
        old = {r.WEEKLY_TEST_HEADLINE, "Tornado Warning for Demo County until 5:00 PM Dec 12 (NOAA Weather Radio)",
               "Flood Warning issued December 12 by NWS"}
        self._patch(self.core, "alert_sent_source", {})
        self._patch(self.core, "broadcasted_alert_headlines", set(old))
        os.remove(self.settings.WEATHER_ALERTS_FILE) if os.path.exists(self.settings.WEATHER_ALERTS_FILE) else None
        self._write_radio([])
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(self.core.broadcasted_alert_headlines, {"Flood Warning issued December 12 by NWS"})
        real = r.make_alert(r.parse_same_header("EAS: " + header()))["headline"]   # the receiver's own wording
        self.assertEqual(self.weather._sent_source(real), "NOAA Weather Radio")
        self.assertEqual(self.weather._sent_source(r.WEEKLY_TEST_HEADLINE), "NOAA Weather Radio")
        t = datetime.now(timezone.utc)
        self._write_radio([{"headline": r.WEEKLY_TEST_HEADLINE, "event": "Required Weekly Test", "source": "NOAA Weather Radio",
                            "issued": t.isoformat(), "expires": (t + timedelta(minutes=15)).isoformat()}])
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len([m for m in self.sent if "Weekly Test" in m]), 1)

    def test_while_nws_is_unreadable_its_sent_alerts_are_kept(self):
        self._patch(self.core, "alert_sent_source", {"Flood Warning until 5 PM": "NWS"})
        self._patch(self.core, "broadcasted_alert_headlines", {"Flood Warning until 5 PM"})
        os.remove(self.settings.WEATHER_ALERTS_FILE) if os.path.exists(self.settings.WEATHER_ALERTS_FILE) else None
        self._write_radio([])
        self.weather.handle_new_alert_broadcast()
        self.assertIn("Flood Warning until 5 PM", self.core.broadcasted_alert_headlines)

    def test_missing_file_is_quiet(self):
        try:
            os.remove(self.settings.SAME_ALERTS_FILE)
        except FileNotFoundError:
            pass
        self.weather.check_radio_alerts_file()
        self.assertEqual(self.sent, [])


# Run only this file's tests, not the base class's again.
for _name in dir(tr.DispatcherReviewTests):
    if _name.startswith("test") and _name not in DispatcherPickupTests.__dict__:
        setattr(DispatcherPickupTests, _name, None)


if __name__ == "__main__":
    unittest.main()
