"""Reliability regression tests: alerts, subscriber writes, radio loss, backups, weather fetch."""
import importlib.util
import json
import os
from collections import namedtuple
import sys
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher as td  # noqa: E402  (module import: avoids pytest re-collecting its tests)


class ReliabilityTests(unittest.TestCase):
    setUp = td.DispatcherTests.setUp
    tearDown = td.DispatcherTests.tearDown
    _reset_db = td.DispatcherTests._reset_db

    # --- helpers -------------------------------------------------------
    def _write_alerts(self, alerts):
        with open(self.dispatcher.settings.WEATHER_ALERTS_FILE, "w") as f:
            json.dump(alerts, f)

    def _capture_broadcasts(self):
        sent = []
        weather = self.dispatcher.weather
        patcher = mock.patch.object(
            weather, "broadcast_to_subscribers", lambda msg, key, **kw: sent.append((msg, key))
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        return sent

    # --- alerts ----------------------------------------------------------
    def test_new_alert_is_broadcast_once_and_persisted(self):
        weather = self.dispatcher.weather
        sent = self._capture_broadcasts()
        self._write_alerts([{"event": "Tornado Warning", "headline": "Tornado Warning until 5PM"}])

        weather.handle_new_alert_broadcast()
        weather.handle_new_alert_broadcast()

        self.assertEqual(len(sent), 1)
        self.assertIn("Tornado Warning until 5PM", sent[0][0])
        state = json.load(open(self.dispatcher.settings.DISPATCHER_STATE_FILE))
        self.assertEqual(state["broadcasted_alert_headlines"], ["Tornado Warning until 5PM"])

    def test_restart_does_not_rebroadcast_already_sent_alert(self):
        weather = self.dispatcher.weather
        core = self.dispatcher.core
        sent = self._capture_broadcasts()
        self._write_alerts([{"headline": "Flood Watch"}])
        weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)

        # Simulate a restart: in-memory set is lost, state file survives.
        core.broadcasted_alert_headlines.clear()
        core.dispatcher_state = json.load(open(self.dispatcher.settings.DISPATCHER_STATE_FILE))
        core.broadcasted_alert_headlines.update(core.dispatcher_state.get("broadcasted_alert_headlines") or [])
        weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)

    def test_unreadable_alert_file_does_not_reset_sent_state(self):
        weather = self.dispatcher.weather
        sent = self._capture_broadcasts()
        self._write_alerts([{"headline": "Severe Thunderstorm Warning"}])
        weather.handle_new_alert_broadcast()
        os.remove(self.dispatcher.settings.WEATHER_ALERTS_FILE)
        weather.handle_new_alert_broadcast()  # file missing: must not forget
        self._write_alerts([{"headline": "Severe Thunderstorm Warning"}])
        weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)

    def test_expired_alerts_are_ignored(self):
        weather = self.dispatcher.weather
        sent = self._capture_broadcasts()
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self._write_alerts([
            {"headline": "Old Warning", "expires": past},
            {"headline": "Current Warning", "expires": future},
        ])
        weather.handle_new_alert_broadcast(datetime.now(timezone.utc))
        self.assertEqual([m for m, _ in sent if "Old Warning" in m], [])
        self.assertEqual(len(sent), 1)

    # --- subscribers -----------------------------------------------------
    def test_radio_command_does_not_overwrite_other_subscribers(self):
        core = self.dispatcher.core
        gb_db = self.dispatcher.gb_db
        gb_db.upsert_subscriber("!aaaa0001", {"name": "Alice", "alerts": True})
        core.reload_subscribers(force=True)

        # Admin panel adds Bob and edits Alice after the dispatcher cached subscribers.
        gb_db.upsert_subscriber("!bbbb0002", {"name": "Bob", "alerts": True})
        gb_db.upsert_subscriber("!aaaa0001", {"name": "Alice", "alerts": True, "email": "a@example.org"})

        commands = self.dispatcher.commands
        commands._cmd_set_name("!cccc0003", "Carol")

        stored = gb_db.load_subscribers_dict()
        self.assertEqual(stored["!bbbb0002"]["name"], "Bob")
        self.assertEqual(stored["!aaaa0001"].get("email"), "a@example.org")
        self.assertEqual(stored["!cccc0003"]["name"], "Carol")

    def test_radio_command_keeps_admin_edit_to_same_subscriber(self):
        core = self.dispatcher.core
        gb_db = self.dispatcher.gb_db
        gb_db.upsert_subscriber("!aaaa0001", {"name": "Alice", "alerts": True})
        core.reload_subscribers(force=True)
        gb_db.upsert_subscriber("!aaaa0001", {"name": "Alice", "alerts": True, "ops_notes": "insulin"})

        self.dispatcher.commands._cmd_set_phone("!aaaa0001", "1/555-0100")

        stored = gb_db.load_subscribers_dict()["!aaaa0001"]
        self.assertEqual(stored["ops_notes"], "insulin")
        self.assertEqual(stored["phone_1"], "555-0100")

    def test_subscriber_revision_detects_deletes(self):
        core = self.dispatcher.core
        gb_db = self.dispatcher.gb_db
        gb_db.upsert_subscriber("!aaaa0001", {"name": "Alice"})
        gb_db.upsert_subscriber("!bbbb0002", {"name": "Bob"})
        core.reload_subscribers(force=True)
        gb_db.delete_subscriber("!aaaa0001")  # does not raise MAX(updated_at)
        self.assertTrue(core.reload_subscribers(force=False))
        self.assertNotIn("!aaaa0001", core.subscribers)

    def test_toggle_requires_subscription_and_unsubscribe_deletes(self):
        commands = self.dispatcher.commands
        gb_db = self.dispatcher.gb_db
        self.assertIn("subscribed first", commands._cmd_toggle_service("!dddd0004", "alerts off"))
        commands._cmd_subscribe("!dddd0004", "")
        commands._cmd_toggle_service("!dddd0004", "alerts off")
        self.assertFalse(gb_db.load_subscribers_dict()["!dddd0004"]["alerts"])
        self.assertIn("unsubscribe yes", commands._cmd_unsubscribe("!dddd0004", ""))
        self.assertIn("!dddd0004", gb_db.load_subscribers_dict())  # not deleted without YES
        self.assertIn("Unsubscribed", commands._cmd_unsubscribe("!dddd0004", "yes"))
        self.assertNotIn("!dddd0004", gb_db.load_subscribers_dict())
        self.assertEqual(commands._cmd_unsubscribe("!dddd0004", "yes"), "You are not subscribed.")

    # --- radio -----------------------------------------------------------
    def test_radio_health_check(self):
        core = self.dispatcher.core

        class FakeIface:
            def __init__(self, alive, connected):
                self._rxThread = mock.Mock(is_alive=lambda: alive)
                self.isConnected = threading.Event()
                if connected:
                    self.isConnected.set()

        self.assertIsNone(core.check_radio_health(FakeIface(True, True)))
        self.assertIsNotNone(core.check_radio_health(FakeIface(False, True)))
        self.assertIsNotNone(core.check_radio_health(FakeIface(True, False)))
        self.assertIsNotNone(core.check_radio_health(None))

    # --- backups ---------------------------------------------------------
    def test_auto_backup_retention(self):
        core = self.dispatcher.core
        backup_dir = self.dispatcher.settings.AUTO_BACKUP_DIR
        for i in range(10):
            path = os.path.join(backup_dir, f"guardianbridge_db_2026010{i}_000000.db")
            open(path, "w").close()
            os.utime(path, (1_000_000 + i, 1_000_000 + i))
        other = os.path.join(backup_dir, "data_reset_keep_me")
        open(other, "w").close()

        removed = core.prune_auto_db_backups(backup_dir, 3)

        self.assertEqual(removed, 7)
        remaining = sorted(n for n in os.listdir(backup_dir) if n.startswith("guardianbridge_db_"))
        self.assertEqual(remaining, [f"guardianbridge_db_2026010{i}_000000.db" for i in (7, 8, 9)])
        self.assertTrue(os.path.exists(other))


    def test_auto_backups_stay_under_the_size_limit_and_keep_the_newest(self):
        core = self.dispatcher.core
        backup_dir = self.dispatcher.settings.AUTO_BACKUP_DIR
        for i in range(6):
            path = os.path.join(backup_dir, f"guardianbridge_db_2026020{i}_000000.db")
            with open(path, "wb") as f:
                f.write(b"x" * 1000)
            os.utime(path, (2_000_000 + i, 2_000_000 + i))
        removed = core.prune_auto_db_backups(backup_dir, 56, max_bytes=2500)
        self.assertEqual(removed, 4)
        remaining = sorted(n for n in os.listdir(backup_dir) if n.startswith("guardianbridge_db_2026020"))
        self.assertEqual(remaining, ["guardianbridge_db_20260204_000000.db", "guardianbridge_db_20260205_000000.db"])
        core.prune_auto_db_backups(backup_dir, 56, max_bytes=10)  # even over the limit, the newest stays
        self.assertEqual(sorted(n for n in os.listdir(backup_dir) if n.startswith("guardianbridge_db_2026020")),
                         ["guardianbridge_db_20260205_000000.db"])

    def test_auto_backups_are_kept_in_tiers_recent_then_one_per_day(self):
        import time as _time
        core = self.dispatcher.core
        backup_dir = self.dispatcher.settings.AUTO_BACKUP_DIR
        for name in os.listdir(backup_dir):
            if name.startswith("guardianbridge_db_"):
                os.remove(os.path.join(backup_dir, name))
        # 20 days of backups, one every 6 hours (80 files), the newest at 18:00 local time today.
        now = _time.mktime(_time.localtime()[:3] + (18, 0, 30, 0, 0, -1))
        made = []
        for k in range(80):
            ts = now - 30 - k * 6 * 3600
            path = os.path.join(backup_dir, f"guardianbridge_db_t{k:03d}.db")
            open(path, "w").close()
            os.utime(path, (ts, ts))
            made.append((k, ts, path))
        core.prune_auto_db_backups(backup_dir, 56, recent=8, daily_days=14, now=now)
        kept = {k for k, ts, path in made if os.path.exists(path)}
        self.assertTrue(set(range(8)) <= kept)  # the newest 8 (2 days)
        day = lambda ts: _time.strftime("%Y-%m-%d", _time.localtime(ts))
        older = [(k, ts) for k, ts, path in made if k >= 8]
        for k, ts in older:
            newest_of_day = min(j for j, t in older if day(t) == day(ts)) == k
            in_window = ts >= now - 14 * 86400
            self.assertEqual(k in kept, newest_of_day and in_window, (k, day(ts)))
        self.assertLessEqual(len(kept), 8 + 14)  # about 20 instead of 56
        self.assertGreaterEqual(len(kept), 18)
        # The count limit still applies on top, and the newest is always kept.
        core.prune_auto_db_backups(backup_dir, 5, recent=8, daily_days=14, now=now)
        self.assertEqual({k for k, ts, path in made if os.path.exists(path)}, set(range(5)))

    def test_auto_backup_is_skipped_when_the_disk_is_nearly_full(self):
        core = self.dispatcher.core
        made = []
        self._patch_attr(core.gb_db, "create_db_backup", lambda d: made.append(d) or os.path.join(d, "x.db"))
        self._patch_attr(core.shutil, "disk_usage", lambda p: shutil_usage(total=10**9, used=10**9 - 50 * 1024**2, free=50 * 1024**2))
        with self.assertLogs(level="WARNING") as logs:
            core.run_auto_db_backup()
        self.assertEqual(made, [])
        self.assertIn("skipped", "\n".join(logs.output))
        self._patch_attr(core.shutil, "disk_usage", lambda p: shutil_usage(total=10**10, used=0, free=10**10))
        core.run_auto_db_backup()
        self.assertEqual(len(made), 1)

    def _patch_attr(self, obj, name, value):
        old = getattr(obj, name)
        setattr(obj, name, value)
        self.addCleanup(setattr, obj, name, old)


shutil_usage = namedtuple("usage", "total used free")


class WeatherFetcherAlertTests(unittest.TestCase):
    def setUp(self):
        import tempfile

        td._install_stubs()
        self.tmp = tempfile.TemporaryDirectory()
        repo_root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("weather_fetcher_under_test", repo_root / "weather_fetcher.py")
        self.wf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.wf)
        self.wf.settings.WEATHER_ALERTS_FILE = os.path.join(self.tmp.name, "nws_alerts.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_failed_fetch_keeps_previous_alerts(self):
        with open(self.wf.settings.WEATHER_ALERTS_FILE, "w") as f:
            json.dump([{"headline": "Tornado Warning"}], f)
        with mock.patch.object(self.wf.session, "get", side_effect=OSError("network down")):
            self.assertFalse(self.wf.update_alerts_file())
        self.assertEqual(json.load(open(self.wf.settings.WEATHER_ALERTS_FILE)), [{"headline": "Tornado Warning"}])

    def test_successful_fetch_saves_expiry(self):
        response = mock.Mock()
        response.raise_for_status = lambda: None
        response.json = lambda: {"features": [{"properties": {
            "id": "x1", "event": "Tornado Warning", "headline": "TW", "severity": "Extreme",
            "expires": "2026-12-11T17:00:00-06:00", "ends": None}}]}
        with mock.patch.object(self.wf.session, "get", return_value=response):
            self.assertTrue(self.wf.update_alerts_file())
        saved = json.load(open(self.wf.settings.WEATHER_ALERTS_FILE))
        self.assertEqual(saved[0]["headline"], "TW")
        self.assertEqual(saved[0]["expires"], "2026-12-11T17:00:00-06:00")

    def test_successful_fetch_keeps_full_alert_text(self):
        """The popup in MAP/MOP shows an alert's full text; the fetcher keeps it (capped)."""
        response = mock.Mock()
        response.raise_for_status = lambda: None
        response.json = lambda: {"features": [{"properties": {
            "id": "x1", "geocode": {"SAME": ["019163"]}, "event": "Flood Warning", "headline": "FW", "severity": "Severe", "expires": "2026-12-11T17:00:00-06:00",
            "description": "* WHAT...Flooding.\r\n* WHERE...Demo River." + "x" * 9000, "instruction": "Turn around, don't drown.",
            "areaDesc": "Demo County", "urgency": "Immediate", "certainty": "Observed", "senderName": "NWS Demo",
            "parameters": {"NWSheadline": ["FLOOD WARNING IN EFFECT"]}, "sent": "2026-12-11T09:00:00-06:00"}},
            {"properties": {"id": "x2", "event": "Odd", "headline": "Odd", "description": None, "parameters": "junk"}}]}
        with mock.patch.object(self.wf.session, "get", return_value=response):
            self.assertTrue(self.wf.update_alerts_file())
        first, second = json.load(open(self.wf.settings.WEATHER_ALERTS_FILE))
        self.assertEqual(first["locations"], ["019163"])
        self.assertIsNone(second["locations"])
        self.assertTrue(first["description"].startswith("* WHAT...Flooding.\n* WHERE"))
        self.assertLessEqual(len(first["description"]), self.wf.ALERT_TEXT_MAX + 4)
        self.assertEqual((first["instruction"], first["area"], first["urgency"], first["sender"], first["nws_headline"]),
                         ("Turn around, don't drown.", "Demo County", "Immediate", "NWS Demo", "FLOOD WARNING IN EFFECT"))
        self.assertEqual((second["description"], second["nws_headline"]), ("", ""))

    def test_test_and_exercise_alerts_are_not_saved(self):
        """The NWS feed carries alerts marked Test/Exercise (several a day): never send them as real."""
        response = mock.Mock()
        response.raise_for_status = lambda: None
        feats = [("Actual", "Tornado Warning"), ("Test", "Test Message"), ("Exercise", "Tornado Warning"),
                 ("System", "Administrative Message"), ("Draft", "Flood Warning"), (None, "Flood Watch"), ("actual", "Wind Advisory")]
        response.json = lambda: {"features": [{"properties": {"id": f"x{i}", "event": e, "headline": e, "status": st}}
                                              for i, (st, e) in enumerate(feats)]}
        with mock.patch.object(self.wf.session, "get", return_value=response), self.assertLogs(level="INFO") as logs:
            self.assertTrue(self.wf.update_alerts_file())
        saved = json.load(open(self.wf.settings.WEATHER_ALERTS_FILE))
        self.assertEqual([a["id"] for a in saved], ["x0", "x5", "x6"])
        self.assertIn("Skipped 4 NWS alert(s) not marked real", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
