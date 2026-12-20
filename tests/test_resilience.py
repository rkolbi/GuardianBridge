"""Tests for disaster-resilience features: NOAA radio alerts, admin notices, SOS fallback,
offline coordinates, radio config and off-disk backups."""
import importlib
import io
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402


class SameDecoderTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(REPO))
        self.r = importlib.import_module("noaa_same_receiver")

    def test_parse_header(self):
        now = datetime(2026, 12, 11, 10, 40, tzinfo=timezone.utc)
        h = self.r.parse_same_header("EAS: ZCZC-WXR-TOR-019163-019139+0030-3451030-KDVN/NWS-", now)
        self.assertEqual(h["event"], "Tornado Warning")
        self.assertEqual(h["locations"], ["019163", "019139"])
        self.assertEqual(h["issued"], "2026-12-11T10:30:00+00:00")
        self.assertEqual(h["expires"], "2026-12-11T11:00:00+00:00")
        self.assertFalse(h["is_test"])
        self.assertIsNone(self.r.parse_same_header("EAS: NNNN"))

    def test_issue_time_across_new_year(self):
        now = datetime(2027, 1, 1, 0, 10, tzinfo=timezone.utc)
        h = self.r.parse_same_header("ZCZC-WXR-SVR-019163+0100-3652350-KDVN/NWS-", now)
        self.assertTrue(h["issued"].startswith("2026-12-31T23:50"))

    def test_weekly_test_has_clear_alert_wording(self):
        h = self.r.parse_same_header("ZCZC-WXR-RWT-019163+0015-3451000-KDVN/NWS-")
        self.assertTrue(h["is_test"])
        self.assertEqual(self.r.make_alert(h)["headline"],
                         "NOAA Weather Radio Weekly Test Received. This is only a NOAA test.")

    def test_location_matching(self):
        m = self.r.location_matches
        self.assertTrue(m(["019163"], []))
        self.assertTrue(m(["019163"], ["019163"]))
        self.assertTrue(m(["119163"], ["019163"]))  # part of our county
        self.assertTrue(m(["019000"], ["019163"]))  # whole state
        self.assertTrue(m(["000000"], ["019163"]))  # national
        self.assertFalse(m(["017001"], ["019163"]))
        self.assertFalse(m(["017000"], ["019163"]))

    def test_strongest_station(self):
        csv = "2026-12-11, 10:00:00, 162387500, 162562500, 12500.00, 1, " + ", ".join(
            ["-40"] * 9 + ["-5.5"] + ["-40"] * 4
        )
        # bin 9 centre = 162.3875 + 12.5k*9.5 = 162.50625 MHz -> 162.500 channel
        self.assertEqual(self.r.strongest_station(csv), 162.500)
        self.assertIsNone(self.r.strongest_station(""))

    def test_repeated_header_recovers_after_write_failure(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.multiple(
            self.r.settings, SAME_ALERTS_FILE=os.path.join(d, "a.json"),
            SAME_RECEIVER_STATUS_FILE=os.path.join(d, "s.json"), SAME_FIPS_CODES=[]
        ):
            rec = self.r.Receiver()
            line = datetime.now(timezone.utc).strftime("ZCZC-WXR-TOR-019163+0100-%j%H%M-KDVN/NWS-")
            with mock.patch.object(self.r.os, "replace", side_effect=OSError("write failed")), \
                 self.assertLogs(level="ERROR"):
                self.assertIsNotNone(rec.handle_line(line))   # kept in memory, not lost
            self.assertEqual(json.loads(Path(rec.store.path).read_text()), [])
            self.assertEqual([n for n in os.listdir(d) if ".tmp." in n], [])   # no temp file left behind
            self.assertIsNone(rec.handle_line(line))            # the repeat is not a second alert
            rec.store._next_try = 0.0
            with self.assertLogs(level="WARNING"):
                rec.store.flush()
            self.assertEqual(len(json.loads(Path(rec.store.path).read_text())), 1)

    def test_decoder_launch_failure_reaps_tuner(self):
        rec = self.r.Receiver.__new__(self.r.Receiver)
        rec.audio = rec.signal = None
        rec.status = mock.Mock()
        tuner = mock.Mock()
        tuner.poll.return_value = None
        tuner.wait.side_effect = [subprocess.TimeoutExpired("rtl_fm", 5), 0]
        with mock.patch.object(subprocess, "Popen", side_effect=[tuner, OSError("decoder unavailable")]):
            rec.listen(162.525, config=dict(enabled=True, mode="manual", frequency=162.525, gain="", ppm=""))
        tuner.terminate.assert_called_once()
        tuner.kill.assert_called_once()
        self.assertEqual(tuner.wait.call_count, 2)
        tuner.stdout.close.assert_called_once()

    def test_receiver_dedupes_and_filters(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.multiple(
                self.r.settings,
                SAME_ALERTS_FILE=os.path.join(d, "a.json"),
                SAME_RECEIVER_STATUS_FILE=os.path.join(d, "s.json"),
                SAME_FIPS_CODES=["019163"],
            ):
                rec = self.r.Receiver()
                now = datetime.now(timezone.utc)
                jjj = f"{now.timetuple().tm_yday:03d}{now.hour:02d}{now.minute:02d}"
                tor = f"ZCZC-WXR-TOR-019163+0100-{jjj}-KDVN/NWS-"
                self.assertIsNotNone(rec.handle_line(tor))
                self.assertIsNone(rec.handle_line(tor))  # 2nd and 3rd bursts
                self.assertIsNone(rec.handle_line(f"ZCZC-WXR-SVR-017001+0100-{jjj}-KDVN/NWS-"))
                saved = json.load(open(os.path.join(d, "a.json")))
                self.assertEqual([a["event"] for a in saved], ["Tornado Warning"])
                self.assertEqual(saved[0]["source"], "NOAA Weather Radio")

    def test_sdr_detection(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(self.r.sdr_present(d))
            dev = os.path.join(d, "1-1")
            os.makedirs(dev)
            Path(dev, "idVendor").write_text("0bda\n")
            Path(dev, "idProduct").write_text("2838\n")
            self.assertTrue(self.r.sdr_present(d))


class ResilienceTests(tr.DispatcherReviewTests):
    # Run only the tests defined here, not the inherited review tests again.
    def setUp(self):
        super().setUp()
        self.health = importlib.import_module("dispatcher.health")
        self.email_queue = importlib.import_module("dispatcher.email_queue")
        self.health._last_notice.clear()
        self.health._internet.update(first_fail=None, first_ok=None)
        self.health._monitor_state.update(
            receiver_state=None, receiver_reported=None, receiver_no_signal=False, damaged_header_seen=None, gave_up_baseline=None, gave_up_window_start=0.0, dead_letters=None, last_error_stamp=None
        )
        self.mesh = []
        self.users = []
        self._patch(self.health, "send_meshtastic_message", lambda text, **kw: self.mesh.append((text, kw)))
        self._patch(self.health, "broadcast_to_subscribers", lambda text, key, **kw: self.users.append((text, key)))
        self.settings = self.dispatcher.settings
        self.settings.ADMIN_ALERT_EMAILS = []

    def _emails(self):
        return [json.loads(r[0]) for r in sqlite3.connect(self.settings.DB_PATH).execute("SELECT data_json FROM outgoing_emails")]

    def _write(self, path, data):
        with open(path, "w") as f:
            json.dump(data, f)

    # --- alerts from NOAA radio ---------------------------------------------------
    def test_noaa_alert_broadcast_when_internet_alerts_unavailable(self):
        sent = []
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning", lambda m, k, **kw: sent.append(m))
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self._write(self.settings.SAME_ALERTS_FILE, [{"headline": "Tornado Warning until 5 PM (NOAA Weather Radio)", "event": "Tornado Warning", "expires": future, "source": "NOAA Weather Radio"}])
        # NWS file missing entirely (internet down since boot)
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)
        self.assertIn("NOAA Weather Radio", sent[0])

    def test_noaa_weekly_test_reaches_alert_subscribers_once(self):
        receiver_module = importlib.import_module("noaa_same_receiver")
        receiver = receiver_module.Receiver()
        receiver.fips_codes = ["019163"]
        sent = []
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning",
                    lambda message, category, **kwargs: sent.append((message, category, kwargs)))
        line = datetime.now(timezone.utc).strftime("ZCZC-WXR-RWT-019163+0030-%j%H%M-KDVN/NWS-")
        alert = receiver.handle_line(line)
        self.assertEqual(alert["headline"], receiver_module.WEEKLY_TEST_HEADLINE)
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)
        self.assertIn(receiver_module.WEEKLY_TEST_HEADLINE, sent[0][0])
        self.assertEqual(sent[0][1], "alerts")
        self.assertTrue(sent[0][2]["priority"])
        self.assertIsNone(receiver.handle_line(line))
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)

    def test_retry_journal_failure_rolls_back_entire_batch(self):
        for text in ("first", "second"):
            self.msg._queue_failed_dm("!u", text, {"priority": True})
        original = self.gb_db.journal_outgoing_mesh

        def fail_second(payload, *args):
            if payload["text"] == "second":
                raise sqlite3.OperationalError("disk full")
            return original(payload, *args)

        with mock.patch.object(self.gb_db, "journal_outgoing_mesh", side_effect=fail_second):
            with self.assertRaises(sqlite3.OperationalError):
                self.msg.retry_queued_messages_for_node("!u")
        self.assertEqual(len(self.gb_db.fetch_failed_dm_for_node("!u")), 2)
        self.assertEqual(self.gb_db.load_outgoing_mesh(), [])
        self.assertTrue(self.core.send_priority_queue.empty())
        self.assertIn("!u", self.core.pending_dm_nodes)
        self.msg.retry_queued_messages_for_node("!u")
        self.assertEqual(self.gb_db.fetch_failed_dm_for_node("!u"), [])
        self.assertEqual(len(self.gb_db.load_outgoing_mesh()), 2)
        self.assertEqual(self.core.send_priority_queue.qsize(), 2)

    def test_different_or_unknown_areas_and_issue_times_are_delivered(self):
        sent = []
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning",
                    lambda m, k, **kw: sent.append(m))
        common = dict(event="Tornado Warning", expires=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())
        self._write(self.settings.WEATHER_ALERTS_FILE, [
            dict(common, headline="Internet", locations=["019163"], sent="2026-12-11T10:30:42Z")
        ])
        self._write(self.settings.SAME_ALERTS_FILE, [
            dict(common, headline="Different county", locations=["019139"], issued="2026-12-11T10:30:00Z"),
            dict(common, headline="New warning", locations=["019163"], issued="2026-12-11T10:35:00Z"),
            dict(common, headline="Missing details"),
            dict(common, headline="Same warning", locations=["019163"], issued="2026-12-11T10:30:00Z"),
        ])
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 4)
        self.assertEqual(self.weather.load_active_alert_headlines(),
                         {"Internet", "Different county", "New warning", "Missing details"})

    def test_county_part_codes_and_minute_rounding_still_match(self):
        sent = []
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning",
                    lambda m, k, **kw: sent.append(m))
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self._write(self.settings.WEATHER_ALERTS_FILE, [
            {"headline": "Tornado Warning for Scott County", "event": "Tornado Warning", "expires": future,
             "locations": ["019163"], "sent": "2026-12-11T10:31:05Z"}])
        # The radio names the northwest part of the county and its time is rounded down.
        self._write(self.settings.SAME_ALERTS_FILE, [
            {"headline": "Tornado Warning (NOAA Weather Radio)", "event": "Tornado Warning", "expires": future,
             "locations": ["119163"], "issued": "2026-12-11T10:30:00Z"}])
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)
        self.assertIn("Scott County", sent[0])

    def test_same_event_from_both_sources_sent_once(self):
        sent = []
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning", lambda m, k, **kw: sent.append(m))
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self._write(self.settings.SAME_ALERTS_FILE, [{"headline": "Tornado Warning (NOAA Weather Radio)", "event": "Tornado Warning", "expires": future, "locations": ["019163"], "issued": "2026-12-11T10:30:00Z"}])
        self._write(self.settings.WEATHER_ALERTS_FILE, [])
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)
        # NWS later reports the same event with its own wording: not repeated.
        self._write(self.settings.WEATHER_ALERTS_FILE, [{"headline": "Tornado Warning issued for Scott County", "event": "Tornado Warning", "expires": future, "locations": ["019163"], "issued": "2026-12-11T10:30:00Z"}])
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)
        # Reminders list the event once, in NWS wording.
        self.assertEqual(self.weather.load_active_alert_headlines(), {"Tornado Warning issued for Scott County"})

    def test_both_new_at_once_prefers_nws(self):
        sent = []
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning", lambda m, k, **kw: sent.append(m))
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self._write(self.settings.SAME_ALERTS_FILE, [{"headline": "Flash Flood Warning (NOAA Weather Radio)", "event": "Flash Flood Warning", "expires": future, "locations": ["019163"], "issued": "2026-12-11T10:30:00Z"}])
        self._write(self.settings.WEATHER_ALERTS_FILE, [{"headline": "Flash Flood Warning for Rock River", "event": "Flash Flood Warning", "expires": future, "locations": ["019163"], "issued": "2026-12-11T10:30:00Z"}])
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)
        self.assertIn("Rock River", sent[0])

    def test_unreadable_nws_does_not_forget_sent_alerts(self):
        sent = []
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning", lambda m, k, **kw: sent.append(m))
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self._write(self.settings.WEATHER_ALERTS_FILE, [{"headline": "Winter Storm Warning", "event": "Winter Storm Warning", "expires": future}])
        self.weather.handle_new_alert_broadcast()
        os.remove(self.settings.WEATHER_ALERTS_FILE)
        self._write(self.settings.SAME_ALERTS_FILE, [])
        self.weather.handle_new_alert_broadcast()
        self._write(self.settings.WEATHER_ALERTS_FILE, [{"headline": "Winter Storm Warning", "event": "Winter Storm Warning", "expires": future}])
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len(sent), 1)

    # --- SOS fallback & coordinates ------------------------------------------------
    def test_sos_fallback_reaches_all_sos_responder_types_and_admins(self):
        self._set_subscribers({
            "!user": {"name": "Ann"},
            "!fire": {"name": "Fay", "tags": ["SOSF"]},
            "!cop": {"name": "Pat", "tags": ["sosp"]},
            "!sosr": {"name": "Sam", "tags": ["SOS"]},
            "!admn": {"name": "Ada", "tags": ["ADMIN"]},
            "!othr": {"name": "Oli", "tags": ["CERT"]},
        })
        self.sos.handle_sos_alert("!user", "SOSM", "chest pain")
        self.assertEqual(self._recipients("SOSM from Ann"), {"!fire", "!cop", "!sosr", "!admn"})

    def test_sos_location_includes_offline_coordinates(self):
        self._set_subscribers({"!user": {"name": "Ann"}, "!sosr": {"name": "Sam", "tags": ["SOS"]}})
        self._patch(self.sos, "_best_known_position", lambda node_id: (41.501234, -90.50111))
        self.sos.handle_sos_alert("!user", "SOS", "help")
        texts = [t for t, kw in self.sent if kw.get("destinationId") == "!sosr"]
        self.assertTrue(any("41.50123, -90.50111" in t and "maps?q=41.50123,-90.50111" in t for t in texts), texts)

    def test_sos_email_fallback_uses_general_list_and_admins(self):
        s = self.settings
        with mock.patch.multiple(
            s, SOSM_EMAIL_ENABLED=False, SOSM_EMAIL_RECIPIENTS=[], SOS_EMAIL_ENABLED=True, SOS_EMAIL_RECIPIENTS=["ops@example.org"]
        ):
            self._set_subscribers({"!admn": {"name": "Ada", "tags": ["ADMIN"], "email": "Ada@Example.org"}})
            self.email_queue.queue_sos_email_notification("SOSM", "subj", "body", use_fallback=True)
            self.assertEqual(sorted(e["recipient"] for e in self._emails()), ["ada@example.org", "ops@example.org"])
            # Without fallback a disabled type still sends nothing (unchanged behaviour).
            sqlite3.connect(s.DB_PATH).execute("DELETE FROM outgoing_emails").connection.commit()
            self.email_queue.queue_sos_email_notification("SOSM", "subj", "body")
            self.assertEqual(self._emails(), [])

    # --- admin notifications -----------------------------------------------------
    def test_notify_admins_mesh_and_email_with_cooldown(self):
        self._set_subscribers({
            "!admn": {"name": "Ada", "tags": ["admin"], "email": "ada@example.org"},
            "!blk": {"name": "Bob", "tags": ["ADMIN"], "blocked": True, "email": "bob@example.org"},
            "!user": {"name": "Ann"},
        })
        self.settings.ADMIN_ALERT_EMAILS = ["noc@example.org"]
        self.assertTrue(self.health.notify_admins("x", "Disk low"))
        self.assertFalse(self.health.notify_admins("x", "Disk low"))  # throttled
        self.assertEqual([kw["destinationId"] for _, kw in self.mesh], ["!admn"])
        self.assertTrue(self.mesh[0][1]["priority"])
        emails = self._emails()
        self.assertEqual(sorted(e["recipient"] for e in emails), ["ada@example.org", "noc@example.org"])
        self.assertTrue(all(e["is_system"] for e in emails))

    def test_internet_down_and_up_with_hysteresis(self):
        self._set_subscribers({"!admn": {"name": "Ada", "tags": ["ADMIN"]}})
        self.settings.INTERNET_DOWN_AFTER_MINS = 10
        self.settings.INTERNET_UP_AFTER_MINS = 3
        t = 1000.0
        self.assertIsNone(self.health.update_internet_state(False, t))
        self.assertIsNone(self.health.update_internet_state(True, t + 60))  # brief Starlink drop
        self.assertIsNone(self.health.update_internet_state(False, t + 120))
        self.assertIsNone(self.health.update_internet_state(False, t + 600))
        self.assertEqual(self.health.update_internet_state(False, t + 721), "down")
        self.assertIn("lost internet", self.users[-1][0])
        self.assertIn("SOS and mesh messages still work", self.users[-1][0])
        self.assertIsNone(self.health.update_internet_state(True, t + 800))
        self.assertEqual(self.health.update_internet_state(True, t + 981), "up")
        self.assertIn("restored", self.users[-1][0])
        self.assertEqual(len(self.users), 2)
        self.assertEqual(len(self.mesh), 2)

    def test_internet_down_message_mentions_noaa_when_listening(self):
        self._write(self.settings.SAME_RECEIVER_STATUS_FILE, {"state": "listening", "updated_at": datetime.now(timezone.utc).isoformat()})
        self.health._set_internet_state("down")
        self.assertIn("NOAA radio alerts still active", self.users[-1][0])

    def test_startup_notice_reports_reason_and_summarizes_restart_storm(self):
        self._set_subscribers({"!admn": {"name": "Ada", "tags": ["ADMIN"]}})
        self.health.record_exit_reason("Radio link lost (serial closed)")
        self.core.dispatcher_state = self.core.load_json(self.settings.DISPATCHER_STATE_FILE)
        self.assertTrue(self.health.announce_startup())
        self.assertIn("Radio link lost", self.mesh[-1][0])
        self.health.record_exit_reason("Radio link lost (again)")
        self.core.dispatcher_state = self.core.load_json(self.settings.DISPATCHER_STATE_FILE)
        self.assertFalse(self.health.announce_startup())  # within 30 min: summarized later
        self.assertEqual(len(self.mesh), 1)
        state = self.core.load_json(self.settings.DISPATCHER_STATE_FILE)
        state["last_startup_notice"] = (datetime.now(self.core.local_tz) - timedelta(hours=1)).isoformat()
        self.core.dispatcher_state = state
        self.assertTrue(self.health.announce_startup())
        self.assertIn("Also restarted 1 more time(s) since the last notice at ", self.mesh[-1][0])
        self.assertNotIn("last 30 min", self.mesh[-1][0])

    def test_startup_notice_tells_a_normal_stop_from_an_abrupt_one(self):
        self._set_subscribers({"!admn": {"name": "Ada", "tags": ["ADMIN"]}})
        self.health.record_exit_reason(self.health.SYSTEM_STOP_REASON)
        self.core.dispatcher_state = self.core.load_json(self.settings.DISPATCHER_STATE_FILE)
        self.core.dispatcher_state.pop("last_startup_notice", None)
        self.assertTrue(self.health.announce_startup())
        self.assertIn("after a normal stop", self.mesh[-1][0])
        self.core.dispatcher_state = self.core.load_json(self.settings.DISPATCHER_STATE_FILE)
        self.assertFalse(self.health.announce_startup())    # no reason recorded: an abrupt end
        self.health.record_exit_reason(self.health.SYSTEM_STOP_REASON)
        self.core.dispatcher_state = self.core.load_json(self.settings.DISPATCHER_STATE_FILE)
        self.assertFalse(self.health.announce_startup())
        state = self.core.load_json(self.settings.DISPATCHER_STATE_FILE)
        state["last_startup_notice"] = (datetime.now(self.core.local_tz) - timedelta(hours=1)).isoformat()
        self.core.dispatcher_state = state
        self.assertTrue(self.health.announce_startup())
        self.assertIn("with no recorded stop (power loss, crash", self.mesh[-1][0])
        self.assertIn("(no recorded stop: power loss or crash; normal stop)", self.mesh[-1][0])

    def test_sigterm_records_a_normal_stop_then_ends_as_before(self):
        calls = []
        with mock.patch.object(self.health.signal, "signal", lambda sig, handler: calls.append(("signal", sig, handler))), \
             mock.patch.object(self.health.os, "kill", lambda pid, sig: calls.append(("kill", pid, sig))):
            self.health.record_system_stop(signal.SIGTERM, None)
        state = self.core.load_json(self.settings.DISPATCHER_STATE_FILE)
        self.assertEqual(state["last_exit_reason"], self.health.SYSTEM_STOP_REASON)
        self.assertEqual(calls, [("signal", signal.SIGTERM, signal.SIG_DFL), ("kill", os.getpid(), signal.SIGTERM)])

    def test_sigterm_handler_still_ends_the_process_like_sigterm(self):
        code = ("import os, signal, sys, time; sys.path.insert(0, sys.argv[1]); import dispatcher.health as h; "
                "h.record_exit_reason = lambda r: print('recorded', r, flush=True); "
                "signal.signal(signal.SIGTERM, h.record_system_stop); print('ready', flush=True); time.sleep(30)")
        child = subprocess.Popen([sys.executable, "-c", code, str(REPO)], stdout=subprocess.PIPE, text=True)
        self.assertEqual(child.stdout.readline().strip(), "ready")
        child.send_signal(signal.SIGTERM)
        out, _ = child.communicate(timeout=10)
        self.assertEqual(child.returncode, -signal.SIGTERM)   # same exit as with no handler
        self.assertIn("recorded Stopped by the system", out)

    def test_runtime_error_notified_once_per_new_error(self):
        self._set_subscribers({"!admn": {"name": "Ada", "tags": ["ADMIN"]}})
        self.core.clear_runtime_error()
        self.health._check_errors()  # baseline: no error
        self.core.record_runtime_error("periodic:x", "boom")
        self.health._check_errors()
        self.health._check_errors()
        self.assertEqual(len(self.mesh), 1)
        self.assertIn("boom", self.mesh[0][0])

    def test_noaa_receiver_online_offline_notices(self):
        self._set_subscribers({"!admn": {"name": "Ada", "tags": ["ADMIN"]}})
        self.settings.NOAA_SDR_ENABLED = True
        now = datetime.now(timezone.utc).isoformat()
        self._write(self.settings.SAME_RECEIVER_STATUS_FILE, {"state": "absent", "updated_at": now})
        self.health._check_receiver()
        self.assertEqual(self.mesh, [])
        self._write(self.settings.SAME_RECEIVER_STATUS_FILE, {"state": "listening", "frequency_mhz": 162.55, "updated_at": now, "listening_since": now})
        self.health._check_receiver()
        self.assertIn("online (162.550 MHz)", self.mesh[-1][0])
        self._write(self.settings.SAME_RECEIVER_STATUS_FILE, {"state": "absent", "updated_at": now})
        self.health._check_receiver()
        self.assertNotIn("offline", self.mesh[-1][0])         # may be a restart of a few seconds
        self.health._check_receiver()
        self.assertIn("offline", self.mesh[-1][0])            # still down a minute later
        count = len(self.mesh)
        listening = {"state": "listening", "frequency_mhz": 162.55, "updated_at": now, "listening_since": now}
        self._write(self.settings.SAME_RECEIVER_STATUS_FILE, listening)
        self.health._check_receiver()
        self.assertIn("online", self.mesh[-1][0])
        # A quick self-restart (stuck audio, rescan): no notices at all.
        count = len(self.mesh)
        for state in ("error", "listening", "scanning", "listening"):
            self._write(self.settings.SAME_RECEIVER_STATUS_FILE, dict(listening, state=state))
            self.health._check_receiver()
        self.assertEqual(len(self.mesh), count)

    def test_noaa_damaged_header_notice_only_when_unreadable(self):
        self._set_subscribers({"!admn": {"name": "Ada", "tags": ["ADMIN"]}})
        self.settings.NOAA_SDR_ENABLED = True
        now = datetime.now(timezone.utc).isoformat()
        base = {"state": "listening", "frequency_mhz": 162.55, "updated_at": now, "listening_since": now, "signal": "heard"}
        path = self.settings.SAME_RECEIVER_STATUS_FILE
        old = {"at": "2026-12-01T00:00:00+00:00", "copies": ["ZCZC-WXR-TO"], "recovered": None}
        self._write(path, dict(base, damaged_header=old))
        self.health._check_receiver()                       # seen before this start: not repeated
        notices = lambda: [t for t, _ in self.mesh if "could not read" in t]
        self.assertEqual(notices(), [])
        self._write(path, dict(base, damaged_header=dict(old, at="2026-12-02T00:00:00+00:00", recovered="ZCZC-WXR-TOR-")))
        self.health._check_receiver()                       # read anyway: it went out as an alert
        self.assertEqual(notices(), [])
        self._write(path, dict(base, damaged_header={"at": "2026-12-03T00:00:00+00:00", "recovered": None,
                                                     "copies": ["ZCZC-WXR-RWT-0360", "ZCZC-WXR-RWT-03"]}))
        self.health._check_receiver()                       # a weekly test: log only
        self.assertEqual(notices(), [])
        self._write(path, dict(base, damaged_header=dict(old, at="2026-12-04T00:00:00+00:00")))
        self.health._check_receiver()
        self.health._check_receiver()
        self.assertEqual(len(notices()), 1)
        self.assertIn("weather.gov", notices()[0])

    def test_noaa_repeated_audio_stalls_tell_the_admins(self):
        self._set_subscribers({"!admn": {"name": "Ada", "tags": ["ADMIN"]}})
        self.settings.NOAA_SDR_ENABLED = True
        now = datetime.now(timezone.utc)
        ago = lambda minutes: (now - timedelta(minutes=minutes)).isoformat()
        base = {"state": "listening", "frequency_mhz": 162.55, "updated_at": now.isoformat(),
                "listening_since": now.isoformat(), "signal": "heard"}
        path = self.settings.SAME_RECEIVER_STATUS_FILE
        notices = lambda: [t for t, _ in self.mesh if "audio stopped" in t]
        self._write(path, dict(base, audio_stalls=[ago(200), ago(150), ago(30), ago(5)]))   # 2 in the last hour
        self.health._check_receiver()
        self.health._check_receiver()
        self.assertEqual(notices(), [])
        self._write(path, dict(base, audio_stalls=[ago(50), ago(30), ago(5)]))
        self.health._check_receiver()
        self.health._check_receiver()                      # once, not every minute
        self.assertEqual(len(notices()), 1)
        self.assertIn("3 times in the last hour", notices()[0])

    def test_noaa_no_station_notice_once_and_back(self):
        self._set_subscribers({"!admn": {"name": "Ada", "tags": ["ADMIN"]}})
        self.settings.NOAA_SDR_ENABLED = True
        now = datetime.now(timezone.utc).isoformat()
        base = {"state": "listening", "frequency_mhz": 162.525, "updated_at": now, "listening_since": now}
        path = self.settings.SAME_RECEIVER_STATUS_FILE
        self._write(path, dict(base, signal="checking"))
        self.health._check_receiver()                      # baseline
        self._write(path, dict(base, signal="none"))
        for _ in range(3):
            self.health._check_receiver()
        notices = [t for t, _ in self.mesh if "static" in t]
        self.assertEqual(len(notices), 1)
        self.assertIn("162.525 MHz", notices[0])
        self.assertIn("antenna", notices[0])
        snap = self.health.status_snapshot()["noaa_receiver"]
        self.assertEqual((snap["signal"], snap["mode"]), ("none", None))
        self._write(path, dict(base, signal="heard", mode="manual"))
        self.health._check_receiver()
        self.assertIn("hears the station again", self.mesh[-1][0])
        self.assertEqual(self.health.status_snapshot()["noaa_receiver"]["mode"], "manual")
        count = len(self.mesh)
        self.health._check_receiver()
        self.assertEqual(len(self.mesh), count)

    def test_daily_summary_once_per_day(self):
        self._set_subscribers({"!admn": {"name": "Ada", "tags": ["ADMIN"], "email": "ada@example.org"}})
        self.settings.ADMIN_HEARTBEAT_TIME = "08:00"
        morning = datetime(2026, 12, 11, 8, 5, tzinfo=self.core.local_tz)
        self.assertTrue(self.health._heartbeat_due(morning))
        self.health.send_daily_summary(morning)
        self.assertFalse(self.health._heartbeat_due(morning))
        self.assertFalse(self.health._heartbeat_due(datetime(2026, 12, 11, 12, 0, tzinfo=self.core.local_tz)))
        self.assertIn("Daily OK", self.mesh[-1][0])
        self.assertTrue(any("Daily status" in e["subject"] for e in self._emails()))

    # --- backups ------------------------------------------------------------------
    def test_radio_config_backup_is_private_json(self):
        class Node:
            localConfig = object()
            moduleConfig = object()

            def getURL(self):
                return "https://meshtastic.org/e/#abc"

        class Iface:
            localNode = Node()

            def getLongName(self):
                return "Gateway"

            def getShortName(self):
                return "GW"

            def getMyNodeInfo(self):
                return {"position": {"latitude": 41.5, "longitude": -90.5}}

        self.core.iface = Iface()
        fake = lambda msg, **kw: {"lora": {"region": "US"}} if msg is Node.localConfig else {"mqtt": {}}
        with mock.patch("google.protobuf.json_format.MessageToDict", fake):
            path = self.core.export_radio_config()
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        data = json.load(open(path))
        self.assertEqual(data["channel_url"], "https://meshtastic.org/e/#abc")
        self.assertEqual(data["config"]["lora"]["region"], "US")
        original = Path(path).read_bytes()
        stale = time.time() - 17 * 3600
        os.utime(path, (stale, stale))
        with mock.patch("google.protobuf.json_format.MessageToDict", fake):
            self.assertEqual(self.core.export_radio_config(), path)
        self.assertEqual(Path(path).read_bytes(), original)
        self.assertGreater(os.stat(path).st_mtime, stale + 3600)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.core.iface = None
        os.utime(path, (stale, stale))
        self.assertIsNone(self.core.export_radio_config())
        self.assertEqual(os.stat(path).st_mtime, stale)

    def test_db_backup_not_world_readable(self):
        path = self.gb_db.create_db_backup(self.settings.AUTO_BACKUP_DIR)
        self.assertEqual(os.stat(path).st_mode & 0o007, 0)


# Do not re-run the inherited review tests under this class.
for _name in [n for n in dir(tr.DispatcherReviewTests) if n.startswith("test_")]:
    if _name not in ResilienceTests.__dict__:
        setattr(ResilienceTests, _name, None)


class CopyToUsbTests(unittest.TestCase):
    def test_copies_verified_backup_privately_and_refuses_unmounted(self):
        with tempfile.TemporaryDirectory() as d:
            backups = Path(d, "AutoBackUp")
            backups.mkdir()
            db = backups / "guardianbridge_db_20261211_000000.db"
            sqlite3.connect(db).execute("CREATE TABLE t(x)").connection.commit()
            (backups / "radio_config_backup.json").write_text("{}")
            env = Path(d, ".env")
            env.write_text("EMAIL_PASS=x\n")
            script = str(REPO / "scripts" / "copy_backups_to_usb.py")
            # A folder on the root filesystem is refused (drive not mounted).
            res = subprocess.run([sys.executable, script, "--dest", "/nonexistent-gb-test/x", "--backup-dir", str(backups), "--env-file", str(env)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 2, res.stderr)
            # Use a real non-root mount (the scratch area's filesystem) if it is one; otherwise patch.
            dest = Path(d, "usb")
            code = (
                "import runpy,sys,os;os.path.ismount=lambda p: str(p)==%r;sys.argv=%r;"
                "runpy.run_path(%r, run_name='__main__')"
            ) % (d, [script, "--dest", str(dest), "--backup-dir", str(backups), "--env-file", str(env)], script)
            res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            names = sorted(p.name for p in dest.iterdir())
            self.assertIn(db.name, names)
            self.assertTrue(any(n.startswith("radio_config_") for n in names))
            self.assertTrue(any(n.startswith("env_") for n in names))
            self.assertEqual(os.stat(dest).st_mode & 0o777, 0o700)
            self.assertTrue(all(os.stat(dest / n).st_mode & 0o077 == 0 for n in names))



class UsbCopyTests(unittest.TestCase):
    """copy_backups_to_usb.py run in-process, with a temp folder standing in for the USB drive."""

    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("copy_backups_to_usb_under_test",
                                                      REPO / "scripts" / "copy_backups_to_usb.py")
        self.usb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.usb)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.backups = self.root / "AutoBackUp"
        self.backups.mkdir()
        self.dest = self.root / "usb"
        self.env = self.root / ".env"
        self.env.write_text("EMAIL_PASS=x\n")
        self.usb.settings = None  # never the live settings (and so never the live data folder)
        self.real_mount_ok = self.usb.mounted_drive_ok
        for name, value in {"mounted_drive_ok": lambda dest: True,
                            "build_rebuild_kit": self._fake_kit}.items():
            patcher = mock.patch.object(self.usb, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _fake_kit(self, target):
        target.write_bytes(b"kit")
        return ["code"], []

    def _db(self, name, good=True, age_days=0):
        path = self.backups / name
        if good:
            with sqlite3.connect(path) as conn:
                conn.execute("CREATE TABLE IF NOT EXISTS t(x)")
            conn.close()
        else:
            path.write_bytes(b"not a database" * 100)
        when = time.time() - age_days * 86400
        os.utime(path, (when, when))
        return path

    def _run(self, *extra):
        argv = ["copy", "--dest", str(self.dest), "--backup-dir", str(self.backups), "--env-file", str(self.env), *extra]
        with mock.patch.object(sys, "argv", argv), mock.patch("sys.stdout", new_callable=io.StringIO), \
             mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            code = self.usb.main()
        return code, err.getvalue()

    def _age(self, name, days):
        when = time.time() - days * 86400
        os.utime(self.dest / name, (when, when))

    def test_newest_good_backup_is_copied_once_and_listed(self):
        self._db("guardianbridge_db_20261201_000000.db", age_days=2)
        self._db("guardianbridge_db_20261202_000000.db")
        self.assertEqual(self._run()[0], 0)
        self.assertTrue((self.dest / "guardianbridge_db_20261202_000000.db").exists())
        self.assertFalse((self.dest / "guardianbridge_db_20261201_000000.db").exists())
        self.assertIn("guardianbridge_db_20261202_000000.db", (self.dest / "LATEST.txt").read_text())
        self.assertEqual(self._run()[0], 0)  # already there and still good: fine

    def test_damaged_backup_is_not_copied(self):
        self._db("guardianbridge_db_20261202_000000.db", good=False)
        code, err = self._run()
        self.assertEqual(code, 1)
        self.assertIn("failed integrity check", err)
        self.assertFalse((self.dest / "guardianbridge_db_20261202_000000.db").exists())

    def test_no_backups_at_all_is_an_error(self):
        code, err = self._run()
        self.assertEqual(code, 1)
        self.assertIn("no database backups", err)

    def test_damaged_copy_on_the_drive_is_reported(self):
        self._db("guardianbridge_db_20261202_000000.db")
        self.dest.mkdir()
        (self.dest / "guardianbridge_db_20261202_000000.db").write_bytes(b"x" * 500)
        code, err = self._run()
        self.assertEqual(code, 1)
        self.assertIn("existing drive copy failed verification", err)

    def test_old_copies_are_pruned_after_a_good_run(self):
        self._db("guardianbridge_db_20261101_000000.db")
        self._run()
        self._age("guardianbridge_db_20261101_000000.db", 40)
        (self.dest / "env_20261101.txt").write_text("old")
        self._age("env_20261101.txt", 40)
        self._db("guardianbridge_db_20261210_000000.db")
        self.assertEqual(self._run()[0], 0)
        self.assertFalse((self.dest / "guardianbridge_db_20261101_000000.db").exists())
        self.assertFalse((self.dest / "env_20261101.txt").exists())

    def test_last_good_copy_survives_a_month_of_failed_backups(self):
        self._db("guardianbridge_db_20261101_000000.db")
        self._run()
        self._age("guardianbridge_db_20261101_000000.db", 60)
        (self.backups / "guardianbridge_db_20261101_000000.db").unlink()
        self._db("guardianbridge_db_20261231_000000.db", good=False)  # every later backup is bad
        self.assertEqual(self._run()[0], 1)
        self.assertTrue((self.dest / "guardianbridge_db_20261101_000000.db").exists())
        for f in self.dest.iterdir():
            self._age(f.name, 60)
        self.usb.prune(self.dest, 30)  # even a direct prune keeps it
        self.assertEqual(sorted(p.name for p in self.dest.iterdir()),
                         ["LATEST.txt", "guardianbridge_db_20261101_000000.db"])
        self.assertTrue((self.dest / "guardianbridge_db_20261101_000000.db").exists())

    def test_a_failed_rebuild_kit_never_stops_the_database_copy(self):
        self._db("guardianbridge_db_20261202_000000.db")
        with mock.patch.object(self.usb, "build_rebuild_kit", side_effect=OSError("disk full")):
            code, err = self._run()
        self.assertEqual(code, 0)
        self.assertIn("could not build the rebuild kit", err)
        self.assertTrue((self.dest / "guardianbridge_db_20261202_000000.db").exists())

    def test_blank_destination_does_nothing(self):
        with mock.patch.object(sys, "argv", ["copy", "--dest", ""]), mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(self.usb.main(), 0)

    def test_an_empty_mount_point_on_the_system_disk_is_refused(self):
        target = self.root / "usb" / "GuardianBridge-backups"  # need not exist yet
        with mock.patch.object(os.path, "ismount", lambda p: str(p) in ("/", str(self.root))):
            self.assertTrue(self.real_mount_ok(target))  # under a mounted drive
        with mock.patch.object(os.path, "ismount", lambda p: str(p) == "/"):
            self.assertFalse(self.real_mount_ok(target))  # drive missing: would land on the system disk


if __name__ == "__main__":
    unittest.main()
