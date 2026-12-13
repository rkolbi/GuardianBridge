"""Tests for the dispatcher deep-review fixes (SOS routing, rate limits, delivery, scheduling, DB)."""
import json
import os
import sys
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher as td  # noqa: E402  (module import: avoids pytest re-collecting its tests)


class DispatcherReviewTests(unittest.TestCase):
    setUp_base = td.DispatcherTests.setUp
    tearDown = td.DispatcherTests.tearDown
    _reset_db = td.DispatcherTests._reset_db

    def setUp(self):
        self.setUp_base()
        d = self.dispatcher
        self.core, self.sos, self.msg = d.core, d.sos, d.messaging
        self.commands, self.weather, self.gb_db = d.commands, d.weather, d.gb_db
        self.core.iface = None
        self.core.gateway_node_id = "!gate0000"
        for q in (self.core.command_queue, self.core.send_queue, self.core.send_priority_queue, self.core.delivery_events,
                  self.core.inbound_queue):
            while not q.empty():
                q.get_nowait()
        self.core.active_sos_nodes.clear()
        self.core.pending_dm_nodes.clear()
        self.core.last_dm_retry_time.clear()
        self.core.user_last_command_time.clear()
        self.core.user_command_history.clear()
        self.core.user_interaction_state.clear()
        self.sent = []
        self.wide = []
        self._patch(self.sos, "send_meshtastic_message", lambda text, **kw: self.sent.append((text, kw)))
        self._patch(self.sos, "broadcast_to_subscribers", lambda msg, key, **kw: self.wide.append((msg, key, kw)))
        self._patch(self.sos, "queue_sos_email_notification", lambda *a, **kw: None)
        # Older tests resend at once; the retry pause and airtime pacing have their own tests.
        self._patch(self.msg, "DM_RETRY_DELAY_SECONDS", 0)
        self._patch(self.msg, "DM_RETRY_DELAY_PRIORITY_SECONDS", 0)
        self.core.lora_params = None
        self.core.alert_sent_at.clear()

    def _patch(self, obj, name, value):
        patcher = mock.patch.object(obj, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _set_subscribers(self, subs):
        self.core.subscribers.clear()
        self.core.subscribers.update(subs)
        for node_id, data in subs.items():
            self.gb_db.upsert_subscriber(node_id, data)

    def _recipients(self, contains):
        return {kw.get("destinationId") for text, kw in self.sent if contains in text}

    def _drain(self, q):
        items = []
        while not q.empty():
            items.append(q.get_nowait())
        return items

    # --- SOS routing -------------------------------------------------------------
    def test_sosm_without_responders_falls_back_to_sos_and_admin(self):
        self._set_subscribers({
            "!user": {"name": "Ann"},
            "!sosr": {"name": "Sam", "tags": ["SOS"]},
            "!admn": {"name": "Ada", "tags": ["admin"]},
            "!othr": {"name": "Oli", "tags": ["CERT"]},
        })
        self.sos.handle_sos_alert("!user", "SOSM", "chest pain")
        self.assertEqual(self._recipients("SOSM from Ann"), {"!sosr", "!admn"})
        self.assertTrue(all(kw.get("priority") for _, kw in self.sent))
        self.assertEqual(self.wide, [])
        self.assertIn("Alerting 2 responder(s)", [t for t, kw in self.sent if kw["destinationId"] == "!user"][0])

    def test_tagged_responders_used_when_present(self):
        self._set_subscribers({
            "!user": {"name": "Ann"},
            "!medic": {"name": "Max", "tags": ["SOSM"]},
            "!sosr": {"name": "Sam", "tags": ["SOS"]},
        })
        self.sos.handle_sos_alert("!user", "SOSM", "")
        self.assertEqual(self._recipients("SOSM from Ann"), {"!medic"})

    def test_no_responders_at_all_escalates_immediately(self):
        self._set_subscribers({"!user": {"name": "Ann"}})
        self.sos.handle_sos_alert("!user", "SOSF", "fire")
        self.assertTrue(self.wide, "expected an immediate network-wide alert")
        self.assertTrue(all(kw.get("priority") for _, _, kw in self.wide))
        entry = self.gb_db.load_active_sos_logs()[0]
        self.assertTrue(entry["escalated_no_ack"])
        self.assertIn("network-wide", self.sent[-1][0])

    def test_repeat_sos_updates_instead_of_duplicating_and_clear_clears_all(self):
        self._set_subscribers({"!user": {"name": "Ann"}, "!sosr": {"name": "Sam", "tags": ["SOS"]}})
        self.sos.handle_sos_alert("!user", "SOS", "help")
        self.sos.handle_sos_alert("!user", "SOS", "trapped upstairs")
        active = self.gb_db.load_active_sos_logs()
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["updates"][0]["payload"], "trapped upstairs")
        self.assertIn("!sosr", self._recipients("[SOS UPDATE]"))

        # A legacy duplicate (created by older versions) is also cleared.
        self.gb_db.insert_sos_log(dict(active[0], id=None))
        self.sos.handle_sos_clear("!user")
        self.assertEqual(self.gb_db.load_active_sos_logs(), [])
        self.assertNotIn("!user", self.core.active_sos_nodes)

    def test_ack_notifies_sos_sender(self):
        self._set_subscribers({"!user": {"name": "Ann"}, "!sosr": {"name": "Sam", "tags": ["SOS"]}})
        self.sos.handle_sos_alert("!user", "SOS", "")
        self.sent.clear()
        self.sos.handle_sos_ack("!sosr", "!user")
        self.assertTrue(any("Sam has acknowledged" in t and kw["destinationId"] == "!user" for t, kw in self.sent))

    def test_checkin_after_unresponsive_notifies_responders(self):
        self._set_subscribers({"!user": {"name": "Ann"}, "!sosr": {"name": "Sam", "tags": ["SOS"]}})
        self.sos.handle_sos_alert("!user", "SOS", "")
        entry = self.gb_db.load_active_sos_logs()[0]
        entry["escalated_unresponsive"] = True
        self.gb_db.update_sos_log(entry["id"], entry)
        self.sent.clear()
        self.sos.handle_sos_checkin_response("!user")
        self.assertIn("!sosr", self._recipients("no longer unresponsive"))
        self.assertFalse(self.gb_db.load_active_sos_logs()[0]["escalated_unresponsive"])

    def test_position_update_stored_and_relayed_with_throttle(self):
        self._set_subscribers({"!user": {"name": "Ann"}, "!sosr": {"name": "Sam", "tags": ["SOS"]}})
        self.sos.handle_sos_alert("!user", "SOS", "")
        self.sent.clear()
        self.sos.handle_sos_position_update("!user", 41.5, -90.5)
        self.assertIn("!sosr", self._recipients("[SOS LOCATION]"))
        self.assertEqual(self.gb_db.load_active_sos_logs()[0]["latitude"], 41.5)
        self.sent.clear()
        self.sos.handle_sos_position_update("!user", 41.6, -90.5)  # moved, but within throttle window
        self.assertEqual(self.sent, [])

    def test_active_sos_task_does_not_overwrite_concurrent_checkin(self):
        self.dispatcher.settings.SOS_CHECKIN_INTERVAL_MINS = 0
        self._set_subscribers({"!user": {"name": "Ann"}, "!sosr": {"name": "Sam", "tags": ["SOS"]}})
        self.sos.handle_sos_alert("!user", "SOS", "")
        real_load = self.gb_db.load_active_sos_logs
        calls = {"n": 0}

        def load_and_checkin():
            result = real_load()
            calls["n"] += 1
            if calls["n"] == 1:
                # The user replies "Y" right after the task read the entry.
                entry = real_load()[0]
                entry["last_checkin_time"] = (datetime.now(self.core.local_tz) + timedelta(seconds=5)).isoformat()
                entry["checkin_attempts"] = 0
                self.gb_db.update_sos_log(entry["id"], entry)
            return result

        self._patch(self.gb_db, "load_active_sos_logs", load_and_checkin)
        self.sos.handle_active_sos_tasks(datetime.now(self.core.local_tz) + timedelta(minutes=1))
        self.assertEqual(real_load()[0]["checkin_attempts"], 0)

    # --- command parsing, routing and rate limits ---------------------------------------
    def test_match_sos_command(self):
        m = self.core.match_sos_command
        self.assertEqual(m("SOS"), "SOS")
        self.assertEqual(m("sosm chest pain"), "SOSM")
        self.assertEqual(m("SOS: fire"), "SOS")
        self.assertEqual(m("  SOSF!"), "SOSF")
        self.assertIsNone(m("Sosa says hi"))
        self.assertIsNone(m("hello SOS"))
        self.assertTrue(self.core.is_urgent_command("ok."))
        self.assertTrue(self.core.is_urgent_command("Y"))
        self.assertFalse(self.core.is_urgent_command("weather"))

    def test_sos_payload_parsing(self):
        handler, args = self.commands.get_command_handler("SOSM: broken leg")
        self.assertIs(handler, self.commands.handle_sos_alert)
        self.assertEqual(args, ("SOSM", "broken leg"))

    def test_sos_is_never_rate_limited(self):
        handled = []
        self._patch(self.commands, "get_command_handler", lambda text: (lambda sender, *a: handled.append(text), ()))
        t = time.time()
        for i in range(12):
            self.core.enqueue_command("!user", f"status {i}", enqueued_at=t + i * 0.01)
        self.core.enqueue_command("!user", "SOS", enqueued_at=t + 0.2)
        self.core.enqueue_command(None, None)
        self.commands.command_processor_worker()
        self.assertIn("SOS", handled)
        self.assertEqual(handled.count("SOS"), 1)
        self.assertLess(len([h for h in handled if h.startswith("status")]), 12)

    def test_cooldown_uses_receive_time_not_processing_time(self):
        handled = []
        self._patch(self.commands, "get_command_handler", lambda text: (lambda sender, *a: handled.append(text), ()))
        t = time.time() - 30  # both received long ago, processed back-to-back now
        self.core.enqueue_command("!user", "status", enqueued_at=t)
        self.core.enqueue_command("!user", "weather", enqueued_at=t + 5)
        self.core.enqueue_command(None, None)
        self.commands.command_processor_worker()
        self.assertEqual(handled, ["status", "weather"])

    def test_checkin_reply_not_rerouted_from_tag_channel(self):
        self.gb_db.upsert_node_status("!user", {"active_tag_channel": "TEAM"})
        self.msg._route_incoming_command("!user", "Y")
        self.msg._route_incoming_command("!user", "chatter")
        queued = [item[1] for item in self._drain(self.core.command_queue)]
        self.assertEqual(queued, ["Y", "tagsend/TEAM/chatter"])

    def test_incoming_sos_survives_chat_log_failure(self):
        def broken_log(*a, **kw):
            raise RuntimeError("database is locked")

        self._patch(self.core, "log_channel_message", broken_log)
        packet = {"fromId": "!user", "toId": "!gate0000", "decoded": {"portnum": "TEXT_MESSAGE_APP", "text": "SOS"}}
        self.msg.on_meshtastic_message(packet, None)
        self.assertEqual([item[1] for item in self._drain(self.core.command_queue)], ["SOS"])

    def test_public_channel_sos_setting(self):
        packet = {"fromId": "!user", "toId": "^all", "decoded": {"portnum": "TEXT_MESSAGE_APP", "text": "SOS help"}}
        self._patch(self.dispatcher.settings, "PUBLIC_CHANNEL_SOS_ENABLED", False)
        self.msg.on_meshtastic_message(packet, None)
        self.assertEqual(self._drain(self.core.command_queue), [])

        self._patch(self.dispatcher.settings, "PUBLIC_CHANNEL_SOS_ENABLED", True)
        self.msg.on_meshtastic_message(packet, None)
        chatter = dict(packet, decoded={"portnum": "TEXT_MESSAGE_APP", "text": "hello all"})
        self.msg.on_meshtastic_message(chatter, None)
        self.assertEqual([item[1] for item in self._drain(self.core.command_queue)], ["SOS help"])

    # --- delivery and retries ------------------------------------------------------
    def test_any_packet_triggers_queued_dm_retry(self):
        self.gb_db.add_failed_dm({"destination_id": "!user", "text": "queued hello",
                                  "timestamp": datetime.now(self.core.local_tz).isoformat()})
        self.msg.load_pending_dm_nodes()
        resent = []
        self._patch(self.msg, "send_meshtastic_message", lambda text, **kw: resent.append(text))
        packet = {"fromId": "!user", "decoded": {"portnum": "TELEMETRY_APP"}}
        self.msg.on_meshtastic_message(packet, None)
        self.assertEqual(resent, [])  # the radio thread only hands off
        self.msg.drain_inbound()
        self.assertEqual(resent, ["queued hello"])
        self.assertNotIn("!user", self.core.pending_dm_nodes)

    def test_stale_queued_dm_is_dropped(self):
        old = (datetime.now(self.core.local_tz) - timedelta(hours=13)).isoformat()
        self.gb_db.add_failed_dm({"destination_id": "!user", "text": "old weather", "timestamp": old})
        resent = []
        self._patch(self.msg, "send_meshtastic_message", lambda text, **kw: resent.append(text))
        self.msg.retry_queued_messages_for_node("!user")
        self.assertEqual(resent, [])

    def test_nak_queues_retry_and_stats(self):
        class Local:
            nodeNum = 1

        class FakeIface:
            localNode = Local()

        self.core.iface = FakeIface()
        cb_retry = self.msg._make_delivery_callback("!user", "important", True)
        cb_routine = self.msg._make_delivery_callback("!user", "weather", False)
        cb_retry({"from": 99, "decoded": {"routing": {"errorReason": "MAX_RETRANSMIT"}}})
        cb_routine({"from": 99, "decoded": {"routing": {"errorReason": "NO_RESPONSE"}}})
        self.msg._make_delivery_callback("!user", "x", True)({"from": 1, "decoded": {"routing": {"errorReason": "NONE"}}})
        self.msg._make_delivery_callback("!user", "x", True)({"from": 99, "decoded": {"routing": {}}})
        before = self.core.get_delivery_stats()
        self.msg.process_delivery_events()
        after = self.core.get_delivery_stats()
        self.assertEqual(after["failed"] - before["failed"], 2)
        self.assertEqual(after["implicit"] - before["implicit"], 1)
        self.assertEqual(after["delivered"] - before["delivered"], 1)
        queued = self.gb_db.fetch_failed_dm_for_node("!user")
        self.assertEqual([m["text"] for m in queued], ["important"])

    def test_sender_sends_even_if_chat_log_fails(self):
        sent_texts = []

        class FakeIface:
            def sendText(self, **kw):
                sent_texts.append(kw["text"])

        self.core.iface = FakeIface()

        def broken_log(*a, **kw):
            raise RuntimeError("disk full")

        self._patch(self.core, "log_channel_message", broken_log)
        self._patch(self.core, "MIN_SEND_INTERVAL_SECONDS", 0.0)
        self.msg.send_meshtastic_message("hello", destinationId="!user", wantAck=True)
        self.core.send_queue.put(None)
        self.msg.sender_thread_worker()
        self.assertEqual(sent_texts, ["hello"])

    # --- scheduling ------------------------------------------------------------------
    def test_daily_forecast_sent_within_grace_window(self):
        self.dispatcher.settings.FORECAST_SEND_TIMES = ["06:05"]
        with open(self.dispatcher.settings.WEATHER_FORECAST_FILE, "w") as f:
            json.dump({"periods": [{"name": "Today", "isDaytime": True, "shortForecast": "Sunny",
                                    "temperature": 70, "startTime": "2026-12-11T06:00:00+00:00",
                                    "endTime": "2026-12-11T18:00:00+00:00"}]}, f)
        sent = []
        self._patch(self.weather, "broadcast_to_subscribers", lambda msg, key, **kw: sent.append(msg))
        base = datetime(2026, 12, 11, 6, 0, tzinfo=self.core.local_tz)
        self.weather.handle_daily_forecasts(base.replace(minute=0))  # before: nothing
        self.assertEqual(sent, [])
        self.weather.handle_daily_forecasts(base.replace(minute=20))  # missed 06:05: catch up
        self.assertEqual(len(sent), 1)
        self.weather.handle_daily_forecasts(base.replace(minute=25))  # already sent today
        self.assertEqual(len(sent), 1)

    # --- database ------------------------------------------------------------------
    def test_idle_job_poll_returns_none(self):
        self.assertIsNone(self.gb_db.claim_next_command_job())

    def test_thread_connection_reconnects_after_file_replaced(self):
        import sqlite3
        plain = os.path.join(self.temp_dir.name, "plain.db")
        other = os.path.join(self.temp_dir.name, "other.db")
        for path in (plain, other):
            c = sqlite3.connect(path)
            c.execute("CREATE TABLE t (v TEXT)")
            c.execute("INSERT INTO t VALUES (?)", (os.path.basename(path),))
            c.commit()
            c.close()
        self._patch(self.dispatcher.settings, "DB_PATH", plain)
        self.gb_db._drop_thread_conn()
        conn1 = self.gb_db._thread_conn()
        self.assertIs(self.gb_db._thread_conn(), conn1)  # reused while unchanged
        os.replace(other, plain)  # file replaced underneath (different inode)
        conn2 = self.gb_db._thread_conn()
        self.assertIsNot(conn2, conn1)
        self.assertEqual(conn2.execute("SELECT v FROM t").fetchone()[0], "other.db")
        self.gb_db._drop_thread_conn()

    def test_background_script_does_not_block_and_is_not_duplicated(self):
        started = []
        self._patch(self.commands, "_run_local_script", lambda name, timeout_seconds=600: (started.append(name), time.sleep(0.3)))
        t0 = time.time()
        first = self.commands._start_background_script("weather_fetcher.py")
        second = self.commands._start_background_script("weather_fetcher.py")
        self.assertLess(time.time() - t0, 0.2)
        self.assertTrue(first)
        self.assertFalse(second)


if __name__ == "__main__":
    unittest.main()
