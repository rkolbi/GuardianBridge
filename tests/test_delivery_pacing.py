"""False "not delivered" reports on slow presets (2026-12-11): sends paced by airtime and by the
destination's confirmation, retries that wait and never duplicate, one alert per event,
accurate admin notices, and a one-message help reply on slow presets."""
import importlib
import json
import sqlite3
import sys
import threading
import time
import types
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402


class AckRadio:
    """Fake radio: records sends; optionally confirms each DM after ack_delay seconds."""

    def __init__(self, ack_delay=None):
        self.ack_delay = ack_delay
        self.callbacks = []
        self.sent_at = []

    def sendData(self, data, onResponse=None, **kw):
        self.sent_at.append(time.monotonic())
        self.callbacks.append(onResponse)
        if onResponse and self.ack_delay is not None:
            packet = {"from": 1234, "decoded": {"routing": {"errorReason": "NONE"}}}
            threading.Timer(self.ack_delay, onResponse, args=(packet,)).start()

    def sendText(self, text=None, **kw):
        self.sent_at.append(time.monotonic())


class LibraryRadio:
    """Fake radio that handles delivery reports the way meshtastic 2.7.11 does: sendData
    registers the callback under the packet id, and the first report removes it."""

    def __init__(self, local_num=4):
        self.localNode = types.SimpleNamespace(nodeNum=local_num)
        self.handlers = {}
        self.next_id = 1000

    def sendData(self, data, onResponse=None, **kw):
        self.next_id += 1
        if onResponse:
            self._addResponseHandler(self.next_id, onResponse, ackPermitted=kw.get("onResponseAckPermitted", False))
        return types.SimpleNamespace(id=self.next_id)

    def sendText(self, text=None, **kw):
        pass

    def _addResponseHandler(self, requestId, callback, ackPermitted=False):
        self.handlers[requestId] = callback

    def report(self, request_id, sender, reason="NONE"):
        """A routing packet from the radio; returns False if nobody was listening."""
        callback = self.handlers.pop(request_id, None)
        if callback is None:
            return False
        callback({"from": sender, "decoded": {"requestId": request_id, "routing": {"errorReason": reason}}})
        return True


class DeliveryPacingTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.airtime = importlib.import_module("dispatcher.airtime")
        self.health = importlib.import_module("dispatcher.health")
        self._patch(self.core, "MIN_SEND_INTERVAL_SECONDS", 0.0)
        self._patch(self.core, "log_channel_message", lambda *a, **kw: None)
        self._patch(self.core, "fatal_radio_failure", lambda reason: None)
        self.addCleanup(setattr, self.core, "iface", None)
        self.addCleanup(setattr, self.core, "lora_params", None)
        # This file tests the real retry pause (the base class turns it off).
        self._patch(self.msg, "DM_RETRY_DELAY_SECONDS", 300)
        self._patch(self.msg, "DM_RETRY_DELAY_PRIORITY_SECONDS", 60)
        # The shared meshtastic stub has no port numbers or modem presets: add minimal ones.
        portnums = types.ModuleType("meshtastic.protobuf.portnums_pb2")
        portnums.PortNum = type("PortNum", (), {"TEXT_MESSAGE_APP": 1, "PRIVATE_APP": 256})
        names = {7: "LONG_SLOW"}
        preset = type("ModemPreset", (), {"Name": staticmethod(lambda v: names[v])})
        config = types.ModuleType("meshtastic.protobuf.config_pb2")
        config.Config = type("Config", (), {"LoRaConfig": type("LoRaConfig", (), {"ModemPreset": preset})})
        pkg = sys.modules["meshtastic.protobuf"]
        for name, module in (("portnums_pb2", portnums), ("config_pb2", config)):
            patcher = mock.patch.object(pkg, name, module, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.dict(sys.modules, {"meshtastic.protobuf.portnums_pb2": portnums,
                                                "meshtastic.protobuf.config_pb2": config})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _send(self, text, dest="!a"):
        self.msg.send_meshtastic_message(text, destinationId=dest, wantAck=True)
        job = self.core.send_queue.get_nowait()
        job.pop("_journal_id", None)
        start = time.monotonic()
        self.msg._send_one(job, 0)
        return time.monotonic() - start

    def _age_queued(self, seconds):
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE failed_dm_queue SET created_at = created_at - ?", (int(seconds),))

    # --- 1. airtime pacing --------------------------------------------------------------
    def _pending_delivery(self):
        self.core.iface = AckRadio()
        self.msg.send_meshtastic_message("urgent", destinationId="!a", wantAck=True, priority=True)
        with mock.patch.object(self.msg, "_pace_after_send"):
            self.msg._send_one(self.core.send_priority_queue.get_nowait(), 0)
        self.assertEqual(self.gb_db.mesh_ack_count(), 1)
        self.assertEqual(self.msg.restore_journaled_messages(), 0)
        return self.core.iface.callbacks[0]

    def test_tracked_dm_survives_restart_and_implicit_ack(self):
        callback = self._pending_delivery()
        self.core.iface.localNode = types.SimpleNamespace(nodeNum=4)
        callback({"from": 4, "decoded": {"routing": {"errorReason": "NONE"}}})
        self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.mesh_ack_count(), 1)
        callback({"from": 5, "decoded": {"routing": {"errorReason": "NONE"}}})
        self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 0)
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)

    def _send_with_library_radio(self):
        radio = self.core.iface = LibraryRadio()
        self.msg.send_meshtastic_message("urgent", destinationId="!a", wantAck=True, priority=True)
        with mock.patch.object(self.msg, "_pace_after_send"):
            self.msg._send_one(self.core.send_priority_queue.get_nowait(), 0)
        (packet_id,) = radio.handlers
        return radio, packet_id

    def test_destination_ack_after_relay_ack_is_still_heard(self):
        radio, packet_id = self._send_with_library_radio()
        before = self.core.get_delivery_stats()
        self.assertTrue(radio.report(packet_id, 4))  # a relay was heard (implicit ACK)
        self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.mesh_ack_count(), 1)
        self.assertTrue(radio.report(packet_id, 5), "nobody listening for the destination's ACK")
        self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 0)
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)
        self.assertEqual(self.core.get_delivery_stats()["delivered"] - before.get("delivered", 0), 1)

    def test_failure_after_relay_ack_is_queued_for_retry(self):
        radio, packet_id = self._send_with_library_radio()
        radio.report(packet_id, 4)
        self.assertTrue(radio.report(packet_id, 4, "MAX_RETRANSMIT"))
        self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 0)
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 1)

    def test_ack_after_restart_is_matched_to_the_sent_message(self):
        _, packet_id = self._send_with_library_radio()
        restarted = self.core.iface = LibraryRadio()  # a new process: no handlers yet
        self.assertEqual(self.msg.restore_journaled_messages(), 0)  # never sent twice
        self.assertTrue(restarted.report(packet_id, 5), "ACK after restart not matched")
        self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 0)
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)

    def test_status_file_written_when_ack_count_fails(self):
        written = []
        with mock.patch.object(self.gb_db, "mesh_ack_count", side_effect=sqlite3.OperationalError("locked")), \
                mock.patch.object(self.core, "save_json", lambda path, data: written.append(data)):
            self.core.update_dispatcher_status()
        self.assertEqual(len(written), 1)
        self.assertIsNone(written[0]["metrics"]["awaiting_ack"])

    def test_timeout_survives_write_failure_and_late_confirmation(self):
        callback = self._pending_delivery()
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE outgoing_mesh SET ack_deadline = 1")
        with mock.patch.object(self.gb_db, "add_failed_dm", side_effect=OSError("transient")):
            with self.assertRaises(OSError):
                self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.mesh_ack_count(), 1)
        self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.mesh_ack_count(), 0)
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 1)
        callback({"from": 5, "decoded": {"routing": {"errorReason": "NONE"}}})
        self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)

    def test_late_failure_does_not_revive_confirmed_dm(self):
        callback = self._pending_delivery()
        for reason in ("NONE", "NO_ROUTE"):
            callback({"from": 5, "decoded": {"routing": {"errorReason": reason}}})
        self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 0)
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)

    def test_negative_ack_commits_retry_and_removes_journal(self):
        callback = self._pending_delivery()
        callback({"from": 5, "decoded": {"routing": {"errorReason": "NO_ROUTE"}}})
        self.msg.process_delivery_events()
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 0)
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 1)

    def test_airtime_matches_meshtastic_presets(self):
        slow, fast = self.airtime.params_for("LONG_SLOW"), self.airtime.params_for("LONG_FAST")
        self.assertTrue(12 < self.airtime.packet_seconds(200, slow) < 14.5)
        self.assertTrue(1.5 < self.airtime.packet_seconds(200, fast) < 2.5)
        self.assertTrue(self.airtime.is_slow(slow))
        self.assertFalse(self.airtime.is_slow(fast))
        self.assertTrue(self.airtime.is_slow(self.airtime.params_for("LONG_MODERATE")))
        # Newer presets (meshtastic 2.7.11): LONG_TURBO has its own settings; the firmware
        # runs LITE_* and NARROW_* with the LONG_FAST settings for now.
        self.assertEqual(self.airtime.params_for("LONG_TURBO"), (11, 500.0, 8))
        self.assertFalse(self.airtime.is_slow(self.airtime.params_for("LONG_TURBO")))
        for name in ("LITE_FAST", "LITE_SLOW", "NARROW_FAST", "NARROW_SLOW"):
            self.assertEqual(self.airtime.params_for(name), fast)

    def test_pacing_covers_the_packet_and_its_confirmation(self):
        self.core.lora_params = self.airtime.params_for("LONG_SLOW")
        wait = self.msg.pacing_wait_seconds("x" * 200, tracked=True)
        self.assertGreater(wait, 13 + 2)  # its own ~13 s plus the ACK coming back
        self.assertLessEqual(wait, self.msg.SEND_PACING_MAX_WAIT_SECONDS)
        self.assertLess(self.msg.pacing_wait_seconds("hi", tracked=False), wait)
        self.core.lora_params = None
        self.assertEqual(self.msg.pacing_wait_seconds("x" * 200, tracked=True), self.core.MIN_SEND_INTERVAL_SECONDS)

    def test_next_dm_goes_out_as_soon_as_the_previous_is_confirmed(self):
        self.core.lora_params = self.airtime.params_for("LONG_FAST")  # ~5 s window
        self.core.iface = AckRadio(ack_delay=0.2)
        took = self._send("hello")
        self.assertGreaterEqual(took, 0.2)
        self.assertLess(took, 1.5)  # woke on the confirmation, not the full estimate
        self.msg.process_delivery_events()
        self.assertEqual(self.core.get_delivery_stats().get("delivered", 0) >= 1, True)

    def test_unconfirmed_dm_holds_the_channel_for_the_estimate(self):
        self.core.lora_params = self.airtime.params_for("LONG_FAST")
        self._patch(self.msg, "SEND_PACING_MAX_WAIT_SECONDS", 1.0)
        self.core.iface = AckRadio(ack_delay=None)
        took = self._send("hello")
        self.assertGreaterEqual(took, 0.95)

    def test_late_confirmation_of_an_earlier_message_does_not_cut_the_wait(self):
        self.core.lora_params = self.airtime.params_for("LONG_FAST")
        self._patch(self.msg, "SEND_PACING_MAX_WAIT_SECONDS", 1.0)
        radio = AckRadio(ack_delay=None)
        self.core.iface = radio
        self._send("first")
        old_callback = radio.callbacks[0]
        packet = {"from": 1234, "decoded": {"routing": {"errorReason": "NONE"}}}
        threading.Timer(0.1, old_callback, args=(packet,)).start()
        took = self._send("second")
        self.assertGreaterEqual(took, 0.95)

    def test_modem_preset_is_read_from_the_radio(self):
        class Lora:
            use_preset = True
            modem_preset = 7  # LONG_SLOW in the stub above

        class Iface:
            class localNode:
                class localConfig:
                    lora = Lora()

        self.assertEqual(self.core.detect_lora_params(Iface()), self.airtime.PRESETS["LONG_SLOW"])
        self.assertEqual(self.core.lora_preset_name, "LONG_SLOW")
        self.assertEqual(self.core.detect_lora_params(object()), self.airtime.PRESETS["LONG_FAST"])

    # --- 2. retries ---------------------------------------------------------------------
    def test_failed_dm_waits_before_it_is_resent(self):
        self.msg._queue_failed_dm("!a", "hello", None)
        self.msg.retry_queued_messages_for_node("!a")
        self.assertTrue(self.core.send_queue.empty())  # failed just now: not yet
        self.assertIn("!a", self.core.pending_dm_nodes)
        self.assertEqual(len(self.gb_db.fetch_failed_dm_for_node("!a")), 1)
        self._age_queued(301)
        self.msg.retry_queued_messages_for_node("!a")
        self.assertEqual(self._drain(self.core.send_queue)[0]["text"], "hello")
        self.assertNotIn("!a", self.core.pending_dm_nodes)

    def test_priority_dm_retry_pause_is_shorter(self):
        self.msg._queue_failed_dm("!a", "SOS for you", {"priority": True})
        self._age_queued(61)
        self.msg.retry_queued_messages_for_node("!a")
        self.assertEqual(self._drain(self.core.send_priority_queue)[0]["text"], "SOS for you")

    def test_confirmations_do_not_trigger_a_resend(self):
        self.msg._queue_failed_dm("!a", "hello", None)
        self.msg.on_meshtastic_message({"fromId": "!a", "decoded": {"portnum": "ROUTING_APP"}}, None)
        self.assertNotIn(("retry", "!a"), self._drain(self.core.inbound_queue))
        self.msg.on_meshtastic_message({"fromId": "!a", "decoded": {"portnum": "TELEMETRY_APP"}}, None)
        self.assertIn(("retry", "!a"), self._drain(self.core.inbound_queue))

    def test_same_text_is_queued_once(self):
        self.msg._queue_failed_dm("!a", "Wind Advisory", None)
        self.msg._queue_failed_dm("!a", "Wind Advisory", None)
        self.msg._queue_failed_dm("!b", "Wind Advisory", None)
        self.assertEqual(len(self.gb_db.fetch_failed_dm_for_node("!a")), 1)
        self.assertEqual(len(self.gb_db.fetch_failed_dm_for_node("!b")), 1)

    def test_confirmed_message_is_dropped_from_the_retry_queue(self):
        self.msg._queue_failed_dm("!a", "hello", None)
        self.msg._queue_failed_dm("!a", "other", None)
        self.msg._make_delivery_callback("!a", "hello", True)({"from": 5, "decoded": {"routing": {"errorReason": "NONE"}}})
        self.msg.process_delivery_events()
        self.assertEqual([m["text"] for m in self.gb_db.fetch_failed_dm_for_node("!a")], ["other"])

    def test_bad_delivery_report_is_logged_and_does_not_stall_the_sender(self):
        with self.core.delivery_wait_lock:
            self.core.delivery_wait_seq = 41
            self.core.delivery_wait_event.clear()
        with self.assertLogs(level="ERROR") as logs:
            self.msg._make_delivery_callback("!a", "hello", True, wait_seq=41)({"decoded": "not a dict"})
        self.assertIn("delivery report for !a", logs.output[0])
        self.assertTrue(self.core.delivery_wait_event.is_set())

    # --- 3. one alert per event ---------------------------------------------------------
    def _alert_setup(self):
        sent = []
        self._patch(self.weather, "broadcast_to_subscribers", lambda msg, key, **kw: sent.append(msg))
        with open(self.weather.settings.WEATHER_ALERTS_FILE, "w") as f:
            json.dump([{"event": "Wind Advisory", "headline": "Wind Advisory until noon"}], f)
        self.core.broadcasted_alert_headlines.clear()
        self.core.dispatcher_state = {}
        self._patch(self.weather.settings, "WEATHER_ALERT_INTERVAL_MINS", 60)
        return sent

    def test_new_alert_is_not_also_sent_as_a_reminder(self):
        sent = self._alert_setup()
        hour = datetime.now(self.core.local_tz).replace(minute=0, second=0, microsecond=0)
        now = hour + timedelta(minutes=36)  # as on 2026-12-11 10:36
        self.weather.handle_new_alert_broadcast(now)
        self.weather.handle_nws_alert_broadcasts(now)  # same minute, other thread
        self.assertEqual(len(sent), 1)
        # Next top-of-hour reminder is only 24 min later: skipped. The one after goes out.
        self.weather.handle_nws_alert_broadcasts(hour + timedelta(hours=1))
        self.assertEqual(len(sent), 1)
        self.weather.handle_nws_alert_broadcasts(hour + timedelta(hours=2))
        self.assertEqual(len(sent), 2)

    def test_reminder_running_first_does_not_send_an_unsent_alert(self):
        sent = self._alert_setup()
        now = datetime.now(self.core.local_tz).replace(second=0, microsecond=0)
        self.weather.handle_nws_alert_broadcasts(now)  # reminder thread wins the race
        self.weather.handle_new_alert_broadcast(now)
        self.assertEqual(len(sent), 1)

    def test_alert_send_times_survive_a_restart(self):
        self._alert_setup()
        now = datetime.now(self.core.local_tz)
        self.weather.handle_new_alert_broadcast(now)
        state = json.load(open(self.weather.settings.DISPATCHER_STATE_FILE))
        self.assertIn("Wind Advisory until noon", state["alert_sent_at"])

    # --- 4. admin notice ----------------------------------------------------------------
    def _notice_setup(self):
        notices = []
        self._patch(self.health, "notify_admins", lambda code, text, **kw: notices.append((code, text)) or True)
        self.health._monitor_state.update(gave_up_baseline=None, gave_up_window_start=0.0)
        return notices

    def _queue_with_age(self, dest, text, minutes):
        first = (datetime.now(self.core.local_tz) - timedelta(minutes=minutes)).isoformat()
        self.msg._queue_failed_dm(dest, text, {"first_queued": first})

    def test_lost_confirmations_alone_do_not_alert_admins(self):
        notices = self._notice_setup()
        for i in range(6):  # what happened at 10:34-10:38: six "not delivered" reports
            self.core.record_delivery_result("failed")
            self._queue_with_age("!a", f"msg {i}", 5)
        self.health._check_delivery()
        self.assertEqual(notices, [])

    def test_messages_unconfirmed_for_30_minutes_alert_admins(self):
        notices = self._notice_setup()
        for i in range(3):
            self._queue_with_age("!a" if i else "!b", f"msg {i}", 40)
        self.core.send_queue.put({"text": "busy"})
        self.health._check_delivery()
        self.assertEqual(notices, [])  # channel busy: wait for a quiet moment
        self._drain(self.core.send_queue)
        self.health._check_delivery()
        self.assertEqual(len(notices), 1)
        code, text = notices[0]
        self.assertEqual(code, "delivery_unconfirmed")
        self.assertIn("may have arrived", text)
        self.assertIn("!a, !b", text)
        self.assertLessEqual(len(("🛠️ GB: " + text).encode()), self.msg.MESH_TEXT_MAX_BYTES)

    # --- 5. help ------------------------------------------------------------------------
    def test_help_is_one_message_on_slow_presets(self):
        self.core.lora_params = self.airtime.params_for("LONG_SLOW")
        short = self.commands._cmd_help("!a", "")["responses"]
        self.assertEqual(len(short), 1)
        self.assertIn("? more", short[0])
        self.assertIn("SOS", short[0])
        self.assertLessEqual(len((self.core.PREFIX_BOT_RESPONSE + " " + short[0]).encode()), self.commands.settings.MAX_MESH_TEXT_LEN)
        self.assertGreater(len(self.commands._cmd_help("!a", "more")["responses"]), 1)
        self.core.lora_params = self.airtime.params_for("LONG_FAST")
        self.assertGreater(len(self.commands._cmd_help("!a", "")["responses"]), 1)


# Run only this file's tests here (the inherited ones already run in test_dispatcher_review).
for _name in dir(tr.DispatcherReviewTests):
    if _name.startswith("test") and _name not in DeliveryPacingTests.__dict__:
        setattr(DeliveryPacingTests, _name, None)

if __name__ == "__main__":
    unittest.main()
