"""Second deep dispatcher review: send errors, long messages, DM retries, node records,
stale weather and the radio thread doing no database work."""
import json
import sys
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402


class MeshInterfaceError(Exception):
    """Same name and base class as meshtastic.mesh_interface.MeshInterface.MeshInterfaceError."""


class Radio:
    """Fake radio that enforces the library's 233-byte payload limit."""

    def __init__(self, fail_with=None):
        self.sent = []
        self.fail_with = fail_with
        self.nodes = {}

    def _send(self, data):
        if self.fail_with is not None:
            raise self.fail_with
        if len(data) > 233:
            raise MeshInterfaceError("Data payload too big")
        self.sent.append(data.decode("utf-8"))

    def sendData(self, data, **kw):
        self._send(data)

    def sendText(self, text=None, **kw):
        unknown = [k for k in kw if k.startswith("_")]
        assert not unknown, f"internal keys reached the radio: {unknown}"
        self._send(text.encode("utf-8"))


class DeepReviewTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.fatal = []
        self._patch(self.core, "fatal_radio_failure", lambda reason: self.fatal.append(reason))
        self._patch(self.core, "MIN_SEND_INTERVAL_SECONDS", 0.0)
        self._patch(self.core, "log_channel_message", lambda *a, **kw: None)
        self.addCleanup(setattr, self.core, "iface", None)

    def _flush(self):
        """Send everything queued, the way the sender thread does."""
        count = 0
        for q in (self.core.send_priority_queue, self.core.send_queue):
            while not q.empty():
                job = q.get_nowait()
                if job is None:
                    continue
                job.pop("_journal_id", None)
                count = self.msg._send_one(job, count)
        return count

    # --- 1. send errors ----------------------------------------------------------------
    def test_radio_io_error_is_retried_and_counted(self):
        self.core.iface = Radio(fail_with=OSError("write failed"))
        self.msg.send_meshtastic_message("hello", destinationId="!a", wantAck=True)
        self.assertEqual(self._flush(), 1)  # counted towards the restart safeguard
        self.assertEqual([m["text"] for m in self.gb_db.fetch_failed_dm_for_node("!a")], ["hello"])

    def test_repeated_radio_errors_restart(self):
        self.core.iface = Radio(fail_with=OSError("write failed"))
        for i in range(5):
            self.msg.send_meshtastic_message("x", destinationId=f"!n{i}", wantAck=True)
        self._flush()
        self.assertEqual(len(self.fatal), 1)

    def test_library_refusal_is_not_a_radio_failure(self):
        self.core.iface = Radio(fail_with=MeshInterfaceError("Data payload too big"))
        for i in range(6):
            self.msg.send_meshtastic_message("x", destinationId=f"!n{i}", wantAck=True)
        self.assertEqual(self._flush(), 0)
        self.assertEqual(self.fatal, [])
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)  # would only fail again
        self.core.iface = Radio(fail_with=MeshInterfaceError("Node not found"))
        self.msg.send_meshtastic_message("y", destinationId="!b", wantAck=True)
        self.assertEqual(self._flush(), 0)
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 1)  # other refusals are retried later

    # --- 2. long messages ----------------------------------------------------------------
    def test_long_sos_alert_is_delivered_in_parts(self):
        radio = Radio()
        self.core.iface = radio
        text = "\U0001F6A8 [WIDE ALERT] SOSM from Alex P: " + "house fire, two people trapped upstairs \U0001F525 " * 6
        self.msg.send_meshtastic_message(text, destinationId="!a", wantAck=True, priority=True)
        self._flush()
        self.assertGreater(len(radio.sent), 1)
        self.assertEqual(self.fatal, [])
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)
        total = len(radio.sent)
        for i, part in enumerate(radio.sent, 1):
            self.assertLessEqual(len(part.encode("utf-8")), self.msg.MESH_TEXT_MAX_BYTES)
            self.assertTrue(part.endswith(f"({i}/{total})"), part)
        rebuilt = " ".join(p.rsplit(" (", 1)[0] for p in radio.sent)
        self.assertEqual(rebuilt.split(), text.split())  # nothing lost, emoji intact

    def test_split_keeps_short_text_and_breaks_long_words(self):
        self.assertEqual(self.msg.split_mesh_text("short"), ["short"])
        parts = self.msg.split_mesh_text("\U0001F525" * 120)  # 480 bytes, no spaces
        self.assertTrue(all(len(p.encode()) <= 200 for p in parts))
        self.assertEqual("".join(p.rsplit(" (", 1)[0] for p in parts), "\U0001F525" * 120)

    def test_long_message_logged_once_in_full(self):
        logged = []
        self._patch(self.core, "log_channel_message", lambda sender, text, is_dm=False: logged.append(text))
        self.core.iface = Radio()
        text = "word " * 100
        self.msg.send_meshtastic_message(text, destinationId="!a", wantAck=True)
        self._flush()
        self.assertEqual(logged, [text])

    # --- 3. failed DM retries --------------------------------------------------------------
    def test_retry_keeps_first_time_priority_and_gives_up(self):
        first = (datetime.now(self.core.local_tz) - timedelta(hours=1)).isoformat()
        self.msg._queue_failed_dm("!a", "SOS from Ann", {"priority": True, "first_queued": first, "attempts": 0})
        self.core.iface = Radio(fail_with=MeshInterfaceError("Node not found"))
        for attempt in range(1, self.msg.FAILED_DM_MAX_ATTEMPTS + 1):
            self.msg.retry_queued_messages_for_node("!a")
            self.assertFalse(self.core.send_priority_queue.empty(), "SOS retry must use the priority queue")
            self._flush()
            queued = self.gb_db.fetch_failed_dm_for_node("!a")
            if attempt < self.msg.FAILED_DM_MAX_ATTEMPTS:
                self.assertEqual(len(queued), 1)
                self.assertEqual(queued[0]["attempts"], attempt)
                self.assertEqual(queued[0]["timestamp"], first)  # expiry counts from the first failure
        self.assertEqual(self.gb_db.fetch_failed_dm_for_node("!a"), [])  # gave up

    def test_nak_after_retry_keeps_attempts(self):
        self.msg._queue_failed_dm("!a", "hi", {"attempts": 2})
        self.msg.retry_queued_messages_for_node("!a")
        job = self.core.send_queue.get_nowait()
        self.assertEqual(job["_attempts"], 3)
        meta = {"priority": False, "first_queued": job["_first_queued"], "attempts": job["_attempts"]}
        self.msg._make_delivery_callback("!a", "hi", meta)({"from": 9, "decoded": {"routing": {"errorReason": "MAX_RETRANSMIT"}}})
        self.msg.process_delivery_events()
        self.assertEqual([m["attempts"] for m in self.gb_db.fetch_failed_dm_for_node("!a")], [3])

    def test_old_queued_dms_for_silent_nodes_are_pruned(self):
        self.msg._queue_failed_dm("!gone", "old", None)
        self.msg._queue_failed_dm("!recent", "new", None)
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE failed_dm_queue SET created_at = ? WHERE data_json LIKE '%!gone%'", (int(time.time()) - 13 * 3600,))
        self.msg.load_pending_dm_nodes()
        self.assertEqual(self.msg.prune_failed_dms(), 1)
        self.assertEqual(self.core.pending_dm_nodes, {"!recent"})

    # --- 4. node records -------------------------------------------------------------------
    def test_node_records_survive_when_radio_forgets_nodes(self):
        now = time.time()
        self.gb_db.upsert_node_status("!recent", {"lastHeard": now - 3600, "latitude": 40.7, "longitude": -92.1})
        self.gb_db.upsert_node_status("!sos", {"lastHeard": now - 90 * 86400, "sos": "SOS"})
        self.gb_db.upsert_node_status("!tag", {"lastHeard": None, "active_tag_channel": "CERT"})
        self.gb_db.upsert_node_status("!ancient", {"lastHeard": now - 90 * 86400})
        self.gb_db.upsert_node_status("!unknown", {"lastHeard": None})
        self.core.iface = Radio()  # a replaced radio: knows no nodes
        self.core.update_node_statuses()
        kept = set(self.gb_db.load_node_statuses_dict())
        self.assertEqual(kept, {"!recent", "!sos", "!tag"})
        self.assertEqual(self.gb_db.get_node_status("!recent")["latitude"], 40.7)
        self.assertTrue(self.core.node_is_reachable("!recent"))

    def test_gateway_counts_as_heard_while_its_radio_is_connected(self):
        # The radio never hears itself: its own record froze at the first time it was stored,
        # and MAP showed the gateway as last heard months ago.
        now = time.time()
        gw = "!gw000001"
        self._patch(self.core, "gateway_node_id", gw)
        self.gb_db.upsert_node_status(gw, {"lastHeard": now - 200 * 86400})
        radio = Radio()
        radio.nodes = {gw: {"num": 1, "user": {"id": gw}, "role": 0}}
        self.core.iface = radio
        self.core.update_node_statuses()
        heard = self.gb_db.get_node_status(gw)["lastHeard"]
        self.assertAlmostEqual(heard, time.time(), delta=5)
        self.core.update_node_statuses()  # within 5 minutes: the stored row is left alone
        self.assertEqual(self.gb_db.get_node_status(gw)["lastHeard"], heard)

    def test_node_role_and_position_read_where_the_radio_library_puts_them(self):
        # meshtastic 2.7 keeps the role under node["user"] and the position under
        # node["position"]; reading them at the top level showed every node as CLIENT, no map pin.
        gw = "!gw000001"
        self._patch(self.core, "gateway_node_id", gw)
        radio = Radio()
        radio.nodes = {
            "!router": {"user": {"id": "!router", "role": "ROUTER"}, "position": {"latitude": 41.5, "longitude": -93.6},
                        "lastHeard": time.time()},
            "!client": {"user": {"id": "!client"}, "lastHeard": time.time()},  # default role: no role key
            "!nofix": {"user": {"id": "!nofix", "role": "CLIENT_MUTE"}, "position": {"latitude": 0, "longitude": 0},
                       "lastHeard": time.time()},
            gw: {"user": {"id": gw, "role": "CLIENT"}, "position": {"latitude": 41.6, "longitude": -93.7}},
        }
        self.core.iface = radio
        self.gb_db.upsert_node_status("!nofix", {"lastHeard": time.time(), "latitude": 41.0, "longitude": -93.0})
        self.core.update_node_statuses()
        router = self.gb_db.get_node_status("!router")
        self.assertEqual((router["role"], router["latitude"], router["longitude"]), ("ROUTER", 41.5, -93.6))
        self.assertEqual(self.gb_db.get_node_status("!client")["role"], "CLIENT")
        nofix = self.gb_db.get_node_status("!nofix")
        self.assertEqual((nofix["role"], nofix["latitude"]), ("CLIENT_MUTE", 41.0))  # 0,0 is no fix: keep the last one
        self.assertEqual(self.gb_db.get_node_status(gw)["latitude"], 41.6)

    # --- 5. stale weather -------------------------------------------------------------------
    def test_old_weather_reading_is_labelled(self):
        now = datetime(2026, 12, 11, 12, 0, tzinfo=self.core.local_tz)
        fresh = {"temperature_f": 45, "humidity": 53, "observation_time": (now - timedelta(minutes=70)).isoformat()}
        self.assertTrue(self.weather.current_weather_line(fresh, now).endswith("Currently: 45°F, 53%RH"))
        old = dict(fresh, observation_time=(now - timedelta(hours=5)).isoformat())
        line = self.weather.current_weather_line(old, now)
        self.assertIn("Last reading: 45°F, 53%RH (as of 7:00 AM)", line)
        older = dict(fresh, observation_time=(now - timedelta(days=2)).isoformat())
        self.assertIn("(as of Dec 9 12:00 PM)", self.weather.current_weather_line(older, now))
        self.assertIsNone(self.weather.current_weather_line({"temperature_f": "N/A", "humidity": "N/A"}, now))

    def test_weather_broadcast_uses_label(self):
        observed = (datetime.now(self.core.local_tz) - timedelta(hours=6)).isoformat()
        with open(self.dispatcher.settings.WEATHER_CURRENT_FILE, "w") as f:
            json.dump({"temperature_f": 40, "humidity": 60, "observation_time": observed}, f)
        sent = []
        self._patch(self.weather, "broadcast_to_subscribers", lambda msg, key, **kw: sent.append(msg))
        self.weather.handle_periodic_weather_broadcasts(datetime.now(self.core.local_tz), initial_broadcast=True)
        self.assertEqual(len(sent), 1)
        self.assertIn("Last reading: 40°F", sent[0])

    # --- 7. radio thread does no database work ----------------------------------------------
    def test_radio_thread_never_touches_the_database(self):
        def no_db(*a, **kw):
            raise AssertionError("database used on the radio thread")

        db_names = ("get_node_status", "append_chat_log", "fetch_failed_dm_for_node", "load_active_sos_logs")
        originals = {name: getattr(self.gb_db, name) for name in db_names}
        for name in db_names:
            self._patch(self.gb_db, name, no_db)
        from dispatcher import stock
        self._patch(stock, "in_stock_mode", no_db)
        self.core.pending_dm_nodes.add("!u")
        self.core.active_sos_nodes.add("!u")
        packets = [
            {"fromId": "!u", "toId": "!gate0000", "decoded": {"portnum": "TEXT_MESSAGE_APP", "text": "SOS fire"}},
            {"fromId": "!u", "toId": "!gate0000", "decoded": {"portnum": "TEXT_MESSAGE_APP", "text": "status"}},
            {"fromId": "!u", "toId": "^all", "decoded": {"portnum": "TEXT_MESSAGE_APP", "text": "hi all"}},
            {"fromId": "!u", "decoded": {"portnum": "POSITION_APP", "position": {"latitude": 1.0, "longitude": 2.0}}},
        ]
        for packet in packets:
            self.msg.on_meshtastic_message(packet, None)
        # SOS was queued for the command worker immediately; the rest waits for the inbound worker.
        self.assertEqual([item[1] for item in self._drain(self.core.command_queue)], ["SOS fire"])
        kinds = [item[0] for item in list(self.core.inbound_queue.queue)]
        self.assertEqual(kinds, ["retry", "log", "route", "log", "log", "position"])
        for name, fn in originals.items():
            setattr(self.gb_db, name, fn)
        self._patch(stock, "in_stock_mode", lambda sender: None)
        self._patch(self.sos, "handle_sos_position_update", lambda *a: None)
        self.msg.drain_inbound()
        self.assertEqual([item[1] for item in self._drain(self.core.command_queue)], ["status"])

    def test_inbound_worker_is_watched(self):
        import inspect

        src = inspect.getsource(self.core.main)
        self.assertIn('"inbound": inbound_thread', src)
        self.assertIn("inbound_queue.put(None)", src)


# Run only this file's tests here (the inherited ones already run in test_dispatcher_review).
for _name in dir(tr.DispatcherReviewTests):
    if _name.startswith("test") and _name not in DeepReviewTests.__dict__:
        setattr(DeepReviewTests, _name, None)

if __name__ == "__main__":
    unittest.main()
