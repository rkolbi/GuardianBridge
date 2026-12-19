"""Tests for the persistent send queue, watchdog heartbeats, deaf-radio detection and the join kit."""
import importlib
import json
import os
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402


class SelfHealingTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.health = importlib.import_module("dispatcher.health")
        self.health._last_notice.clear()
        self.health._rx_state.update(probe_ts=None, probed=[], alerted=False)
        self.admin = []
        self._patch(self.health, "send_meshtastic_message", lambda text, **kw: self.admin.append(text))
        self.settings = self.dispatcher.settings
        self.settings.ADMIN_ALERT_EMAILS = []
        self.core.last_radio_rx_ts = None
        self.core._heartbeats.clear()
        self.core._heartbeat_limits.clear()

    def _queued(self):
        items = self._drain(self.core.send_priority_queue) + self._drain(self.core.send_queue)
        return [i for i in items if i is not None]

    # --- persistent send queue -----------------------------------------------------
    def test_queued_messages_survive_restart_in_order(self):
        self.msg.send_meshtastic_message("routine", destinationId="!a", wantAck=True)
        self.msg.send_meshtastic_message("ALERT", destinationId="!b", wantAck=True, priority=True)
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 2)
        self._drain(self.core.send_queue)  # the process "dies": memory queues are gone
        self._drain(self.core.send_priority_queue)
        self.assertEqual(self.msg.restore_journaled_messages(), 2)
        prio = self._drain(self.core.send_priority_queue)
        normal = self._drain(self.core.send_queue)
        self.assertEqual([p["text"] for p in prio], ["ALERT"])
        self.assertEqual([p["text"] for p in normal], ["routine"])
        self.assertEqual(prio[0]["destinationId"], "!b")

    def test_sent_message_leaves_journal(self):
        sent = []

        class Iface:
            def sendText(self, text, **kw):
                sent.append(text)

        self.core.iface = Iface()
        self.msg.send_meshtastic_message("hello", destinationId="!a")
        job = self.core.send_queue.get_nowait()
        jid = job.pop("_journal_id")
        try:
            self.msg._send_one(job, 0)
        finally:
            self.msg._forget_journaled(jid)
        self.core.iface = None
        self.assertEqual(sent, ["hello"])
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 0)

    def test_stale_messages_dropped_on_restore(self):
        now = time.time()
        self.gb_db.journal_outgoing_mesh({"text": "old weather", "_retry_on_fail": False}, False, now - 2 * 3600)
        self.gb_db.journal_outgoing_mesh({"text": "old alert", "_retry_on_fail": True}, True, now - 2 * 3600)
        self.gb_db.journal_outgoing_mesh({"text": "ancient alert", "_retry_on_fail": True}, True, now - 13 * 3600)
        self.assertEqual(self.msg.restore_journaled_messages(), 1)
        self.assertEqual([q["text"] for q in self._queued()], ["old alert"])
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 1)  # the restored one stays until sent

    def test_journal_failure_never_blocks_sending(self):
        with mock.patch.object(self.gb_db, "journal_outgoing_mesh", side_effect=RuntimeError("disk full")):
            self.msg.send_meshtastic_message("SOS from Ann", destinationId="!r", priority=True)
        self.assertEqual([q["text"] for q in self._queued()], ["SOS from Ann"])

    # --- watchdog -------------------------------------------------------------------
    def test_stale_worker_detection(self):
        self.core.beat("sender")
        self.core.beat("task:slow", stale_after=7200)
        self.assertEqual(self.core.stale_workers(), [])
        later = time.monotonic() + 700
        self.assertEqual(self.core.stale_workers(later), ["sender"])
        self.assertEqual(self.core.stale_workers(time.monotonic() + 8000), ["sender", "task:slow"])

    def test_wall_clock_jump_does_not_look_like_a_hang(self):
        # A computer without a clock battery boots offline, then a time server moves the clock
        # hours ahead: the workers are fine and must not be reported hung (no restart).
        self.core.beat("sender")
        self.core.beat("task:radio", stale_after=600)
        self.core.note_radio_rx()
        real = time.time
        with mock.patch.object(time, "time", lambda: real() + 6 * 3600):
            self.assertEqual(self.core.stale_workers(), [])
            self.assertLess(self.health.radio_silence_seconds(), 60)

    def test_sd_notify_reaches_systemd_socket(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "notify")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            server.bind(path)
            server.settimeout(2)
            try:
                with mock.patch.dict(os.environ, {"NOTIFY_SOCKET": path}):
                    self.assertTrue(self.core.sd_notify("WATCHDOG=1"))
                self.assertEqual(server.recv(64), b"WATCHDOG=1")
            finally:
                server.close()
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(self.core.sd_notify("WATCHDOG=1"))

    def test_periodic_task_records_heartbeat(self):
        calls = []

        def task(now):
            calls.append(now)
            raise SystemExit  # stop the loop after one run

        with self.assertRaises(SystemExit):
            self.core.run_periodic_task(task, 60, "unit")
        self.assertIn("task:unit", self.core._heartbeats)
        self.assertEqual(self.core._heartbeat_limits["task:unit"], 600)

    # --- deaf radio -------------------------------------------------------------------
    def test_silent_radio_probes_then_alerts_then_recovers(self):
        self.settings.RADIO_SILENT_PROBE_HOURS = 2
        self.core.iface = object()
        self._set_subscribers({"!adm": {"name": "Ada", "tags": ["ADMIN"]}, "!a": {"name": "Ann"}, "!b": {"name": "Bob"}})
        start = self.core.process_start_ts
        self.health._check_radio_rx(start + 3600)
        self.assertEqual(self._queued(), [])  # not silent long enough
        self.health._check_radio_rx(start + 2 * 3600 + 5)
        probes = self._queued()
        self.assertEqual(len(probes), 2)
        self.assertTrue(all(p.get("_probe") and p.get("suppress_log") for p in probes))
        self.health._check_radio_rx(start + 2 * 3600 + 300)
        self.assertEqual(self.admin, [])  # still waiting for answers
        self.health._check_radio_rx(start + 2 * 3600 + 700)
        self.assertTrue(any("heard nothing" in t for t in self.admin))
        count = len(self.admin)
        self.health._check_radio_rx(start + 2 * 3600 + 800)
        self.assertEqual(len(self.admin), count)  # alerted once
        self.core.note_radio_rx(start + 2 * 3600 + 900)
        self.health._check_radio_rx(start + 2 * 3600 + 960)
        self.assertTrue(any("hearing the mesh again" in t for t in self.admin))
        self.core.iface = None

    def test_gateway_own_packets_do_not_count_as_heard(self):
        self.core.gateway_node_id = "!gate0000"
        self.msg.note_node_heard("!gate0000")
        self.assertIsNone(self.core.last_radio_rx_ts)
        self.msg.note_node_heard("!a")
        self.assertIsNotNone(self.core.last_radio_rx_ts)

    def test_delivery_and_implicit_ack_prove_receiver(self):
        self.core.delivery_events.put(("implicit", "!a", "x", False, "NONE"))
        self.msg.process_delivery_events()
        self.assertIsNotNone(self.core.last_radio_rx_ts)

    def test_probe_uses_private_port(self):
        calls = []

        class Iface:
            def sendData(self, data, **kw):
                calls.append((data, kw))

        import types

        portnums_pb2 = types.ModuleType("meshtastic.protobuf.portnums_pb2")
        portnums_pb2.PortNum = types.SimpleNamespace(PRIVATE_APP=256, TEXT_MESSAGE_APP=1)
        patcher = mock.patch.object(sys.modules["meshtastic.protobuf"], "portnums_pb2", portnums_pb2, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.core.iface = Iface()
        self.msg._radio_send({"text": "GB rx check", "destinationId": "!a", "wantAck": True, "_probe": True}, False)
        self.core.iface = None

        self.assertEqual(calls[0][1]["portNum"], 256)  # PRIVATE_APP: never shown as a message
        self.assertTrue(calls[0][1]["wantAck"])

    # --- join kit and subscribe -----------------------------------------------------
    def test_join_kit_primary_channel_only_and_private(self):
        urls = []

        class Node:
            localConfig = mock.Mock()
            channels = []

            def getURL(self, includeAll=True):
                urls.append(includeAll)
                return "https://meshtastic.org/e/#primaryonly"

        class Iface:
            localNode = Node()

            def getLongName(self):
                return "GB Gateway"

            def getShortName(self):
                return "GB"

        self.core.iface = Iface()
        self.core.gateway_node_id = "!f00d0001"
        self.settings.JOIN_KIT_FILE = os.path.join(self.settings.DATA_DIR, "join_kit.json")
        self.settings.JOIN_QR_FILE = os.path.join(self.settings.DATA_DIR, "join_qr.svg")
        path = self.core.export_join_kit()
        self.core.iface = None
        self.assertEqual(urls, [False])
        kit = json.load(open(path))
        self.assertEqual(kit["channel_url"], "https://meshtastic.org/e/#primaryonly")
        self.assertEqual(kit["gateway_node_id"], "!f00d0001")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
        if importlib.util.find_spec("pyqrcode"):
            svg = open(self.settings.JOIN_QR_FILE).read()
            self.assertIn("<svg", svg)
            self.assertEqual(os.stat(self.settings.JOIN_QR_FILE).st_mode & 0o777, 0o640)

    def test_subscribe_confirms(self):
        reply = self.commands._cmd_subscribe("!new", "")
        self.assertIn("Subscribed (alerts, weather, forecasts)", reply)
        self.assertIn("name/Your Name", reply)


for _name in [n for n in dir(tr.DispatcherReviewTests) if n.startswith("test_")]:
    if _name not in SelfHealingTests.__dict__:
        setattr(SelfHealingTests, _name, None)


if __name__ == "__main__":
    unittest.main()
