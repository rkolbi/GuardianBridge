"""Crash recovery regressions from the dispatcher review."""
import time
import unittest
from unittest import mock

from .test_dispatcher_review import DispatcherReviewTests


class ReviewRecoveryTests(unittest.TestCase):
    setUp_base = DispatcherReviewTests.setUp_base
    _reset_db = DispatcherReviewTests._reset_db
    _patch = DispatcherReviewTests._patch
    _set_subscribers = DispatcherReviewTests._set_subscribers
    tearDown = DispatcherReviewTests.tearDown

    def setUp(self):
        DispatcherReviewTests.setUp(self)
        retries = getattr(self.sos._commit_wide_alert, "retries", None)
        if retries is not None:
            retries._state.clear()
    def test_wide_alert_failure_keeps_escalation_pending(self):
        entry = {"node_id": "!user", "sos_type": "SOS", "timestamp": "2026-01-01T00:00:00",
                 "active": True, "escalated_no_ack": False}
        entry["id"] = self.gb_db.insert_sos_log(entry)
        with mock.patch.object(self.sos, "_wide_alert", side_effect=RuntimeError("journal failed")):
            self.assertFalse(self.sos._commit_wide_alert(entry))
        self.assertFalse(self.gb_db.load_active_sos_logs()[0]["escalated_no_ack"])

    def test_reused_sos_row_id_does_not_delay_new_incident(self):
        entry = {"node_id": "!user", "sos_type": "SOSF", "timestamp": "2026-01-02T00:00:00",
                 "active": True, "escalated_no_ack": False}
        entry["id"] = self.gb_db.insert_sos_log(entry)
        retries = self.sos._commit_wide_alert.retries
        old_key = ("sos_wide", entry["id"])
        retries.failed(old_key)
        try:
            self.assertTrue(self.sos._commit_wide_alert(entry))
            self.assertTrue(self.wide)
            self.assertTrue(self.gb_db.load_active_sos_logs()[0]["escalated_no_ack"])
        finally:
            retries.done(old_key)

    def test_failed_wide_alert_does_not_stop_next_incident(self):
        from datetime import datetime, timedelta
        past = (datetime.now(self.core.local_tz) - timedelta(hours=2)).isoformat()
        for node in ("!one", "!two"):
            self.gb_db.insert_sos_log({"node_id": node, "sos_type": "SOS", "timestamp": past,
                                       "active": True, "alerted": [], "unreachable": [],
                                       "escalated_no_ack": False})
        with mock.patch.object(self.sos, "_wide_alert", side_effect=RuntimeError("journal failed")) as alert:
            self.sos.handle_active_sos_tasks(datetime.now(self.core.local_tz))
        self.assertGreaterEqual(alert.call_count, 2)

    def test_offline_broadcast_remains_journaled(self):
        self.msg.send_meshtastic_message("channel notice")
        queued = self.core.send_queue.get_nowait()
        with mock.patch.object(self.msg.threading, "Timer"):
            self.assertEqual(self.msg._send_one(queued, 0), 0)
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 1)
        self.assertEqual(self.msg.restore_journaled_messages(), 1)

    def test_failed_radio_broadcast_remains_journaled(self):
        self.core.iface = object()
        self.msg.send_meshtastic_message("channel notice")
        queued = self.core.send_queue.get_nowait()
        with mock.patch.object(self.msg, "_radio_send", side_effect=OSError("radio offline")):
            with mock.patch.object(self.msg.threading, "Timer"):
                self.msg._send_one(queued, 0)
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 1)

    def test_old_retryable_alert_expires(self):
        self.gb_db.journal_outgoing_mesh({"text": "old alert", "_retry_on_fail": True},
                                         True, time.time() - 13 * 3600)
        self.assertEqual(self.msg.restore_journaled_messages(), 0)
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 0)

    def test_old_sos_alert_survives_restart(self):
        self.gb_db.journal_outgoing_mesh({"text": "SOS", "_retry_on_fail": True, "_scope": "sos:9"},
                                         True, time.time() - 13 * 3600)
        self.assertEqual(self.msg.restore_journaled_messages(), 1)

    def test_failed_broadcast_is_requeued_without_restart(self):
        self.msg.send_meshtastic_message("channel notice")
        queued = self.core.send_queue.get_nowait()
        with mock.patch.object(self.msg.threading, "Timer") as timer:
            self.msg._send_one(queued, 0)
            timer.assert_called_once()
            timer.call_args.args[1]()
        self.assertEqual(self.core.send_queue.get_nowait()["text"], "channel notice")

    def test_stock_reply_when_notice_cannot_be_saved(self):
        from dispatcher import stock
        self._set_subscribers({"!owner": {}, "!holder": {}})
        item_id = stock.create_item("!owner", "offer", "water")
        with mock.patch.object(stock, "_notify", side_effect=RuntimeError("journal failed")):
            reply = stock.cmd_stock("!holder", f"RESERVE {item_id}")
        self.assertIn("could not be saved", str(reply))
        self.assertEqual(stock.get_item(item_id)["status"], "available")

    def test_remove_notice_failure_keeps_reservation(self):
        from dispatcher import stock
        self._set_subscribers({"!owner": {}, "!holder": {}})
        item_id = stock.create_item("!owner", "offer", "water")
        stock.reserve("!holder", item_id)
        with mock.patch.object(stock, "_notify", side_effect=RuntimeError("journal failed")):
            with self.assertRaises(RuntimeError):
                stock.remove("!owner", item_id)
        self.assertEqual(stock.get_item(item_id)["status"], "reserved")

    def test_expiry_failure_does_not_stop_listing_expiry(self):
        from dispatcher import stock
        self._set_subscribers({"!owner": {}, "!holder": {}})
        item_id = stock.create_item("!owner", "offer", "water")
        stock.reserve("!holder", item_id, now_ts=int(time.time()) - 48 * 3600)
        with mock.patch.object(stock, "release", side_effect=RuntimeError("journal failed")):
            with mock.patch.object(stock, "_retry_unsaved_matches") as retry:
                stock.run_stock_tasks()
        retry.assert_called_once()
        self.assertEqual(stock.get_item(item_id)["status"], "reserved")

    def test_reservation_notice_failure_rolls_back_reservation(self):
        from dispatcher import stock
        self._set_subscribers({"!owner": {"name": "Owner"}, "!holder": {"name": "Holder"}})
        item_id = stock.create_item("!owner", "offer", "water")
        with mock.patch.object(stock, "_notify", side_effect=RuntimeError("journal failed")):
            with self.assertRaises(RuntimeError):
                stock.reserve("!holder", item_id)
        self.assertEqual(stock.get_item(item_id)["status"], "available")

    def test_help_notice_failure_keeps_offer_retryable(self):
        from dispatcher import stock
        self._set_subscribers({"!owner": {}, "!helper": {}})
        item_id = stock.create_item("!owner", "need", "water")
        with mock.patch.object(stock, "_notify", side_effect=RuntimeError("journal failed")):
            with self.assertRaises(RuntimeError):
                stock.have("!helper", item_id)
        with self.gb_db._conn() as conn:
            count = conn.execute("SELECT COUNT(*) FROM stock_events WHERE stock_item_id = ? AND action = 'help_offered'",
                                 (item_id,)).fetchone()[0]
        self.assertEqual(count, 0)

    def test_release_notice_failure_keeps_reservation_active(self):
        from dispatcher import stock
        self._set_subscribers({"!owner": {}, "!holder": {}})
        item_id = stock.create_item("!owner", "offer", "water")
        stock.reserve("!holder", item_id)
        with mock.patch.object(stock, "_notify", side_effect=RuntimeError("journal failed")):
            with self.assertRaises(RuntimeError):
                stock.release("!holder", item_id)
        self.assertEqual(stock.get_item(item_id)["status"], "reserved")
