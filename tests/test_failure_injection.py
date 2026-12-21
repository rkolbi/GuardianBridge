"""Failure injection: database trouble in the middle of once-only notices and command jobs.

The real send path is used; the journal write fails for chosen recipients. A notice is recorded
as sent only together with its saved copies (one transaction); otherwise it goes out from memory
and is sent again later, as long as it takes. A command that ran is never run a second time
because recording its result failed, also across a restart.
"""
import importlib
import json
import os
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402


class FailureInjectionTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.welfare = importlib.import_module("dispatcher.welfare")
        self.stock = importlib.import_module("dispatcher.stock")
        self.st = importlib.import_module("dispatcher.safety_timer")
        self.health = importlib.import_module("dispatcher.health")
        self.weather = importlib.import_module("dispatcher.weather")
        self.health._last_notice.clear()
        self.dispatcher.settings.ADMIN_ALERT_EMAILS = []
        for module in (self.welfare, self.stock, self.st, self.health):
            self._patch(module, "send_meshtastic_message", self.msg.send_meshtastic_message)
        for module in (self.welfare, self.stock, self.st):
            for name in ("_reminders", "_notices"):
                if hasattr(module, name):
                    self._patch(module, name, self.msg.NoticeRetries())
        self._patch(self.weather, "_unsaved_alerts", self.msg.NoticeRetries())
        self.unsaved_for = set()   # destinations whose journal writes fail
        real_journal = self.gb_db.journal_outgoing_mesh

        def journal(payload, *a, **kw):
            if payload.get("destinationId") in self.unsaved_for:
                raise RuntimeError("database is locked")
            return real_journal(payload, *a, **kw)

        self._patch(self.gb_db, "journal_outgoing_mesh", journal)
        self._drain(self.core.send_queue)
        self._drain(self.core.send_priority_queue)

    def _queued(self):
        jobs = self._drain(self.core.send_priority_queue) + self._drain(self.core.send_queue)
        return [(j.get("destinationId"), j["text"], j.get("_journal_id")) for j in jobs]

    def _later(self, minutes):
        """Let the retry wait pass."""
        return time.time() + minutes * 60

    # --- the building blocks --------------------------------------------------------------
    def test_durable_sends_reports_a_failed_journal_write(self):
        with self.msg.durable_sends() as sent:
            self.msg.send_meshtastic_message("ok", destinationId="!a", wantAck=True)
        self.assertTrue(sent.ok)
        self.unsaved_for = {"!a"}
        with self.assertLogs(level="ERROR"), self.msg.durable_sends() as sent:
            self.msg.send_meshtastic_message("only in memory", destinationId="!a", wantAck=True)
        self.assertFalse(sent.ok)
        self.assertIn(("!a", "only in memory", None), self._queued())   # still sent now

    def test_send_once_saves_the_notice_and_its_mark_together(self):
        retries, marks = self.msg.NoticeRetries(), []
        send = lambda: self.msg.send_meshtastic_message("hello", destinationId="!a", wantAck=True)

        def mark_fails():
            raise RuntimeError("disk I/O error")

        with self.assertLogs(level="ERROR"):
            self.assertFalse(self.msg.send_once("k", retries, send, mark_fails))
        queued = self._queued()
        self.assertEqual([(d, t) for d, t, _ in queued], [("!a", "hello")])   # once, from memory
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 1)       # the rolled-back copy is gone
        self.assertFalse(retries.ready("k"))                         # waits before trying again
        self.assertTrue(retries.ready("k", self._later(1.1)))
        self.assertTrue(self.msg.send_once("k", retries, send, lambda: marks.append(1), self._later(1.1)))
        self.assertEqual(marks, [1])
        self.assertIsNotNone(self._queued()[0][2])                   # journaled this time

    def test_unsaved_notices_keep_being_retried_never_recorded(self):
        retries = self.msg.NoticeRetries()
        self.unsaved_for = {"!a"}
        t, marks = time.time(), []
        with self.assertLogs(level="ERROR"):
            for minutes in range(0, 120):
                self.msg.send_once("k", retries, lambda: self.msg.send_meshtastic_message("x", destinationId="!a"),
                                   lambda: marks.append(1), t + minutes * 60)
        self.assertEqual(marks, [])                                  # never recorded unsaved
        sends = len(self._queued())
        self.assertTrue(8 <= sends <= 12, sends)                     # 1, 2, 5, 10, then every 15 min

    # --- welfare reminders ---------------------------------------------------------------
    def _welfare_due(self, members):
        self._set_subscribers({"!adm": {"name": "Ada", "tags": ["ADMIN"]}, **{m: {"name": m} for m in members}})
        check_id, _ = self.welfare.start_welfare_check("!adm")
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE welfare_checks SET started_at = ? WHERE id = ?", (int(time.time()) - 31 * 60, check_id))
        self._queued()
        return check_id

    def _reminded(self):
        return sorted(d for d, t, _ in self._queued() if "Reminder" in t)

    def test_welfare_reminder_not_saved_is_sent_again_and_others_are_not_held_up(self):
        self._welfare_due(["!a", "!b", "!c"])
        self.unsaved_for = {"!b"}
        with self.assertLogs(level="ERROR"):
            self.welfare.run_welfare_tasks()
        self.assertEqual(self._reminded(), ["!a", "!b", "!c"])
        self.unsaved_for = set()
        self.welfare.run_welfare_tasks()
        self.assertEqual(self._reminded(), [])                       # !b waits before the retry
        later = self._later(1.1)
        with mock.patch.object(self.msg.time, "time", lambda: later):
            self.welfare.run_welfare_tasks()
        self.assertEqual(self._reminded(), ["!b"])                   # only the unsaved one
        self.welfare.run_welfare_tasks()
        self.assertEqual(self._reminded(), [])

    def test_a_failure_for_one_member_does_not_skip_the_others(self):
        self._welfare_due(["!a", "!b", "!c"])
        real = self.welfare._send

        def breaks_for_b(text, node_id, check_id):
            if node_id == "!b":
                raise RuntimeError("radio queue error")
            real(text, node_id, check_id)

        self._patch(self.welfare, "_send", breaks_for_b)
        with self.assertLogs(level="ERROR"):
            self.welfare.run_welfare_tasks()
        self.assertEqual(self._reminded(), ["!a", "!c"])
        self._patch(self.welfare, "_send", real)
        later = self._later(1.1)
        with mock.patch.object(self.msg.time, "time", lambda: later):
            self.welfare.run_welfare_tasks()
        self.assertEqual(self._reminded(), ["!b"])

    # --- stock -----------------------------------------------------------------------------
    def _stock(self):
        s = self.dispatcher.settings
        s.STOCK_ENABLED, s.STOCK_RESERVE_HOURS, s.STOCK_OFFER_HOURS, s.STOCK_BORROW_DAYS = True, 4, 24, 7
        self._set_subscribers({"!ann": {"name": "Ann"}, "!bob": {"name": "Bob"}})

    def _at(self, seconds):
        return datetime.fromtimestamp(time.time() + seconds, self.core.local_tz)

    def _to(self, node, word):
        return [t for d, t, _ in self._queued() if d == node and word in t]

    def test_stock_reservation_reminder_not_saved_is_sent_again(self):
        self._stock()
        item = self.stock.create_item("!ann", "offer", "propane tank", "share", "", "", int(time.time()) + 86400)
        self.assertTrue(self.stock.reserve("!bob", item)[0])
        self._queued()
        self.unsaved_for = {"!bob"}
        with self.assertLogs(level="ERROR"):
            self.stock.run_stock_tasks(self._at(3 * 3600 + 40 * 60))
        self.assertEqual(len(self._to("!bob", "Reminder: your hold on")), 1)
        self.unsaved_for = set()
        self.stock.run_stock_tasks(self._at(3 * 3600 + 42 * 60))
        self.stock.run_stock_tasks(self._at(3 * 3600 + 43 * 60))
        self.assertEqual(len(self._to("!bob", "Reminder: your hold on")), 1)   # retried once, then done

    def test_stock_overdue_notice_not_saved_is_sent_again(self):
        self._stock()
        item = self.stock.create_item("!ann", "offer", "ladder", "borrow", "", "", int(time.time()) + 86400)
        self.stock.reserve("!bob", item)
        self.stock.claim("!bob", item)
        self._queued()
        self.unsaved_for = {"!ann"}
        with self.assertLogs(level="ERROR"):
            self.stock.run_stock_tasks(self._at(8 * 86400))
        self.assertIsNone(self.stock.get_item(item)["overdue_notified_at"])
        self.assertEqual(len(self._to("!ann", "is overdue")), 1)   # sent from memory meanwhile
        self.unsaved_for = set()
        self.stock.run_stock_tasks(self._at(8 * 86400 + 120))
        self.assertIsNotNone(self.stock.get_item(item)["overdue_notified_at"])
        self.assertEqual(len(self._to("!ann", "is overdue")), 1)

    def test_listing_expiry_and_its_notice_are_saved_together(self):
        self._stock()
        item = self.stock.create_item("!ann", "offer", "tarp", "share", "", "", int(time.time()) + 3600)
        self._queued()
        self.unsaved_for = {"!ann"}
        with self.assertLogs(level="ERROR"):
            self.stock.run_stock_tasks(self._at(2 * 3600))
        self.assertEqual(self.stock.get_item(item)["status"], "available")   # rolled back: not lost
        self.assertEqual(self._to("!ann", "expired"), [])
        self.unsaved_for = set()
        self.stock.run_stock_tasks(self._at(2 * 3600 + 60))
        self.assertEqual(self.stock.get_item(item)["status"], "expired")
        notices = [(t, j) for d, t, j in self._queued() if d == "!ann"]
        self.assertEqual(len(notices), 1)
        self.assertIsNotNone(notices[0][1])                          # journaled with the status change

    def test_an_operator_action_is_undone_when_its_notice_cannot_be_saved(self):
        self._stock()
        item = self.stock.create_item("!ann", "offer", "generator", "share", "", "", int(time.time()) + 86400)
        self._queued()
        self.unsaved_for = {"!ann"}
        with self.assertRaises(RuntimeError):     # inside a command job the failure stops it
            with self.msg.command_progress():
                self.stock.admin_action("remove", item, "ops")
        self.assertEqual(self.stock.get_item(item)["status"], "available")   # not removed yet
        self.assertEqual(self._queued(), [])
        self.unsaved_for = set()
        with self.msg.command_progress():           # the retry
            ok, message = self.stock.admin_action("remove", item, "ops")
        self.assertTrue(ok, message)
        self.assertEqual(self.stock.get_item(item)["status"], "removed")
        self.assertEqual(len(self._to("!ann", "removed by an operator")), 1)

    def test_a_match_notice_not_saved_is_sent_again_and_marked_only_when_saved(self):
        self._stock()
        need = self.stock.create_item("!bob", "need", "propane tank", "", "", "", int(time.time()) + 86400)
        self._queued()
        self.unsaved_for = {"!bob"}
        with self.assertLogs(level="ERROR"):
            self.stock.publish_offer("!ann", {"description": "propane tank"})
        self.assertEqual(len(self._to("!bob", "Offer for your request")), 1)   # out from memory
        self.assertFalse(self.stock._match_notified(need, self._offer_id()))
        self.unsaved_for = set()
        self._patch(self.stock, "_notices", self.msg.NoticeRetries())          # even after a restart
        self.stock.run_stock_tasks(self._at(60))
        self.assertEqual(len(self._to("!bob", "Offer for your request")), 1)
        self.assertTrue(self.stock._match_notified(need, self._offer_id()))
        self.stock.run_stock_tasks(self._at(120))
        self.assertEqual(self._to("!bob", "Offer for your request"), [])      # once

    def _offer_id(self):
        with self.gb_db._conn() as conn:
            return conn.execute("SELECT id FROM stock_items WHERE kind = 'offer' ORDER BY id DESC").fetchone()[0]

    def test_need_posted_after_an_offer_is_told_once_by_the_sweep(self):
        """A new need no longer gets a list in its reply; the minute sweep sends each match as a saved notice."""
        self._stock()
        self.stock.create_item("!ann", "offer", "chainsaw", "share", "", "", int(time.time()) + 86400)
        self.stock.create_item("!bob", "need", "chainsaw", "", "", "", int(time.time()) + 86400)
        self._queued()
        self.stock.run_stock_tasks(self._at(60))
        self.assertEqual(len(self._to("!bob", "Offer for your request")), 1)
        self.stock.run_stock_tasks(self._at(120))
        self.assertEqual(self._to("!bob", "Offer for your request"), [])      # once only

    # --- safety timer ----------------------------------------------------------------------
    def _timer(self, node, t0):
        self._set_subscribers({node: {"name": "Pat"}, "!adm": {"name": "Ada", "tags": ["ADMIN"]}})
        self._patch(self.st.settings, "SAFETY_TIMER_REMIND_MINS", 0)
        self._patch(self.st.settings, "SAFETY_TIMER_SOS_AFTER_MINS", 15)
        self.now = t0
        self._patch(self.st.time, "time", lambda: self.now)
        self.sos_raised = []
        self._patch(self.sos, "handle_sos_alert",
                    lambda n, *a, **kw: (self.sos_raised.append(n), self.core.active_sos_nodes.add(n)))
        self.st.cmd_timer(node, "30")

    def _run(self, t0, minute):
        self.now = t0 + minute * 60
        self.st.run_safety_timers(datetime.fromtimestamp(self.now, timezone.utc))

    def test_timer_notice_never_recorded_unsaved_and_the_sos_is_not_delayed(self):
        node, t0 = "!p", 1_800_000_000
        self._timer(node, t0)
        self.unsaved_for = {node}
        with self.assertLogs(level="ERROR"):
            for minute in range(30, 46):
                self._run(t0, minute)
        self.assertIsNone(self.gb_db.get_safety_timer(node) and self.gb_db.get_safety_timer(node)["overdue_at"])
        told = [t for d, t, _ in self._queued() if d == node and "ran out" in t]
        self.assertGreaterEqual(len(told), 4)                        # 30, 31, 33, 38 min: retried
        self.assertEqual(self.sos_raised, [node])                    # still at 45 min, on time

    def test_timer_notice_saved_on_retry_keeps_the_first_time(self):
        node, t0 = "!p", 1_800_000_000
        self._timer(node, t0)
        self.unsaved_for = {node}
        with self.assertLogs(level="ERROR"):
            self._run(t0, 30)
        self.unsaved_for = set()
        self._run(t0, 32)
        self.assertEqual(self.gb_db.get_safety_timer(node)["overdue_at"], t0 + 30 * 60)

    def test_an_admin_email_that_cannot_be_queued_counts_as_unsaved(self):
        node, t0 = "!p", 1_800_000_000
        self._timer(node, t0)
        self.dispatcher.settings.ADMIN_ALERT_EMAILS = ["ops@example.com"]
        self._patch(self.health, "admin_email_recipients", lambda: ["ops@example.com"])
        self._patch(self.health, "queue_email_task", mock.Mock(side_effect=RuntimeError("database is locked")))
        with self.assertLogs(level="ERROR"):
            self._run(t0, 30)
        self.assertIsNone(self.gb_db.get_safety_timer(node)["overdue_at"])   # sent again later

    # --- weather alerts --------------------------------------------------------------------
    def test_a_new_alert_not_saved_is_sent_again_not_recorded(self):
        self._set_subscribers({"!a": {"name": "Ann", "alerts": True}})
        alert = {"headline": "Flood Warning for Demo County", "event": "Flood Warning", "source": self.weather.NWS_SOURCE}
        self._patch(self.weather, "load_active_alerts", lambda now, readable: (readable.add(self.weather.NWS_SOURCE) or [alert], True))
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning",
                    lambda message, key, **kw: self.msg.send_meshtastic_message(message, destinationId="!a", priority=True))
        self.core.broadcasted_alert_headlines.clear()
        self.unsaved_for = {"!a"}
        with self.assertLogs(level="ERROR"):
            self.weather.handle_new_alert_broadcast()
        self.assertNotIn(alert["headline"], self.core.broadcasted_alert_headlines)
        self.assertEqual(len([t for d, t, _ in self._queued() if "Flood" in t]), 1)
        self.unsaved_for = set()
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(self._queued(), [])                         # waiting before the retry
        later = self._later(1.1)
        with mock.patch.object(self.msg.time, "time", lambda: later):
            self.weather.handle_new_alert_broadcast(datetime.fromtimestamp(later, self.core.local_tz))
        self.assertEqual(len([t for d, t, _ in self._queued() if "Flood" in t]), 1)
        self.assertIn(alert["headline"], self.core.broadcasted_alert_headlines)

    def _two_sources(self):
        """The same Flood Warning from NWS and from the radio; members !a (NWS copy first)."""
        self._set_subscribers({"!a": {"name": "Ann", "alerts": True}})
        issued = "2026-12-19T14:05:00-05:00"
        nws = {"headline": "Flood Warning for Demo County until 6 PM", "event": "Flood Warning",
               "source": self.weather.NWS_SOURCE, "locations": ["036061"], "issued": issued}
        radio = {"headline": "Flood Warning for Demo County (NOAA Weather Radio)", "event": "Flood Warning",
                 "source": self.weather.RADIO_SOURCE, "locations": ["036061"], "issued": issued}
        sources = {self.weather.NWS_SOURCE, self.weather.RADIO_SOURCE}
        self._patch(self.weather, "load_active_alerts", lambda now, readable: (readable.update(sources) or [nws, radio], True))
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning",
                    lambda message, key, **kw: self.msg.send_meshtastic_message(message, destinationId="!a", priority=True))
        self.core.broadcasted_alert_headlines.clear()
        self.core.alert_sent_source.clear()
        self._patch(self.core, "alert_duplicate_of", {})
        return nws, radio

    def test_matching_reports_never_both_end_up_unsent(self):
        nws, radio = self._two_sources()
        self.unsaved_for = {"!a"}
        with self.assertLogs(level="ERROR"):
            self.weather.handle_new_alert_broadcast()
        self.assertEqual(len([t for d, t, _ in self._queued() if "Flood" in t]), 1)   # out from memory
        self.assertNotIn(nws["headline"], self.core.broadcasted_alert_headlines)
        self.assertNotIn(radio["headline"], self.core.broadcasted_alert_headlines)  # not recorded either
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(self._queued(), [])          # the radio copy is held back while NWS waits
        # A restart now: memory is gone, and neither was recorded, so the warning goes out again.
        self._patch(self.weather, "_unsaved_alerts", self.msg.NoticeRetries())
        self.unsaved_for = set()
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len([t for d, t, _ in self._queued() if "Flood" in t]), 1)
        self.assertIn(nws["headline"], self.core.broadcasted_alert_headlines)
        self.assertIn(radio["headline"], self.core.broadcasted_alert_headlines)   # now recorded as a duplicate

    def test_three_matching_reports_never_vouch_for_each_other(self):
        nws, radio = self._two_sources()
        fema = dict(radio, headline="Flood Warning for Demo County (FEMA)", source="FEMA")
        sources = {self.weather.NWS_SOURCE, self.weather.RADIO_SOURCE, "FEMA"}
        self._patch(self.weather, "load_active_alerts",
                    lambda now, readable: (readable.update(sources) or [nws, radio, fema], True))
        self.unsaved_for = {"!a"}
        with self.assertLogs(level="ERROR"):
            self.weather.handle_new_alert_broadcast()
        self.assertEqual(self.core.broadcasted_alert_headlines & {nws["headline"], radio["headline"], fema["headline"]}, set())
        self._queued()
        self._patch(self.weather, "_unsaved_alerts", self.msg.NoticeRetries())   # restart
        self.unsaved_for = set()
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len([t for d, t, j in self._queued() if "Flood" in t and j]), 1)   # one saved copy
        self.assertTrue({nws["headline"], radio["headline"], fema["headline"]} <= self.core.broadcasted_alert_headlines)

    def test_reports_90_seconds_apart_do_not_chain(self):
        """A (14:05:00) is sent; B (14:06:30) matches A and is held back; C (14:08:00) matches B
        but not A (3 minutes apart): C is a different warning and must go out."""
        self._set_subscribers({"!a": {"name": "Ann", "alerts": True}})
        self._patch(self.core, "alert_duplicate_of", {})
        self.core.broadcasted_alert_headlines.clear()
        self.core.alert_sent_source.clear()
        base = {"event": "Flood Warning", "locations": ["036061"]}
        a = dict(base, headline="Flood Warning A", source=self.weather.NWS_SOURCE, issued="2026-12-19T14:05:00-05:00")
        b = dict(base, headline="Flood Warning B", source=self.weather.RADIO_SOURCE, issued="2026-12-19T14:06:30-05:00")
        c = dict(base, headline="Flood Warning C", source=self.weather.NWS_SOURCE, issued="2026-12-19T14:08:00-05:00")
        self.assertTrue(self.weather._same_warning(b, a) and self.weather._same_warning(c, b))
        self.assertFalse(self.weather._same_warning(c, a))
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning",
                    lambda message, key, **kw: self.msg.send_meshtastic_message(message, destinationId="!a", priority=True))
        active = []
        sources = {self.weather.NWS_SOURCE, self.weather.RADIO_SOURCE}
        self._patch(self.weather, "load_active_alerts", lambda now, readable: (readable.update(sources) or list(active), True))
        sent = []
        for alert in (a, b, c):                       # one per check, as they arrive
            active.append(alert)
            self.weather.handle_new_alert_broadcast()
            sent += [t for d, t, _ in self._queued() if "Flood" in t]
        self.assertEqual(len(sent), 2)
        self.assertTrue(sent[0].endswith("Flood Warning A") and sent[1].endswith("Flood Warning C"), sent)
        self.assertEqual(self.core.alert_duplicate_of, {"Flood Warning B": "Flood Warning A"})
        state = json.load(open(self.dispatcher.settings.DISPATCHER_STATE_FILE))
        self.assertEqual(state["alert_duplicate_of"], {"Flood Warning B": "Flood Warning A"})   # kept over restarts

    def test_owed_ended_notices_go_out_even_when_no_alert_source_can_be_read(self):
        self._set_subscribers({"!a": {"name": "Ann", "alerts": True}})
        self._patch(self.weather, "_unsaved_ended", self.msg.NoticeRetries())
        self.core.dispatcher_state["alert_ended_pending"] = [["!a", "✅ Ended: Wind Advisory is no longer in effect."]]
        self._patch(self.weather, "load_active_alerts", lambda now, readable: (None, False))
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len([t for d, t, j in self._queued() if "Ended" in t and j]), 1)
        self.assertEqual(self.core.dispatcher_state["alert_ended_pending"], [])

    def test_alert_ended_notice_is_kept_until_saved(self):
        self._set_subscribers({"!a": {"name": "Ann", "alerts": True}})
        self._patch(self.weather, "_unsaved_ended", self.msg.NoticeRetries())
        self._patch(self.weather, "load_active_alerts",
                    lambda now, readable: (readable.add(self.weather.NWS_SOURCE) or [], True))
        self.core.broadcasted_alert_headlines.clear()
        self.core.broadcasted_alert_headlines.add("Wind Advisory until 6 PM")
        self.core.alert_sent_source["Wind Advisory until 6 PM"] = self.weather.NWS_SOURCE
        self.core.alert_suppressed["Wind Advisory until 6 PM"] = {"event": "Wind Advisory", "nodes": {"!a"}}
        self.unsaved_for = {"!a"}
        with self.assertLogs(level="ERROR"):
            self.weather.handle_new_alert_broadcast()
        self.assertEqual(len([t for d, t, _ in self._queued() if "Ended" in t]), 1)   # out from memory
        self.assertEqual(len(self.core.dispatcher_state["alert_ended_pending"]), 1)   # still owed
        state = json.load(open(self.dispatcher.settings.DISPATCHER_STATE_FILE))
        self.assertEqual(len(state["alert_ended_pending"]), 1)                       # survives a restart
        self.assertNotIn("Wind Advisory until 6 PM", state.get("alert_suppressed", {}))
        self.unsaved_for = set()
        self._patch(self.weather, "_unsaved_ended", self.msg.NoticeRetries())          # restart
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len([t for d, t, _ in self._queued() if "Ended" in t]), 1)
        self.assertEqual(self.core.dispatcher_state["alert_ended_pending"], [])


class CommandJobRecordTests(tr.DispatcherReviewTests):
    def _job(self):
        runs = []
        self._patch(self.commands, "_execute_command_payload",
                    lambda payload, source: (runs.append(payload) or ("processed", {"ok": True})))
        self._patch(self.commands, "_executed_unrecorded", {})
        self._patch(self.commands, "_executed_loaded", False)
        self.gb_db.enqueue_command_job({"command": "broadcast", "text": "hello"}, source_file="test:twice")
        with mock.patch.object(self.gb_db, "upsert_command_receipt", side_effect=RuntimeError("database is locked")), \
             self.assertLogs(level="ERROR"):
            self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(len(runs), 1)
        with self.gb_db._conn() as conn:   # the lease runs out: the job is claimed again
            conn.execute("UPDATE command_jobs SET lease_until = 1")
        return runs

    def _status(self):
        with self.gb_db._conn() as conn:
            return [r[0] for r in conn.execute("SELECT status FROM command_jobs")]

    def test_a_job_whose_result_cannot_be_recorded_is_never_run_twice(self):
        runs = self._job()
        self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(len(runs), 1)                               # recorded, not run again
        self.assertEqual(self._status(), ["succeeded"])
        self.assertFalse(os.path.exists(self.commands._executed_path()))   # nothing left to remember

    def test_nor_after_a_restart(self):
        runs = self._job()
        self.assertTrue(os.path.exists(self.commands._executed_path()))
        self._patch(self.commands, "_executed_unrecorded", {})       # a restart: memory is gone
        self._patch(self.commands, "_executed_loaded", False)
        with self.assertLogs(level="WARNING"):
            self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(len(runs), 1)
        self.assertEqual(self._status(), ["succeeded"])

    def test_a_job_interrupted_by_a_stop_is_reported_not_run_again(self):
        runs = []
        self._patch(self.commands, "_execute_command_payload",
                    lambda payload, source: (runs.append(payload) or ("processed", {"ok": True})))
        self._patch(self.commands, "_executed_unrecorded", {})
        self._patch(self.commands, "_executed_loaded", True)
        job_id = self.gb_db.enqueue_command_job({"command": "broadcast", "text": "hello"}, source_file="test:crash")
        job_id = job_id if isinstance(job_id, int) else self.gb_db.claim_next_command_job(lease_seconds=5)["id"]
        # The dispatcher noted the job as started, then stopped before recording anything.
        self.commands._executed_unrecorded[int(job_id)] = (self.commands.STARTED, {"job_id": int(job_id)})
        self.commands._save_executed()
        self._patch(self.commands, "_executed_unrecorded", {})        # restart
        self._patch(self.commands, "_executed_loaded", False)
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE command_jobs SET status = 'running', lease_until = 1")
        with self.assertLogs(level="WARNING"):
            self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(runs, [])                                    # not run again
        with self.gb_db._conn() as conn:
            row = conn.execute("SELECT status, details_json FROM command_receipts").fetchone()
        self.assertEqual(row[0], "dead-letter")                        # the operator sees it in MAP
        self.assertEqual(self.gb_db.count_command_dead_letters(), 1)
        with self.gb_db._conn() as conn:
            reason = conn.execute("SELECT reason FROM command_dead_letters").fetchone()[0]
        self.assertIn("interrupted", reason)
        self.assertFalse(os.path.exists(self.commands._executed_path()))

    def test_a_job_is_not_run_when_its_start_note_cannot_be_written(self):
        runs = []
        self._patch(self.commands, "_execute_command_payload",
                    lambda payload, source: (runs.append(payload) or ("processed", {"ok": True})))
        self._patch(self.commands, "_executed_unrecorded", {})
        self._patch(self.commands, "_executed_loaded", True)
        self.gb_db.enqueue_command_job({"command": "broadcast", "text": "hello"}, source_file="test:nofile")
        with mock.patch.object(self.commands, "_save_executed", side_effect=OSError("No space left on device")), \
             self.assertLogs(level="WARNING"):
            self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(runs, [])
        with self.gb_db._conn() as conn:
            self.assertEqual(conn.execute("SELECT status FROM command_jobs").fetchone()[0], "queued")   # retried later
            conn.execute("UPDATE command_jobs SET available_at = 0")
        self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(len(runs), 1)

    def _relay_failing_at(self, fail_for, max_attempts=5):
        # The real sender (an older test leaves a stub in commands.send_meshtastic_message).
        self._patch(self.commands, "send_meshtastic_message", self.msg.send_meshtastic_message)
        self._patch(self.commands, "command_progress", self.msg.command_progress)
        real = self.msg._enqueue_one

        def enqueue(text, kwargs):
            if kwargs.get("destinationId") in fail_for:
                raise RuntimeError("radio queue error")
            return real(text, kwargs)
        self._patch(self.msg, "_enqueue_one", enqueue)
        self._patch(self.commands, "_executed_unrecorded", {})
        self._patch(self.commands, "_executed_loaded", True)
        self.gb_db.enqueue_command_job({"command": "relay", "recipients": ["!r1", "!r2", "!r3"], "text": "water at noon"},
                                       source_file="test:relay", max_attempts=max_attempts)
        self._queued_jobs()
        with self.assertLogs(level="WARNING"):
            self.commands.process_command_jobs(max_jobs=5)
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE command_jobs SET available_at = 0")

    def _queued_jobs(self):
        jobs = self._drain(self.core.send_priority_queue) + self._drain(self.core.send_queue)
        return [j.get("destinationId") for j in jobs]

    def test_a_relay_that_failed_partway_resumes_with_the_rest(self):
        fail_for = {"!r2"}
        self._relay_failing_at(fail_for)
        self.assertEqual(self._queued_jobs(), ["!r1"])
        fail_for.clear()
        self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(sorted(self._queued_jobs()), ["!r2", "!r3"])   # !r1 not sent twice
        with self.gb_db._conn() as conn:
            self.assertEqual(conn.execute("SELECT status FROM command_jobs").fetchone()[0], "succeeded")
        self.assertFalse(os.path.exists(self.commands._executed_path()))

    def test_partial_progress_survives_a_restart(self):
        fail_for = {"!r2"}
        self._relay_failing_at(fail_for)
        self._queued_jobs()
        self._patch(self.commands, "_executed_unrecorded", {})          # restart
        self._patch(self.commands, "_executed_loaded", False)
        fail_for.clear()
        with self.assertLogs(level="WARNING"):
            self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(sorted(self._queued_jobs()), ["!r2", "!r3"])

    def test_partial_progress_that_cannot_be_saved_is_not_retried(self):
        self._patch(self.commands, "_save_executed", self._save_fails_after_first())
        self._relay_failing_at({"!r2"})
        with self.gb_db._conn() as conn:
            self.assertEqual(conn.execute("SELECT status FROM command_jobs").fetchone()[0], "failed")
            reason = conn.execute("SELECT reason FROM command_dead_letters").fetchone()[0]
        self.assertIn("not retried", reason)

    def _journal_fails_for(self, check):
        real_journal = self.gb_db.journal_outgoing_mesh

        def journal(payload, *a, **kw):
            if check(payload):
                raise RuntimeError("database is locked")
            return real_journal(payload, *a, **kw)
        self._patch(self.gb_db, "journal_outgoing_mesh", journal)

    def _job_status(self):
        with self.gb_db._conn() as conn:
            return conn.execute("SELECT status FROM command_jobs").fetchone()[0]

    def test_a_command_is_not_done_while_a_message_is_only_in_memory(self):
        unsaved = {"!r2"}
        self._journal_fails_for(lambda p: p.get("destinationId") in unsaved)
        self._relay_failing_at(set())
        self.assertEqual(self._queued_jobs(), ["!r1"])        # !r2 not queued from memory
        self.assertEqual(self._job_status(), "queued")          # not "processed": retried
        self._patch(self.commands, "_executed_unrecorded", {})  # even after a restart
        self._patch(self.commands, "_executed_loaded", False)
        unsaved.clear()
        with self.assertLogs(level="WARNING"):
            self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(sorted(self._queued_jobs()), ["!r2", "!r3"])   # !r1 once, the rest saved
        self.assertEqual(self._job_status(), "succeeded")

    def test_a_long_message_resumes_from_the_packet_that_failed(self):
        long_text = "Water distribution moves to the north lot. " * 12
        parts = self.msg.split_mesh_text(f"{self.core.PREFIX_EMAIL} {long_text}")
        self.assertGreater(len(parts), 2)
        failing = {"on": True}
        self._journal_fails_for(lambda p: failing["on"] and p.get("text", "").endswith(f"(2/{len(parts)})"))
        self._patch(self.commands, "send_meshtastic_message", self.msg.send_meshtastic_message)
        self._patch(self.commands, "command_progress", self.msg.command_progress)
        self._patch(self.commands, "_executed_unrecorded", {})
        self._patch(self.commands, "_executed_loaded", True)
        self.gb_db.enqueue_command_job({"command": "relay", "recipients": ["!r1"], "text": long_text}, source_file="test:long")
        with self.assertLogs(level="WARNING"):
            self.commands.process_command_jobs(max_jobs=5)
        first = [j["text"] for j in self._drain(self.core.send_priority_queue) + self._drain(self.core.send_queue)]
        self.assertEqual(len(first), 1)                          # part 1 only
        failing["on"] = False
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE command_jobs SET available_at = 0")
        self.commands.process_command_jobs(max_jobs=5)
        rest = [j["text"] for j in self._drain(self.core.send_priority_queue) + self._drain(self.core.send_queue)]
        self.assertEqual(len(rest), len(parts) - 1)              # parts 2..n, part 1 not repeated
        self.assertTrue(rest[0].endswith(f"(2/{len(parts)})"))
        self.assertEqual(self._job_status(), "succeeded")

    def test_an_older_whole_message_record_is_read_as_its_packets(self):
        long_text = "Water distribution moves to the north lot. " * 12
        full = f"{self.core.PREFIX_EMAIL} {long_text}"
        self.assertGreater(len(self.msg.split_mesh_text(full)), 2)
        self._patch(self.commands, "send_meshtastic_message", self.msg.send_meshtastic_message)
        self._patch(self.commands, "command_progress", self.msg.command_progress)
        self._patch(self.commands, "_executed_loaded", True)
        job_id = self.gb_db.enqueue_command_job({"command": "relay", "recipients": ["!r1", "!r2"], "text": long_text},
                                                source_file="test:old")
        job_id = job_id if isinstance(job_id, int) else 1
        # Saved by e9008f7's predecessor: the whole message to !r1.
        self._patch(self.commands, "_executed_unrecorded", {int(job_id): (self.commands.PARTIAL, {"job_id": int(job_id), "sent": [["!r1", full]]})})
        self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(set(self._queued_jobs()), {"!r2"})      # nothing to !r1 again

    def test_a_dead_letter_keeps_the_progress_and_a_requeue_sends_only_the_rest(self):
        fail_for = {"!r2"}
        self._relay_failing_at(fail_for, max_attempts=1)
        self.assertEqual(self._queued_jobs(), ["!r1"])
        with self.gb_db._conn() as conn:
            reason, details = conn.execute("SELECT reason, details_json FROM command_dead_letters").fetchone()
        details = json.loads(details)
        self.assertEqual(details["already_sent"], [["!r1", details["already_sent"][0][1]]])
        self.assertIn("only the rest", reason)
        self.assertFalse(os.path.exists(self.commands._executed_path()))
        # What MAP/MOP "requeue" does (www/db.php gb_requeue_command_dead_letter).
        payload = dict(details["payload"], _already_sent=details["already_sent"])
        fail_for.clear()
        self.gb_db.enqueue_command_job(payload, source_file="deadletter:1", command_id="requeue:1")
        self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(sorted(self._queued_jobs()), ["!r2", "!r3"])

    def _save_fails_after_first(self):
        calls = []
        real = self.commands._save_executed

        def save():
            calls.append(1)
            if len(calls) > 1:
                raise OSError("No space left on device")
            real()
        return save

    def test_a_normal_job_leaves_no_note_behind(self):
        runs = []
        self._patch(self.commands, "_execute_command_payload",
                    lambda payload, source: (runs.append(payload) or ("processed", {"ok": True})))
        self._patch(self.commands, "_executed_unrecorded", {})
        self._patch(self.commands, "_executed_loaded", True)
        seen = []
        real_save = self.commands._save_executed
        self._patch(self.commands, "_save_executed",
                    lambda: (seen.append(dict(self.commands._executed_unrecorded)), real_save()))
        self.gb_db.enqueue_command_job({"command": "broadcast", "text": "hello"}, source_file="test:normal")
        self.commands.process_command_jobs(max_jobs=5)
        self.assertEqual(len(runs), 1)
        self.assertEqual(list(seen[0].values())[0][0], self.commands.STARTED)   # noted before it ran
        self.assertFalse(os.path.exists(self.commands._executed_path()))


# Only the tests above: the shared base's own tests already run in test_dispatcher_review.
for _cls in (FailureInjectionTests, CommandJobRecordTests):
    for _name in [n for n in dir(tr.DispatcherReviewTests) if n.startswith("test_")]:
        setattr(_cls, _name, None)


if __name__ == "__main__":
    unittest.main()
