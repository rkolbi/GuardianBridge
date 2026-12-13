"""Tests for drills, responder reachability, welfare checks and the gateway status command."""
import importlib
import json
import sys
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402


class OperationsTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.health = importlib.import_module("dispatcher.health")
        self.welfare = importlib.import_module("dispatcher.welfare")
        self.health._last_notice.clear()
        self.admin_notices = []
        self._patch(self.health, "send_meshtastic_message", lambda text, **kw: self.admin_notices.append((text, kw)))
        self._patch(self.health, "broadcast_to_subscribers", lambda *a, **kw: None)
        self.welfare_sent = []
        self._patch(self.welfare, "send_meshtastic_message", lambda text, **kw: self.welfare_sent.append((text, kw)))
        self.settings = self.dispatcher.settings
        self.settings.ADMIN_ALERT_EMAILS = []

    def _heard(self, node_id, ago_seconds):
        with self.core.node_last_heard_cache_lock:
            self.core.node_last_heard_cache[node_id] = time.time() - ago_seconds

    def _to(self, node_id):
        return [t for t, kw in self.sent if kw.get("destinationId") == node_id]

    # --- drills ---------------------------------------------------------------
    def test_admin_drill_is_marked_test_and_never_broadcast_to_everyone(self):
        self._set_subscribers({
            "!adm": {"name": "Ada", "tags": ["ADMIN"]},
            "!sos": {"name": "Sam", "tags": ["SOS"]},
            "!pub": {"name": "Pat", "alerts": True},
        })
        self.sos.handle_sos_alert("!adm", "SOS", "test")
        self.assertTrue(self.sent)
        self.assertTrue(all(t.startswith("[TEST]") for t, _ in self.sent), self.sent)
        self.assertEqual(self.wide, [])
        entry = self.gb_db.load_active_sos_logs()[0]
        self.assertTrue(entry["drill"])
        self.assertEqual(entry["message_payload"], self.sos.DRILL_PAYLOAD)
        self.assertEqual(entry["alerted"], ["!sos"])
        self.assertNotIn("sos", self.gb_db.get_node_status("!adm") or {})  # no SOS marker on the map
        # Escalation after the ACK timeout goes only to responders/admins, marked TEST.
        self.sent.clear()
        old = (datetime.now(self.core.local_tz) - timedelta(minutes=10)).isoformat()
        entry["timestamp"] = old
        self.gb_db.update_sos_log(entry["id"], entry)
        self.sos.handle_active_sos_tasks(datetime.now(self.core.local_tz))
        self.assertEqual(self.wide, [])
        wide_like = [t for t, kw in self.sent if "WIDE ALERT" in t]
        self.assertTrue(wide_like and all(t.startswith("[TEST]") for t in wide_like))
        self.assertNotIn("!pub", {kw["destinationId"] for _, kw in self.sent})

    def test_drill_summary_reports_who_answered(self):
        self._set_subscribers({
            "!adm": {"name": "Ada", "tags": ["ADMIN"]},
            "!s1": {"name": "Sam", "tags": ["SOS"]},
            "!s2": {"name": "Max", "tags": ["SOS"]},
        })
        self.sos.handle_sos_alert("!adm", "SOS", "DRILL")
        self.sos.handle_sos_ack("!s1", "!adm")
        self.sent.clear()
        self.sos.handle_sos_clear("!adm")
        result = [t for t in self._to("!adm") if "Drill result" in t]
        self.assertEqual(len(result), 1)
        self.assertIn("1/2 responder(s) answered", result[0])
        self.assertIn("Sam 0:0", result[0])
        self.assertIn("no answer: Max", result[0])
        self.assertTrue(all(t.startswith("[TEST]") for t, _ in self.sent))

    def test_drill_ends_automatically(self):
        self._set_subscribers({"!adm": {"name": "Ada", "tags": ["ADMIN"]}, "!s1": {"name": "Sam", "tags": ["SOS"]}})
        self.sos.handle_sos_alert("!adm", "SOS", "test")
        entry = self.gb_db.load_active_sos_logs()[0]
        entry["timestamp"] = (datetime.now(self.core.local_tz) - timedelta(minutes=31)).isoformat()
        self.gb_db.update_sos_log(entry["id"], entry)
        self.sos.handle_active_sos_tasks(datetime.now(self.core.local_tz))
        self.assertEqual(self.gb_db.load_active_sos_logs(), [])
        self.assertTrue(any("drill time limit" in t for t in self._to("!adm")))

    def test_non_admin_sos_test_only_checks_link(self):
        self._set_subscribers({"!usr": {"name": "Ann"}, "!s1": {"name": "Sam", "tags": ["SOS"]}})
        self.sos.handle_sos_alert("!usr", "SOS", "Test")
        self.assertEqual(self.gb_db.load_active_sos_logs(), [])
        self.assertEqual({kw["destinationId"] for _, kw in self.sent}, {"!usr"})
        self.assertIn("gateway heard you", self.sent[0][0])
        self.assertIn("Nobody was alerted", self.sent[0][0])

    def test_real_sos_with_words_after_test_is_real(self):
        self._set_subscribers({"!usr": {"name": "Ann"}, "!s1": {"name": "Sam", "tags": ["SOS"]}})
        self.sos.handle_sos_alert("!usr", "SOS", "test results say heart attack")
        entry = self.gb_db.load_active_sos_logs()[0]
        self.assertFalse(entry.get("drill"))
        self.assertFalse(any(t.startswith("[TEST]") for t, _ in self.sent))

    # --- reachability -----------------------------------------------------------
    def test_unreachable_responders_escalate_immediately(self):
        self.settings.SOS_RESPONDER_STALE_HOURS = 6
        self._set_subscribers({
            "!usr": {"name": "Ann"},
            "!med": {"name": "Max", "tags": ["SOSM"]},
            "!sos": {"name": "Sam", "tags": ["SOS"]},
        })
        self._heard("!med", 10 * 3600)  # medic silent for 10 h
        self._heard("!sos", 10 * 3600)
        self.sos.handle_sos_alert("!usr", "SOSM", "fall")
        # Widened to all responders, and escalated network-wide now.
        self.assertEqual(self._recipients("SOSM from Ann"), {"!med", "!sos"})
        self.assertEqual(len(self.wide), 2)
        entry = self.gb_db.load_active_sos_logs()[0]
        self.assertTrue(entry["escalated_no_ack"])
        self.assertIn("None heard recently", self._to("!usr")[-1])

    def test_widened_when_typed_responders_silent_but_others_reachable(self):
        self.settings.SOS_RESPONDER_STALE_HOURS = 6
        self._set_subscribers({
            "!usr": {"name": "Ann"},
            "!med": {"name": "Max", "tags": ["SOSM"]},
            "!sos": {"name": "Sam", "tags": ["SOS"]},
        })
        self._heard("!med", 10 * 3600)
        self._heard("!sos", 60)
        self.sos.handle_sos_alert("!usr", "SOSM", "fall")
        self.assertEqual(self._recipients("SOSM from Ann"), {"!med", "!sos"})
        self.assertEqual(self.wide, [])  # someone reachable: normal ACK timeout applies

    def test_reachable_responder_normal_flow(self):
        self.settings.SOS_RESPONDER_STALE_HOURS = 6
        self._set_subscribers({"!usr": {"name": "Ann"}, "!sos": {"name": "Sam", "tags": ["SOS"]}})
        self._heard("!sos", 300)
        self.sos.handle_sos_alert("!usr", "SOS", "help")
        self.assertEqual(self.wide, [])
        self.assertEqual(self._recipients("SOS from Ann"), {"!sos"})

    def test_responder_coverage_and_admin_warning(self):
        self.settings.SOS_RESPONDER_STALE_HOURS = 6
        self._set_subscribers({"!sos": {"name": "Sam", "tags": ["SOS"]}, "!adm": {"name": "Ada", "tags": ["ADMIN"]}})
        self._heard("!sos", 9 * 3600)
        self._heard("!adm", 9 * 3600)
        cov = self.sos.responder_coverage()
        self.assertEqual(cov["SOS"], {"responders": 1, "reachable": 0})
        self.assertEqual(cov["SOSM"], {"responders": 0, "reachable": 0})
        self.health._check_responders()
        self.assertTrue(any("No SOS responder or admin heard" in t for t, _ in self.admin_notices))

    # --- welfare -------------------------------------------------------------------
    def test_welfare_check_flow(self):
        self._set_subscribers({
            "!adm": {"name": "Ada", "tags": ["ADMIN"]},
            "!a": {"name": "Ann"},
            "!b": {"name": "Bob"},
            "!c": {"name": "Cy"},
            "!blk": {"name": "Blocked", "blocked": True},
        })
        reply = self.welfare.cmd_welfare("!adm", "start")
        self.assertIn("sent to 3 subscriber(s)", reply)
        self.assertEqual({kw["destinationId"] for _, kw in self.welfare_sent}, {"!a", "!b", "!c"})
        self.assertTrue(all(not kw["priority"] for _, kw in self.welfare_sent))  # SOS goes first
        # OK reply goes through the normal check-in command path.
        handler, args = self.commands.get_command_handler("ok")
        handler("!a", *args)
        # HELP raises an SOS.
        self.assertTrue(self.welfare.intercept_help("!b", "HELP"))
        sos_entries = self.gb_db.load_active_sos_logs()
        self.assertEqual([e["node_id"] for e in sos_entries], ["!b"])
        self.assertEqual(sos_entries[0]["message_payload"], "Welfare check: needs help")
        status = self.welfare.cmd_welfare("!adm", "status")
        self.assertIn("1 OK", status)
        self.assertIn("1 HELP (Bob)", status)
        self.assertIn("1 no answer (Cy)", status)
        # A later OK from Bob does not hide that he asked for help (it is his SOS check-in instead).
        check = self.gb_db.get_open_welfare_check()
        self.assertFalse(self.gb_db.set_welfare_response(check["id"], "!b", "ok"))
        closed = self.welfare.cmd_welfare("!adm", "end")
        self.assertIn("Closed.", closed)
        self.assertIsNone(self.gb_db.get_open_welfare_check())
        # Outside a check, HELP is the normal help menu again.
        self.assertFalse(self.welfare.intercept_help("!c", "help"))

    def test_welfare_admin_only_and_sos_marks_help(self):
        self._set_subscribers({"!adm": {"name": "Ada", "tags": ["ADMIN"]}, "!a": {"name": "Ann"}, "!s": {"name": "Sam", "tags": ["SOS"]}})
        self.assertIn("admin", self.welfare.cmd_welfare("!a", "start"))
        self.welfare.cmd_welfare("!adm", "start")
        self.sos.handle_sos_alert("!a", "SOSM", "broken leg")
        check = self.gb_db.get_open_welfare_check()
        self.assertEqual(self.gb_db.get_welfare_response(check["id"], "!a")["status"], "help")

    def test_welfare_reminder_once_and_auto_close(self):
        self._set_subscribers({"!adm": {"name": "Ada", "tags": ["ADMIN"]}, "!a": {"name": "Ann"}, "!b": {"name": "Bob"}})
        check_id, _ = self.welfare.start_welfare_check("!adm")
        self.welfare.handle_welfare_ok("!a")
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE welfare_checks SET started_at = ? WHERE id = ?", (int(time.time()) - 31 * 60, check_id))
        self.welfare_sent.clear()
        self.welfare.run_welfare_tasks()
        self.welfare.run_welfare_tasks()
        self.assertEqual([kw["destinationId"] for t, kw in self.welfare_sent if "Reminder" in t], ["!b"])
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE welfare_checks SET started_at = ? WHERE id = ?", (int(time.time()) - 25 * 3600, check_id))
        self.welfare.run_welfare_tasks()
        self.assertIsNone(self.gb_db.get_open_welfare_check())
        self.assertTrue(any("Welfare check #" in t for t, _ in self.admin_notices))

    def test_ok_during_own_sos_is_still_sos_checkin(self):
        self._set_subscribers({"!adm": {"name": "Ada", "tags": ["ADMIN"]}, "!a": {"name": "Ann"}, "!s": {"name": "Sam", "tags": ["SOS"]}})
        self.welfare.start_welfare_check("!adm")
        self.sos.handle_sos_alert("!a", "SOS", "trapped")
        self.sent.clear()
        handler, args = self.commands.get_command_handler("Y")
        handler("!a", *args)
        self.assertTrue(any("Check-in received" in t for t in self._to("!a")))

    # --- gateway status command -----------------------------------------------
    def test_gateway_status_command(self):
        replies = []
        self._patch(self.commands, "send_meshtastic_message", lambda text, **kw: replies.append(text))
        self.commands.handle_meshtastic_command("!a", "gateway")
        joined = " ".join(replies)
        self.assertIn("Gateway: radio PROBLEM", joined)  # no radio in tests
        self.assertIn("internet up", joined)
        self.assertIn("Active SOS: 0", joined)
        self.assertTrue(all(len(r.encode()) <= 200 for r in replies))

    def test_status_snapshot_includes_coverage_and_welfare(self):
        self._set_subscribers({"!adm": {"name": "Ada", "tags": ["ADMIN"]}, "!a": {"name": "Ann"}})
        self.welfare.start_welfare_check("!adm")
        snap = self.health.status_snapshot()
        self.assertTrue(snap["welfare_open"])
        self.assertIn("SOS", snap["responder_coverage"])


for _name in [n for n in dir(tr.DispatcherReviewTests) if n.startswith("test_")]:
    if _name not in OperationsTests.__dict__:
        setattr(OperationsTests, _name, None)


if __name__ == "__main__":
    unittest.main()


class LastHeardTests(tr.DispatcherReviewTests):
    def test_last_heard_never_goes_backwards_after_restart(self):
        class Iface:
            nodes = {"!adm": {"lastHeard": 1000.0, "role": 0}}

        self.core.iface = Iface()
        recent = time.time() - 60
        self.gb_db.upsert_node_status("!adm", {"lastHeard": recent})
        with self.core.node_last_heard_cache_lock:
            self.core.node_last_heard_cache.clear()  # like a fresh restart
        self.core.update_node_statuses()
        self.assertAlmostEqual(self.gb_db.get_node_status("!adm")["lastHeard"], recent, places=3)
        self.core.iface = None

    def test_delivery_confirmation_counts_as_heard(self):
        self.core.delivery_events.put(("delivered", "!resp", "hi", True, "NONE"))
        self.msg.process_delivery_events()
        self.assertIsNotNone(self.core.node_last_heard("!resp"))
        self.core.delivery_events.put(("failed", "!gone", "hi", False, "MAX_RETRANSMIT"))
        self.msg.process_delivery_events()
        self.assertIsNone(self.core.node_last_heard("!gone"))


for _name in [n for n in dir(tr.DispatcherReviewTests) if n.startswith("test_")]:
    if _name not in LastHeardTests.__dict__:
        setattr(LastHeardTests, _name, None)
