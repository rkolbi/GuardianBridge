"""Tests for drills, responder reachability, welfare checks and the gateway status command."""
import importlib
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

    def test_routine_admin_notices_are_logged_as_info(self):
        with self.assertLogs(level="INFO") as logs:
            self.health.notify_admins("daily_summary", "Daily OK.", email=False)
            self.health.notify_admins("radio_ok", "Radio is working again.", email=False)
            self.health.notify_admins("disk_low", "Disk low.", email=False)
            self.health.notify_admins("internet_down", "Internet DOWN.", email=False)
        levels = {line.split(":", 2)[2].split("]")[0].split("[")[1]: line.split(":")[0] for line in logs.output
                  if "Admin notice [" in line}
        self.assertEqual(levels, {"daily_summary": "INFO", "radio_ok": "INFO", "disk_low": "WARNING", "internet_down": "WARNING"})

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

    def test_real_sos_replaces_drill_and_stale_clear_fails(self):
        self._set_subscribers({"!adm": {"tags": ["ADMIN"]}, "!s": {"tags": ["SOS"]}})
        self.sos.handle_sos_alert("!adm", "SOS", "test")
        old = self.gb_db.load_active_sos_logs()[0]["id"]
        self.sos.handle_sos_ack("!s", "!adm")
        self.sent.clear()
        self.sos.handle_sos_alert("!adm", "SOS", "real emergency")
        live, = self.gb_db.load_active_sos_logs()
        self.assertNotEqual(live["id"], old)
        self.assertFalse(live.get("drill"))
        self.assertEqual(live["acknowledged_by"], [])
        self.assertTrue(any("real emergency" in t for t, _ in self.sent))
        self.assertFalse(any("[TEST]" in t for t, _ in self.sent))
        self.assertFalse(self.gb_db.mesh_message_current(f"sos:{old}", "!s"))
        self.assertFalse(self.sos.handle_sos_clear("!adm", True, incident_id=old))
        job = {"command": "admin_clear_sos", "node_id": "!adm"}
        for data in (job, dict(job, incident_id=old)):
            with self.assertRaises(self.commands.CommandPayloadError):
                self.commands._execute_command_payload(data, "test")
        self.assertEqual(self.gb_db.count_active_sos_logs(), 1)
        self.commands._execute_command_payload(dict(job, incident_id=live["id"]), "test")
        self.assertEqual(self.gb_db.count_active_sos_logs(), 0)

    def test_numbered_replies_never_follow_list_order(self):
        self._set_subscribers({"!a": {}, "!b": {}, "!s": {"tags": ["SOS"]}})
        for node in ("!a", "!b"):
            self.sos.handle_sos_alert(node, "SOS", "help")
        first, second = self.gb_db.load_active_sos_logs()
        self.sos.handle_sos_action_initial("!s", "ACK")
        self.sos.handle_sos_clear("!a")
        self.core.user_interaction_state.clear()
        for command in ("ACK", "RESPONDING"):
            text = f"{command} {first['id']}"
            handler, args = self.commands.get_command_handler(text)
            handler("!s", *args)
        remaining, = self.gb_db.load_active_sos_logs()
        self.assertFalse(remaining["acknowledged_by"] or remaining["responding_list"])
        self.sos.handle_sos_action_initial("!s", f"ACK #{second['id']}")
        self.assertEqual(self.gb_db.load_active_sos_logs()[0]["acknowledged_by"], ["!s"])

    def test_ack_with_extra_words_is_a_plain_ack(self):
        self._set_subscribers({"!a": {}, "!s": {"tags": ["SOS"]}})
        self.sos.handle_sos_alert("!a", "SOS", "help")
        self.sos.handle_sos_action_initial("!s", "ACK OK")
        self.assertEqual(self.gb_db.load_active_sos_logs()[0]["acknowledged_by"], ["!s"])
        self.sos.handle_sos_action_initial("!s", "RESPONDING 5 min out")
        self.assertEqual(self.gb_db.load_active_sos_logs()[0]["responding_list"], ["!s"])

    def test_closed_check_rejects_answers_and_reminders(self):
        cid = self.gb_db.create_welfare_check("!s", "OK?", ["!a", "!b"])
        self.gb_db.set_welfare_response(cid, "!b", "ok")
        self.gb_db.close_welfare_check(cid, "!s")
        before = self.gb_db.list_welfare_responses(cid)
        for state in ("ok", "help"):
            self.assertFalse(self.gb_db.set_welfare_response(cid, "!a", state))
        self.assertFalse(self.gb_db.set_welfare_response(cid, "!b", "help"))
        self.gb_db.mark_welfare_reminded(cid, ["!a"])
        self.assertEqual(before, self.gb_db.list_welfare_responses(cid))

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
    def test_cleared_sos_cancels_retries_and_restored_jobs(self):
        self._set_subscribers({"!a": {"name": "Ann"}, "!s": {"tags": ["SOS"]}})
        self.sos.handle_sos_alert("!a", "SOS", "first incident")
        alerts = [(t, kw) for t, kw in self.sent if kw["destinationId"] == "!s"]
        self.assertTrue(alerts)
        for text, kw in alerts:
            self.msg.send_meshtastic_message(text, **kw)
        # One packet failed, the others are still journaled when the gateway stops.
        self._patch(self.msg, "_pace_after_send", mock.Mock())
        self.msg._send_one(self.core.send_priority_queue.get_nowait(), 0)
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 1)
        self._drain(self.core.send_priority_queue)
        self.sent.clear()
        self.sos.handle_sos_clear("!a")
        standdown = next((t, kw) for t, kw in self.sent if t.startswith("STAND DOWN"))
        self.msg.send_meshtastic_message(standdown[0], **standdown[1])
        self._drain(self.core.send_priority_queue)
        self.assertGreater(self.msg.restore_journaled_messages(), 1)
        self.msg.retry_queued_messages_for_node("!s")
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)
        radio = mock.Mock(spec=["sendText"])
        self.core.iface = radio
        for job in self._drain(self.core.send_priority_queue):
            self.msg._send_one(job, 0)
        radio.sendText.assert_called_once_with(text=standdown[0], destinationId="!s", wantAck=True)
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 0)
        self.sos.handle_sos_alert("!a", "SOS", "new incident")
        self.assertFalse(self.gb_db.mesh_message_current(standdown[1]["_scope"], "!s"))
        self.assertFalse(self.gb_db.mesh_message_current(alerts[0][1]["_scope"], "!s"))

    def test_an_unreadable_scope_check_still_sends_the_message(self):
        """A busy database during the check used to drop an SOS message until the next restart."""
        self.msg.send_meshtastic_message("SOS from Ann [#7]", destinationId="!s", wantAck=True, priority=True,
                                         _scope="sos:7")
        radio = mock.Mock(spec=["sendText"])
        self.core.iface = radio
        with mock.patch.object(self.gb_db, "mesh_message_current", side_effect=RuntimeError("database is locked")), \
             self.assertLogs(level="WARNING") as logs:
            for job in self._drain(self.core.send_priority_queue):
                self.msg._send_one(job, 0)
        radio.sendText.assert_called_once_with(text="SOS from Ann [#7]", destinationId="!s", wantAck=True)
        self.assertIn("sending anyway", "\n".join(logs.output))

    def test_write_transactions_nest(self):
        with self.gb_db.write_transaction():
            self.gb_db.set_safety_timer("!n", 30)
            with self.gb_db.retry_transfer():
                self.gb_db.end_safety_timer("!n")
        self.assertIsNone(self.gb_db.get_safety_timer("!n"))
        with self.assertRaises(RuntimeError):
            with self.gb_db.write_transaction():
                self.gb_db.set_safety_timer("!n", 30)
                with self.gb_db.write_transaction():
                    raise RuntimeError("boom")
        self.assertIsNone(self.gb_db.get_safety_timer("!n"))   # the whole outer transaction rolled back

    def _overdue_timer(self, node):
        st = importlib.import_module("dispatcher.safety_timer")
        self._set_subscribers({node: {"name": "Pat"}, "!s": {"name": "Sam", "is_admin": True}})
        self.gb_db.set_safety_timer(node, 5, now_ts=int(time.time()) - 60 * 60)
        return st, self.gb_db.get_safety_timer(node)["started_at"]

    def test_back_while_the_timer_raises_its_sos_wins(self):
        """Codex: BACK between the timer's claim and the SOS save left an SOS open after 'Welcome back'."""
        st, started = self._overdue_timer("!p")
        self.assertTrue(self.gb_db.mark_safety_timer("!p", "overdue_at", started, now_ts=int(time.time()) - 50 * 60))
        claim, replies = self.gb_db.claim_safety_timer_sos, []

        def claim_then_back(*a, **kw):
            won = claim(*a, **kw)
            replies.append(st.cmd_back("!p", ""))   # arrives right after the claim
            return won

        with mock.patch.object(self.gb_db, "claim_safety_timer_sos", claim_then_back):
            st.run_safety_timers(datetime.now(self.core.local_tz))
        self.assertEqual(replies, ["Welcome back. Safety timer ended."])
        self.assertFalse(self.gb_db.node_has_active_sos("!p"))
        self.assertNotIn("!p", self.core.active_sos_nodes)
        self.assertIsNone(self.gb_db.get_safety_timer("!p"))

    def test_back_just_after_the_timer_sos_was_saved_points_to_clear(self):
        st, started = self._overdue_timer("!p")
        self.sos.handle_sos_alert("!p", "SOS", "Safety timer ran out", from_safety_timer=True, timer_started=started)
        self.assertTrue(self.gb_db.node_has_active_sos("!p"))
        with self.core.active_sos_nodes_lock:
            self.core.active_sos_nodes.discard("!p")   # saved, not yet in memory
        self.assertEqual(st.cmd_back("!p", ""), "Safety timer ended, but your SOS is open. If you're safe, send CLEAR.")
        self.assertTrue(self.gb_db.node_has_active_sos("!p"))   # BACK never ends an SOS

    def test_closed_welfare_prompts_and_reminders_do_not_reach_radio(self):
        self._set_subscribers({"!a": {"name": "Ann"}})
        self._patch(self.welfare, "send_meshtastic_message", self.msg.send_meshtastic_message)
        self._patch(self.msg, "_pace_after_send", mock.Mock())
        cid, _ = self.welfare.start_welfare_check("!admin")
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE welfare_checks SET started_at = ? WHERE id = ?", (int(time.time()) - 1900, cid))
        self.welfare.run_welfare_tasks()
        self.assertEqual(self.core.send_queue.qsize(), 2)
        self.msg._send_one(self.core.send_queue.get_nowait(), 0)
        self.welfare.end_welfare_check("!admin")
        self.welfare.start_welfare_check("!admin")
        self.msg.retry_queued_messages_for_node("!a")
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)
        radio = mock.Mock(spec=["sendText"])
        self.core.iface = radio
        for job in self._drain(self.core.send_queue):
            self.msg._send_one(job, 0)
        self.assertEqual(radio.sendText.call_count, 1)
        self.assertNotIn("Reminder", radio.sendText.call_args.kwargs["text"])

    def test_clear_resolves_help_without_claiming_ok(self):
        self._set_subscribers({"!a": {"name": "Ann"}, "!b": {"name": "Bob"}})
        cid, _ = self.welfare.start_welfare_check("!admin")
        self.welfare.intercept_help("!a", "HELP")
        original = self.gb_db.get_welfare_response(cid, "!a")
        self.sos.handle_sos_clear("!a", admin_clear=True)
        response = self.gb_db.get_welfare_response(cid, "!a")
        self.assertEqual(response["status"], "resolved")
        self.assertTrue(response["resolved_at"])
        self.assertEqual(response["resolved_by"], "admin")
        self.assertEqual(response["responded_at"], original["responded_at"])
        self.assertIn("0 OK, 0 HELP, 1 resolved (Ann)", self.welfare.summarize(cid))
        self.assertIn("HELP RESOLVED", self.welfare._email_report(cid, ""))
        self.welfare.intercept_help("!a", "HELP")
        self.assertEqual(self.gb_db.get_welfare_response(cid, "!a")["status"], "help")
        self.welfare.end_welfare_check("!admin")
        self.sos.handle_sos_clear("!a")
        self.assertEqual(self.gb_db.get_welfare_response(cid, "!a")["status"], "help")

    def test_sos_menu_expires_when_incident_list_changes(self):
        self._set_subscribers({"!a": {"name": "Ann"}, "!b": {"name": "Bob"}, "!s": {"tags": ["SOS"]}})
        for node in ("!a", "!b"):
            self.sos.handle_sos_alert(node, "SOS", "help")
        self.sos.handle_sos_action_initial("!s", "ACK")
        menu = self.sent[-1][1]["_scope"]
        self.assertTrue(self.gb_db.mesh_message_current(menu, "!s"))
        self.sos.handle_sos_clear("!a")
        self.assertFalse(self.gb_db.mesh_message_current(menu, "!s"))

    def test_failed_delivery_event_survives_temporary_database_error(self):
        self.core.delivery_events.put(("failed", "!a", "urgent", {"priority": True}, "timeout"))
        with mock.patch.object(self.gb_db, "add_failed_dm", side_effect=OSError("temporary")):
            self.msg.process_delivery_events()
        self.assertEqual(self.core.delivery_events.qsize(), 1)
        self.msg.process_delivery_events()
        self.assertTrue(self.core.delivery_events.empty())
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 1)

    def test_late_ack_and_failure_cannot_change_new_incident_retry(self):
        self._set_subscribers({"!a": {"name": "Ann"}, "!s": {"tags": ["SOS"]}})
        self.sos.handle_sos_alert("!a", "SOS", "same text")
        first = self.sent[0][1]["_scope"]
        self.sos.handle_sos_clear("!a")
        self.sent.clear()
        self.sos.handle_sos_alert("!a", "SOS", "same text")
        second = self.sent[0][1]["_scope"]
        self.assertNotEqual(first, second)
        self.msg._queue_failed_dm("!s", "same text", {"scope": second})
        for result in ("delivered", "failed"):
            self.core.delivery_events.put((result, "!s", "same text", {"scope": first}, "late"))
        self.msg.process_delivery_events()
        self.assertEqual([m["scope"] for m in self.gb_db.fetch_failed_dm_queue()], [second])

    def test_retry_handoff_survives_insert_and_delete_errors(self):
        self._patch(self.msg, "_pace_after_send", mock.Mock())
        self.msg.send_meshtastic_message("urgent", destinationId="!a", wantAck=True)
        for operation in ("add_failed_dm", "delete_outgoing_mesh"):
            with mock.patch.object(self.gb_db, operation, side_effect=OSError("transient")):
                self.core.send_queue.put(None)
                self.msg.sender_thread_worker()
            self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)
            self.assertEqual(self.gb_db.count_outgoing_mesh(), 1)
            self.assertEqual(self.msg.restore_journaled_messages(), 1)
        self.msg._send_one(self.core.send_queue.get_nowait(), 0)
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 1)
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 0)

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
