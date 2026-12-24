"""Regression tests for SOS routing, welfare escalation and email priority."""
import importlib
import sys
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr
email_queue = welfare = None   # imported in setUp, after the test stubs are in place


class BatchATests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        global email_queue, welfare
        email_queue = importlib.import_module("dispatcher.email_queue")
        welfare = importlib.import_module("dispatcher.welfare")
        for obj, name in ((self.sos, "_memory_sos"), (self.sos, "_pending_sos_updates"),
                          (self.sos, "_saved_active_sos"), (welfare, "_pending_help")):
            state = getattr(obj, name, None)
            if state is not None:
                state.clear()
                self.addCleanup(state.clear)
        self._set_subscribers({
            "!sender": {"name": "Sender", "sos_notify": "!friend, family@example.com"},
            "!medic": {"name": "Medic", "tags": ["SOSM"]},
            "!admin": {"name": "Admin", "tags": ["ADMIN"]},
            "!friend": {"name": "Friend"},
            "!other": {"name": "Other"},
        })

    def incident(self):
        with mock.patch.object(self.core, "node_is_reachable", return_value=True):
            self.sos.handle_sos_alert("!sender", "SOSM", "help")
        return self.gb_db.load_active_sos_logs()[0]

    def timeout(self):
        entry = self.gb_db.load_active_sos_logs()[0]
        now = datetime.now(self.core.local_tz)
        entry["timestamp"] = (now - timedelta(minutes=10)).isoformat()
        self.gb_db.update_sos_log(entry["id"], entry)
        self.sos.handle_active_sos_tasks(now)
        return self.gb_db.load_active_sos_logs()[0]

    def test_sender_cannot_ack_or_respond(self):
        self.incident()
        self.sent.clear()
        self.sos.handle_sos_ack("!sender", "!sender")
        self.sos.handle_sos_responding("!sender", "!sender")
        entry = self.gb_db.load_active_sos_logs()[0]
        self.assertFalse(entry["acknowledged_by"])
        self.assertFalse(entry["responding_list"])
        self.assertTrue(any("can't acknowledge your own SOS" in t for t, _ in self.sent))
        self.assertTrue(self.timeout()["escalated_no_ack"])

    def test_unrelated_ack_does_not_stop_escalation(self):
        self.incident()
        self.sos.handle_sos_ack("!other", "!sender")
        self.assertTrue(self.timeout()["escalated_no_ack"])

    def test_personal_contact_ack_stops_escalation(self):
        self.incident()
        self.sos.handle_sos_ack("!friend", "!sender")
        self.assertFalse(self.timeout()["escalated_no_ack"])

    def test_admin_ack_stops_escalation(self):
        self.incident()
        self.sos.handle_sos_ack("!admin", "!sender")
        self.assertFalse(self.timeout()["escalated_no_ack"])

    def test_real_email_queue_sends_personal_contacts_when_disabled(self):
        with mock.patch.object(email_queue.settings, "SOSM_EMAIL_ENABLED", False):
            email_queue.queue_sos_email_notification("SOSM", "Alert", "Body", {"family@example.com"})
        self.assertEqual([m["recipient"] for m in self.gb_db.fetch_outgoing_emails()], ["family@example.com"])

    def test_personal_contacts_receive_updates_unresponsive_and_standdown(self):
        self.incident()
        self.sent.clear()
        self.sos.handle_sos_alert("!sender", "SOSM", "update")
        self.assertIn("!friend", self._recipients("[SOS UPDATE]"))
        entry = self.gb_db.load_active_sos_logs()[0]
        now = datetime.now(self.core.local_tz)
        entry.update(last_checkin_time=(now - timedelta(minutes=10)).isoformat(), checkin_attempts=3)
        self.gb_db.update_sos_log(entry["id"], entry)
        self.sos.handle_active_sos_tasks(now)
        self.assertIn("!friend", self._recipients("UNRESPONSIVE"))
        self.sent.clear()
        with mock.patch.object(self.sos, "queue_sos_email_notification") as queue:
            self.sos.handle_sos_clear("!sender")
        self.assertIn("!friend", self._recipients("STAND DOWN"))
        self.assertEqual(set(queue.call_args.kwargs["extra_recipients"]), {"family@example.com"})

    def test_welfare_help_with_details(self):
        welfare.start_welfare_check("!admin")
        self.assertTrue(welfare.intercept_help("!sender", "HELP roof collapsed"))
        self.assertEqual(self.gb_db.load_active_sos_logs()[0]["node_id"], "!sender")

    def test_welfare_failed_incident_creation_does_not_mark_help(self):
        check, _ = welfare.start_welfare_check("!admin")
        with mock.patch.object(self.sos, "handle_sos_alert", side_effect=RuntimeError("unavailable")):
            with self.assertRaises(RuntimeError):
                welfare.intercept_help("!sender", "HELP")
        self.assertEqual(self.gb_db.get_welfare_response(check, "!sender")["status"], "pending")
        self.assertTrue(welfare.intercept_help("!sender", "HELP"))
        self.assertEqual(self.gb_db.get_welfare_response(check, "!sender")["status"], "help")

    def test_welfare_sos_sent_when_database_write_fails(self):
        check, _ = welfare.start_welfare_check("!admin")
        self.sent.clear()
        with mock.patch.object(self.gb_db, "insert_sos_log", side_effect=OSError("disk full")):
            self.assertTrue(welfare.intercept_help("!sender", "HELP need rescue"))
        self.assertIn("!medic", self._recipients("SOS"))
        self.assertEqual(self.gb_db.get_welfare_response(check, "!sender")["status"], "help")

    def test_unsaved_sos_is_recovered_and_can_be_cleared(self):
        with mock.patch.object(self.gb_db, "insert_sos_log", side_effect=OSError("disk full")):
            self.sos.handle_sos_alert("!sender", "SOSM", "help")
            self.assertEqual(len(self.sos._active_sos_entries_for("!sender")), 1)
        self.sos._flush_memory_sos()
        self.assertEqual(len(self.gb_db.load_active_sos_logs()), 1)
        self.sos.handle_sos_clear("!sender")
        self.assertFalse(self.gb_db.load_active_sos_logs())

    def test_welfare_help_during_read_and_write_outage_retries_status(self):
        check, _ = welfare.start_welfare_check("!admin")
        with mock.patch.object(self.gb_db, "get_open_welfare_check", side_effect=OSError("offline")), \
             mock.patch.object(self.gb_db, "insert_sos_log", side_effect=OSError("offline")), \
             mock.patch.object(self.gb_db, "set_welfare_response", side_effect=OSError("offline")):
            self.assertTrue(welfare.intercept_help("!sender", "HELP trapped"))
        self.sos._flush_memory_sos()
        welfare.run_welfare_tasks()
        self.assertEqual(self.gb_db.get_welfare_response(check, "!sender")["status"], "help")

    def test_sos_email_precedes_older_regular_mail(self):
        for subject, sos in [("old", False), ("first SOS", True), ("new", False), ("second SOS", True)]:
            self.gb_db.add_outgoing_email(dict(subject=subject, is_sos=sos))
        self.assertEqual([m["subject"] for m in self.gb_db.fetch_outgoing_emails()],
                         ["first SOS", "second SOS", "old", "new"])


for _name in dir(tr.DispatcherReviewTests):
    if _name.startswith("test_") and _name not in BatchATests.__dict__:
        setattr(BatchATests, _name, None)
