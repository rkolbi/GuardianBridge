"""Tests for missing-contact-details requests and email health monitoring."""
import importlib
import json
import os
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402

FULL = {"name": "Ann", "phone_1": "555-1234", "address": {"street": "1 Main St", "city": "Town"}}
POS = {"latitude": 40.7, "longitude": -74.0}


class ContactsAndEmailTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.health = importlib.import_module("dispatcher.health")
        self.profiles = importlib.import_module("dispatcher.profiles")
        self.health._last_notice.clear()
        self.health._email_alerted.clear()
        self.admin_mesh = []
        self.admin_email = []
        self._patch(self.health, "send_meshtastic_message", lambda text, **kw: self.admin_mesh.append(text))
        self._patch(self.health, "queue_email_task", lambda task: self.admin_email.append(task))
        self.settings = self.dispatcher.settings
        self.settings.ADMIN_ALERT_EMAILS = ["ops@example.com"]
        self.settings.EMAIL_USER = "gw@example.com"
        self.settings.SMTP_SERVER = "smtp.example.com"
        self._patch(self.health, "internet_state", lambda: "up")

    def _queued(self):
        return [i for i in self._drain(self.core.send_priority_queue) + self._drain(self.core.send_queue) if i]

    # --- contact details ------------------------------------------------------------
    def test_profile_gaps(self):
        gaps = self.profiles.profile_gaps
        self.assertEqual(gaps("!a", FULL, POS), [])
        self.assertEqual(gaps("!a", {}, {}), ["name", "phone", "address", "location"])
        self.assertIn("name", gaps("!a", dict(FULL, name="!a"), POS))  # node id is not a name
        self.assertEqual(gaps("!a", dict(FULL, phone_1="", phone_2="555"), POS), [])
        self.assertIn("address", gaps("!a", dict(FULL, address={"street": " ", "city": "Town"}), POS))
        self.assertEqual(gaps("!a", dict(FULL, address="1 Main St"), POS), [])
        self.assertIn("location", gaps("!a", FULL, {"latitude": 0, "longitude": 0}))

    def test_request_asks_only_incomplete_once_a_day(self):
        self._set_subscribers({
            "!full": dict(FULL),
            "!part": {"name": "Bob"},
            "!blocked": {"blocked": True},
            "!gate0000": {},
        })
        self.gb_db.upsert_node_status("!full", dict(POS))
        self.assertEqual(sorted(self.profiles.incomplete_profiles()), ["!part"])
        self.assertEqual(self.profiles.request_profile_updates(), 1)
        sent = self._queued()
        self.assertEqual([m["destinationId"] for m in sent], ["!part"])
        text = sent[0]["text"]
        self.assertIn("phone/1/your number", text)
        self.assertIn("address/Street, City, ST ZIP", text)
        self.assertIn("position sharing", text)
        self.assertNotIn("name/", text)
        self.assertLessEqual(len(text.encode()), 200)
        # A second click the same day sends nothing; the next day it asks again.
        self.assertEqual(self.profiles.request_profile_updates(), 0)
        self.assertEqual(self.profiles.request_profile_updates(now_ts=time.time() + 25 * 3600), 1)

    def test_request_single_node_via_panel_command(self):
        self._set_subscribers({"!a": {}, "!b": {}})
        status, details = self.commands._execute_command_payload(
            {"command": "request_profiles", "node_ids": ["!b"], "requested_by_actor": "admin"}, "test"
        )
        self.assertEqual((status, details["asked"]), ("processed", 1))
        self.assertEqual([m["destinationId"] for m in self._queued()], ["!b"])

    # --- email monitoring -------------------------------------------------------------
    def _write_status(self, **directions):
        with open(self.settings.EMAIL_STATUS_FILE, "w") as f:
            json.dump(directions, f)

    def test_send_failures_alert_by_mesh_only_then_recover(self):
        self._set_subscribers({"!adm": {"name": "Ada", "tags": ["ADMIN"]}})
        self._write_status(send={"failures": 2, "last_error": "auth failed"})
        self.health._check_email()
        self.assertEqual(self.admin_mesh, [])  # below threshold
        self._write_status(send={"failures": 3, "last_error": "auth failed"})
        self.health._check_email()
        self.assertTrue(any("Email sending has failed 3 times" in t and "auth failed" in t for t in self.admin_mesh))
        self.assertEqual(self.admin_email, [])  # email may be what is broken
        n = len(self.admin_mesh)
        self.health._check_email()
        self.assertEqual(len(self.admin_mesh), n)  # repeats are throttled
        self._write_status(send={"failures": 0, "last_ok": "2026-12-11T12:00:00+00:00"})
        self.health._check_email()
        self.assertTrue(any("Email sending is working again" in t for t in self.admin_mesh))

    def test_stuck_queue_and_stale_processor_detected(self):
        self.gb_db.add_outgoing_email({"recipient": "x@example.com", "subject": "s", "body": "b"})
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE outgoing_emails SET created_at = ?", (int(time.time()) - 3600,))
        Path(self.settings.EMAIL_PROCESSOR_LASTRUN_FILE).touch()
        old = time.time() - 3600
        os.utime(self.settings.EMAIL_PROCESSOR_LASTRUN_FILE, (old, old))
        problems = self.health._email_problems(self.health.email_status())
        self.assertIn("waiting over 60 min", problems["email_send"])
        self.assertIn("has not run for 60 min", problems["email_processor"])

    def test_no_email_alerts_while_internet_down_or_unconfigured(self):
        self._set_subscribers({"!adm": {"name": "Ada", "tags": ["ADMIN"]}})
        self._write_status(send={"failures": 9, "last_error": "no route"})
        with mock.patch.object(self.health, "internet_state", lambda: "down"):
            self.health._check_email()
        self.settings.EMAIL_USER = ""
        self.health._check_email()
        self.assertEqual(self.admin_mesh, [])

    def test_email_test_command_queues_to_admins(self):
        self._set_subscribers({"!adm": {"name": "Ada", "tags": ["ADMIN"], "email": "ada@example.com"}})
        started = []
        self._patch(self.commands, "_start_background_script", lambda script: started.append(script) or True)
        queued = []
        self._patch(self.commands, "queue_email_task", lambda task: queued.append(task))
        status, details = self.commands._execute_command_payload({"command": "email_test", "requested_by_actor": "admin"}, "t")
        self.assertEqual(details["recipients"], 2)
        self.assertEqual(sorted(t["recipient"] for t in queued), ["ada@example.com", "ops@example.com"])
        self.assertTrue(all(t["is_system"] for t in queued))
        self.assertEqual(started, ["email_processor.py"])

    def test_snapshot_has_email_and_gateway(self):
        snap = self.health.status_snapshot()
        self.assertTrue(snap["email"]["configured"])
        self.assertEqual(snap["gateway_node_id"], "!gate0000")


for _name in [n for n in dir(tr.DispatcherReviewTests) if n.startswith("test_")]:
    if _name not in ContactsAndEmailTests.__dict__:
        setattr(ContactsAndEmailTests, _name, None)


if __name__ == "__main__":
    unittest.main()
