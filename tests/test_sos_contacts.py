"""Personal SOS contacts (a subscriber's "sos_notify" list): who else is told when they send an SOS."""
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402

SENDER = "!aaaa1111"
RESPONDER = "!resp0001"


class SosContactTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.sos = importlib.import_module("dispatcher.sos")
        self.core.iface = None
        self.sent, self.emails = [], []
        self._patch(self.sos, "send_meshtastic_message", lambda text, **kw: self.sent.append((kw.get("destinationId"), text)))
        self._patch(self.sos, "queue_sos_email_notification",
                    lambda code, subject, body, **kw: self.emails.append((subject, body, set(kw.get("extra_recipients") or ()))))
        self._patch(self.sos, "select_sos_recipients", lambda code, exclude=(): ({RESPONDER}, False, {RESPONDER}))
        self._patch(self.core, "node_is_reachable", lambda node_id: True)

    def _sos(self, contacts, code="SOSM", **sender):
        self.core.subscribers = {
            SENDER: dict({"name": "alice", "full_name": "Alice Example", "sos_notify": contacts}, **sender),
            "!bbbb2222": {"name": "bob"},
            "!cccc3333": {"name": "Carol"},
        }
        self.sos.handle_sos_alert(SENDER, code, "Need help")
        return self.gb_db.load_active_sos_logs()[-1]

    def _told(self):
        return {dest for dest, text in self.sent if dest not in (None, SENDER)}

    def test_email_node_id_and_username_contacts_are_all_alerted(self):
        entry = self._sos("Mom@Example.org, !dddd4444, BOB")
        self.assertEqual(self._told(), {RESPONDER, "!dddd4444", "!bbbb2222"})  # usernames match any case
        self.assertEqual(set(entry["alerted"]), {RESPONDER, "!dddd4444", "!bbbb2222"})
        subject, body, extra = self.emails[-1]
        self.assertEqual(extra, {"mom@example.org"})
        self.assertIn("SOSM from", subject)
        self.assertIn("Alice Example", body)

    def test_unknown_names_blanks_and_the_sender_are_skipped(self):
        self._sos(" , nobody-here, alice, !aaaa1111,, carol ")
        self.assertEqual(self._told(), {RESPONDER, "!cccc3333"})
        self.assertEqual(self.emails[-1][2], set())

    def test_no_contacts_means_only_the_responders(self):
        self._sos("")
        self.assertEqual(self._told(), {RESPONDER})
        self.assertEqual(self.emails[-1][2], set())

    def test_contacts_are_reached_even_with_no_tagged_responders(self):
        self._patch(self.sos, "select_sos_recipients", lambda code, exclude=(): (set(), False, set()))
        entry = self._sos("!dddd4444, family@example.org")
        self.assertIn("!dddd4444", self._told())
        self.assertEqual(entry["alerted"], ["!dddd4444"])
        self.assertEqual(self.emails[-1][2], {"family@example.org"})

    def test_a_drill_reaches_contacts_marked_as_a_test(self):
        # An admin's "SOS TEST" runs a full drill: contacts are told, clearly marked as a test.
        self._patch(self.sos, "_is_admin", lambda node_id: True)
        self.core.subscribers = {SENDER: {"name": "alice", "sos_notify": "!dddd4444, mom@example.org"}}
        self.sos.handle_sos_alert(SENDER, "SOSM", "TEST")
        self.assertIn("!dddd4444", self._told())
        subject, body, extra = self.emails[-1]
        self.assertTrue(subject.startswith("[TEST]"))
        self.assertIn("THIS IS A TEST DRILL", body)
        self.assertEqual(extra, {"mom@example.org"})


# Run only the tests above, not the shared base class's own tests again with these stubs.
for _name in dir(tr.DispatcherReviewTests):
    if _name.startswith("test_") and _name not in SosContactTests.__dict__:
        setattr(SosContactTests, _name, None)
