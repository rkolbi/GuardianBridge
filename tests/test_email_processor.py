import importlib.util
import json
import os
from unittest import mock
import sys
import tempfile
import types
import unittest
from pathlib import Path
from datetime import timedelta, tzinfo


def _install_stub(module_name, module_obj):
    sys.modules[module_name] = module_obj


def _install_stubs():
    dotenv = types.ModuleType("dotenv")
    dotenv.load_dotenv = lambda *args, **kwargs: None
    _install_stub("dotenv", dotenv)

    tzlocal = types.ModuleType("tzlocal")
    tzlocal.get_localzone_name = lambda: "UTC"
    _install_stub("tzlocal", tzlocal)

    class DummyTZ(tzinfo):
        def utcoffset(self, dt):
            return timedelta(0)

        def dst(self, dt):
            return timedelta(0)

        def tzname(self, dt):
            return "UTC"

    pytz = types.ModuleType("pytz")
    pytz.UTC = DummyTZ()
    pytz.timezone = lambda name: DummyTZ()
    _install_stub("pytz", pytz)

    class DummyAND:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

    class DummyMailBox:
        messages = []

        last_kwargs = {}
        fetch_kwargs = {}
        flagged = []

        def __init__(self, *args, **kwargs):
            self.moved = []
            type(self).last_kwargs = dict(kwargs)

        def login(self, *args, **kwargs):
            return self

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def fetch(self, *args, **kwargs):
            type(self).fetch_kwargs = dict(kwargs)
            return list(self.messages)

        def flag(self, uids, flag, value):
            type(self).flagged.extend((uid, flag, value) for uid in uids)

        def move(self, uids, folder):
            self.moved.append((list(uids), folder))

    imap_tools = types.ModuleType("imap_tools")
    imap_tools.MailBox = DummyMailBox
    imap_tools.AND = DummyAND
    _install_stub("imap_tools", imap_tools)

    class DummySoup:
        def __init__(self, html, parser):
            self.html = html or ""

        def get_text(self, separator="\n"):
            return self.html

    bs4 = types.ModuleType("bs4")
    bs4.BeautifulSoup = DummySoup
    _install_stub("bs4", bs4)

    dateutil = types.ModuleType("dateutil")
    dateutil_tz = types.ModuleType("dateutil.tz")
    dateutil_tz.gettz = lambda *args, **kwargs: None
    _install_stub("dateutil", dateutil)
    _install_stub("dateutil.tz", dateutil_tz)


def _import_email_processor():
    _install_stubs()
    repo_root = Path(__file__).resolve().parents[1]
    module_path = repo_root / "email_processor.py"
    spec = importlib.util.spec_from_file_location("email_processor", module_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["email_processor"] = module
    spec.loader.exec_module(module)
    return module


class DummyMsg:
    def __init__(self, uid, from_addr, subject, text=None, html=None, headers=None):
        self.uid = uid
        self.from_ = from_addr
        self.subject = subject
        self.text = text
        self.html = html
        self.headers = headers or {}


class EmailProcessorTests(unittest.TestCase):
    def setUp(self):
        self.email_processor = _import_email_processor()
        # Tests below replace gb_db.load_subscribers_dict; restore it so other test files are unaffected.
        _original_load_subscribers = self.email_processor.gb_db.load_subscribers_dict
        self.addCleanup(setattr, self.email_processor.gb_db, "load_subscribers_dict", _original_load_subscribers)
        self.temp_dir = tempfile.TemporaryDirectory()
        settings = self.email_processor.settings
        # Put every setting back afterwards: a later test must not write into this deleted folder.
        for name, value in [(k, v) for k, v in vars(settings).items() if k.isupper()]:
            self.addCleanup(setattr, settings, name, value)
        self.addCleanup(setattr, self.email_processor.gb_db, "_initialized", False)

        settings.DATA_DIR = self.temp_dir.name
        settings.OUTGOING_EMAIL_FILE = os.path.join(self.temp_dir.name, "outgoing_emails.json")
        settings.EMAIL_RATE_LIMIT_FILE = os.path.join(self.temp_dir.name, "email_rate_limit.json")
        settings.EMAIL_BLOCKLIST_FILE = os.path.join(self.temp_dir.name, "email_blocklist.json")
        settings.SOS_EMAIL_INSTRUCTIONS_FILE = os.path.join(self.temp_dir.name, "sos_instructions.txt")
        settings.DB_PATH = os.path.join(self.temp_dir.name, "guardianbridge.db")
        # Never write status files into the live data folder.
        self.addCleanup(setattr, settings, "EMAIL_STATUS_FILE", settings.EMAIL_STATUS_FILE)
        settings.EMAIL_STATUS_FILE = os.path.join(self.temp_dir.name, "email_status.json")
        settings.TRASH_FOLDER_NAME = ""
        settings.EMAIL_RATE_LIMIT_MAX = 0
        settings.EMAIL_RATE_LIMIT_WINDOW_SECONDS = 0
        settings.MAX_EMAIL_BODY_LEN = 500

        self.email_processor.gb_db._initialized = False
        self.email_processor.gb_db.ensure_db()
        self.email_processor.gb_db.load_subscribers_dict = lambda: {}

        self.feedback = []
        self.real_send_feedback_email = self.email_processor.send_feedback_email
        self.email_processor.MailBox.flagged = []
        self.email_processor.send_feedback_email = (
            lambda recipient, subject, body: self.feedback.append((recipient, subject, body))
        )
        self.email_processor.MailBox.messages = []

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_feedback_email_has_a_timeout(self):
        # A hung mail server during a feedback reply must not hold the run (SOS emails wait behind it).
        seen = {}

        class RecordingSMTP:
            def __init__(self, *args, **kwargs):
                seen.update(kwargs)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def starttls(self):
                pass

            def login(self, *args):
                pass

            def send_message(self, msg):
                seen["to"] = msg["To"]

        with mock.patch.object(self.email_processor.smtplib, "SMTP", RecordingSMTP):
            self.real_send_feedback_email("a@example.com", "Hi", "body")
        self.assertEqual(seen.get("to"), "a@example.com")
        self.assertTrue(0 < seen.get("timeout", 0) <= 120, seen)

    def test_outgoing_email_is_sent_before_new_email_is_read(self):
        order = []
        with mock.patch.object(self.email_processor, "send_pending_outgoing_emails", lambda: order.append("send")), \
             mock.patch.object(self.email_processor, "process_incoming_emails", lambda: order.append("receive")):
            self.email_processor.run_once()
        self.assertEqual(order, ["send", "receive"])

    def test_email_that_fails_stays_unread_and_is_retried_then_given_up(self):
        ok = DummyMsg("7", "x@example.com", "hello", text="hello")
        bad = DummyMsg("8", "y@example.com", "boom", text="hello")
        self.email_processor.MailBox.messages = [ok, bad]
        real = self.email_processor.find_recipients_in_subject

        def flaky(subject, subscribers):
            if subject == "boom":
                raise RuntimeError("database is locked")
            return real(subject, subscribers)

        failures_file = os.path.join(self.temp_dir.name, "email_failures.json")
        with mock.patch.object(self.email_processor, "find_recipients_in_subject", side_effect=flaky):
            for attempt in (1, 2, 3):
                self.email_processor.MailBox.flagged = []
                self.email_processor.process_incoming_emails()
                self.assertIs(self.email_processor.MailBox.fetch_kwargs.get("mark_seen"), False)
                flagged = [u for u, f, v in self.email_processor.MailBox.flagged if f == "\\Seen" and v]
                if attempt < 3:
                    self.assertEqual(flagged, ["7"])  # the failed one stays unread for the next run
                    self.assertEqual(json.load(open(failures_file)), {"8": attempt})
                else:
                    self.assertEqual(flagged, ["7", "8"])  # third failure: given up, marked read
                    self.assertEqual(json.load(open(failures_file)), {})

    def test_email_that_recovers_is_forgotten(self):
        msg = DummyMsg("9", "z@example.com", "hello", text="hello")
        self.email_processor.MailBox.messages = [msg]
        failures_file = os.path.join(self.temp_dir.name, "email_failures.json")
        with open(failures_file, "w") as f:
            json.dump({"9": 2}, f)
        self.email_processor.process_incoming_emails()
        self.assertEqual([u for u, f, v in self.email_processor.MailBox.flagged], ["9"])
        self.assertEqual(json.load(open(failures_file)), {})

    def test_imap_connection_has_a_timeout(self):
        # A hung IMAP connection (link drop) must not stall email intake behind the run lock.
        self.email_processor.process_incoming_emails()
        timeout = self.email_processor.MailBox.last_kwargs.get("timeout")
        self.assertIsNotNone(timeout)
        self.assertLessEqual(timeout, 60)

    def test_broadcast_email_creates_command_and_feedback(self):
        sender_email = "admin@example.com"
        self.email_processor.gb_db.load_subscribers_dict = lambda: {
            "!aaaa1111": {
                "email": sender_email,
                "name": "Admin",
                "emailbroadcast": True,
            }
        }
        msg = DummyMsg(1, sender_email, "broadcast", text="Hello world")
        self.email_processor.MailBox.messages = [msg]

        self.email_processor.process_incoming_emails()

        jobs = self.email_processor.gb_db.list_command_jobs(statuses=["queued"])
        self.assertEqual(len(jobs), 1)
        data = jobs[0]["payload"]
        self.assertEqual(data.get("command"), "broadcast")
        self.assertIn("FM Admin:", data.get("text", ""))
        self.assertIn("Hello world", data.get("text", ""))
        self.assertTrue(self.feedback)

    def test_broadcast_subject_requires_exact_keyword(self):
        sender_email = "admin@example.com"
        self.email_processor.gb_db.load_subscribers_dict = lambda: {
            "!aaaa1111": {
                "email": sender_email,
                "name": "Admin",
                "emailbroadcast": True,
            }
        }
        msg = DummyMsg(10, sender_email, "Rebroadcast status update", text="This should not broadcast")
        self.email_processor.MailBox.messages = [msg]

        self.email_processor.process_incoming_emails()

        jobs = self.email_processor.gb_db.list_command_jobs(statuses=["queued"])
        self.assertEqual(jobs, [])
        self.assertEqual(self.feedback, [])

    def test_tag_email_creates_relay_command(self):
        sender_email = "tagger@example.com"
        self.email_processor.gb_db.load_subscribers_dict = lambda: {
            "!sender": {
                "email": sender_email,
                "name": "Tagger",
                "emailbroadcast": True,
            },
            "!node1": {"tags": ["CERT"], "email_receive": True},
            "!node2": {"tags": ["MEDICAL"], "email_receive": False},
        }
        msg = DummyMsg(2, sender_email, "Tag CERT MEDICAL", text="Meet at HQ")
        self.email_processor.MailBox.messages = [msg]

        self.email_processor.process_incoming_emails()

        jobs = self.email_processor.gb_db.list_command_jobs(statuses=["queued"])
        self.assertEqual(len(jobs), 1)
        data = jobs[0]["payload"]
        self.assertEqual(data.get("command"), "relay")
        self.assertEqual(data.get("recipients"), ["!node1"])
        self.assertTrue(self.feedback)

    def test_find_recipients_in_subject_matches_name_and_id(self):
        subscribers = {
            "!abcd1234": {"name": "Alice"},
            "!deadbeef": {"name": "Bob"},
        }
        subject = "For !deadbeef and alice"
        recipients = self.email_processor.find_recipients_in_subject(subject, subscribers)
        self.assertEqual(set(recipients), {"!abcd1234", "!deadbeef"})

    def test_find_recipients_in_subject_avoids_name_substring_false_positive(self):
        subscribers = {
            "!a1b2c3d4": {"name": "Al"},
        }
        subject = "Weather alert update"
        recipients = self.email_processor.find_recipients_in_subject(subject, subscribers)
        self.assertEqual(recipients, [])

    def test_process_incoming_emails_uses_to_header_fallback(self):
        sender_email = "sender@example.com"
        target_node = "!a1b2c3d4"
        self.email_processor.gb_db.load_subscribers_dict = lambda: {
            target_node: {"email_receive": True, "name": "Target"},
        }
        msg = DummyMsg(
            4,
            sender_email,
            "Hello",
            text="Hi there",
            headers={"to": ["user@example.com", target_node]},
        )
        self.email_processor.MailBox.messages = [msg]

        self.email_processor.process_incoming_emails()

        jobs = self.email_processor.gb_db.list_command_jobs(statuses=["queued"])
        self.assertEqual(len(jobs), 1)
        data = jobs[0]["payload"]
        self.assertEqual(data.get("command"), "relay")
        self.assertEqual(data.get("recipients"), [target_node])

    def test_blocklisted_sender_is_ignored(self):
        sender_email = "blocked@example.com"
        with open(self.email_processor.settings.EMAIL_BLOCKLIST_FILE, "w") as f:
            json.dump([sender_email], f)
        self.email_processor.gb_db.load_subscribers_dict = lambda: {
            "!sender": {
                "email": sender_email,
                "name": "Blocked",
                "emailbroadcast": True,
            }
        }
        msg = DummyMsg(3, sender_email, "broadcast", text="Do not process")
        self.email_processor.MailBox.messages = [msg]

        self.email_processor.process_incoming_emails()

        self.assertEqual(self.email_processor.gb_db.list_command_jobs(statuses=["queued"]), [])
        self.assertEqual(self.feedback, [])

    def _email_status(self):
        with open(self.email_processor.settings.EMAIL_STATUS_FILE) as f:
            return json.load(f)

    def test_send_result_recorded_failures_then_success(self):
        smtp_ok = {"value": False}

        class FlakySMTP:
            def __init__(self, *args, **kwargs):
                if not smtp_ok["value"]:
                    raise OSError("Connection refused")

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def starttls(self):
                return None

            def login(self, user, password):
                return None

            def send_message(self, msg):
                return None

        original = self.email_processor.smtplib.SMTP
        self.addCleanup(setattr, self.email_processor.smtplib, "SMTP", original)
        self.email_processor.smtplib.SMTP = FlakySMTP
        self.email_processor.send_pending_outgoing_emails()  # nothing queued: no attempt, nothing recorded
        self.assertFalse(os.path.exists(self.email_processor.settings.EMAIL_STATUS_FILE))
        self.email_processor.gb_db.add_outgoing_email({"recipient": "a@example.com", "subject": "s", "body": "b"})
        self.email_processor.send_pending_outgoing_emails()
        self.email_processor.send_pending_outgoing_emails()
        send = self._email_status()["send"]
        self.assertEqual(send["failures"], 2)
        self.assertIn("Connection refused", send["last_error"])
        self.assertEqual(self.email_processor.gb_db.count_outgoing_emails(), 1)  # kept for retry
        smtp_ok["value"] = True
        self.email_processor.send_pending_outgoing_emails()
        send = self._email_status()["send"]
        self.assertEqual(send["failures"], 0)
        self.assertTrue(send["last_ok"])
        self.assertEqual(self.email_processor.gb_db.count_outgoing_emails(), 0)

    def test_receive_result_recorded(self):
        self.email_processor.process_incoming_emails()
        self.assertEqual(self._email_status()["receive"]["failures"], 0)
        with mock.patch.object(self.email_processor, "MailBox", side_effect=OSError("IMAP down")):
            self.email_processor.process_incoming_emails()
        receive = self._email_status()["receive"]
        self.assertEqual(receive["failures"], 1)
        self.assertIn("IMAP down", receive["last_error"])

    def test_send_pending_outgoing_emails_sos_instructions(self):
        sent = []

        class DummySMTP:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def starttls(self):
                return None

            def login(self, user, password):
                return None

            def send_message(self, msg):
                sent.append(msg)

        self.email_processor.smtplib.SMTP = DummySMTP
        self.email_processor.gb_db.load_subscribers_dict = lambda: {}

        outgoing = [
            {
                "recipient": "alert@example.com",
                "subject": "SOS Alert",
                "body": "Emergency message",
                "sender_node": "GuardianBridge",
                "is_sos": True,
            }
        ]
        for msg in outgoing:
            self.email_processor.gb_db.add_outgoing_email(msg)
        with open(self.email_processor.settings.SOS_EMAIL_INSTRUCTIONS_FILE, "w") as f:
            f.write("Follow these steps.")

        self.email_processor.send_pending_outgoing_emails()

        self.assertEqual(len(sent), 1)
        payload = sent[0].get_payload()
        self.assertIn("Emergency message", payload)
        self.assertIn("Follow these steps.", payload)

        cleared = self.email_processor.gb_db.fetch_outgoing_emails()
        self.assertEqual(cleared, [])

    def _queue_and_smtp(self, refuse):
        """Queue three emails; the fake server refuses recipients per `refuse` (address -> exception)."""
        sent = []

        class RefusingSMTP:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def starttls(self):
                pass

            def login(self, *args):
                pass

            def send_message(self, msg):
                msg.as_bytes()  # the real send_message serialises the message first; bad headers fail here
                exc = refuse.get(msg["To"])
                if exc is not None:
                    raise exc
                sent.append(msg["To"])

        patcher = mock.patch.object(self.email_processor.smtplib, "SMTP", RefusingSMTP)
        patcher.start()
        self.addCleanup(patcher.stop)
        for to in ("bad@example.com", "sos1@example.com", "sos2@example.com"):
            self.email_processor.gb_db.add_outgoing_email(
                {"recipient": to, "subject": "SOS Alert", "body": "Emergency", "sender_node": "GuardianBridge", "is_sos": True})
        return sent

    def _queued(self):
        return [m["recipient"] for m in self.email_processor.gb_db.fetch_outgoing_emails()]

    def _quarantined(self):
        import sqlite3
        with sqlite3.connect(self.email_processor.settings.DB_PATH) as conn:
            return [r[0] for r in conn.execute("SELECT reason FROM outgoing_emails_quarantine")]

    def test_one_refused_email_does_not_block_the_queue(self):
        smtplib = self.email_processor.smtplib
        sent = self._queue_and_smtp({"bad@example.com": smtplib.SMTPRecipientsRefused({"bad@example.com": (550, b"no such user")})})
        self.email_processor.send_pending_outgoing_emails()
        self.assertEqual(sent, ["sos1@example.com", "sos2@example.com"])  # the rest went out
        self.assertEqual(self._queued(), ["bad@example.com"])  # kept for another try
        status = json.load(open(self.email_processor.settings.EMAIL_STATUS_FILE))
        self.assertGreater(status["send"]["failures"], 0)  # admins are told
        self.email_processor.send_pending_outgoing_emails()
        self.assertEqual(self._queued(), ["bad@example.com"])
        self.email_processor.send_pending_outgoing_emails()  # third refusal: quarantined
        self.assertEqual(self._queued(), [])
        self.assertEqual(len(self._quarantined()), 1)
        self.assertIn("refused 3 times", self._quarantined()[0])
        self.assertEqual(json.load(open(os.path.join(self.temp_dir.name, "email_send_failures.json"))), {})

    def test_invalid_email_stays_queued_until_it_is_in_the_quarantine(self):
        self._queue_and_smtp({})
        self.email_processor.gb_db.add_outgoing_email({"recipient": "x@example.com", "subject": "", "body": ""})
        gb_db = self.email_processor.gb_db
        with mock.patch.object(gb_db, "add_outgoing_email_quarantine", side_effect=RuntimeError("database is locked")), \
             self.assertLogs(level="ERROR"):
            self.email_processor.send_pending_outgoing_emails()
        self.assertEqual(self._queued(), ["x@example.com"])      # not lost
        self.assertEqual(self._quarantined(), [])
        with mock.patch.object(gb_db, "prune_outgoing_email_quarantine", side_effect=RuntimeError("busy")):
            self.email_processor.send_pending_outgoing_emails()
        self.assertEqual(self._queued(), [])
        self.assertEqual(self._quarantined(), ["missing recipient/subject/body"])

    def test_temporarily_refused_email_waits_without_blocking_or_quarantine(self):
        smtplib = self.email_processor.smtplib
        sent = self._queue_and_smtp({"bad@example.com": smtplib.SMTPDataError(451, b"try again later")})
        for _ in range(5):
            self.email_processor.send_pending_outgoing_emails()
        self.assertEqual(sent, ["sos1@example.com", "sos2@example.com"])
        self.assertEqual(self._queued(), ["bad@example.com"])  # still waiting, never given up
        self.assertEqual(self._quarantined(), [])

    def test_email_that_cannot_be_built_is_set_aside(self):
        self.email_processor.gb_db.add_outgoing_email(
            {"recipient": "x@example.com", "subject": "SOS from Bob\nBcc: evil@example.com", "body": "b", "sender_node": "GuardianBridge", "is_sos": True})
        sent = self._queue_and_smtp({})
        for _ in range(3):
            self.email_processor.send_pending_outgoing_emails()
        self.assertEqual(sent.count("sos1@example.com"), 1)  # the others went out on the first run
        self.assertNotIn("evil@example.com", " ".join(sent))
        self.assertEqual(self._queued(), [])
        self.assertEqual(len(self._quarantined()), 1)

    def test_lost_connection_stops_the_run_and_keeps_the_queue(self):
        smtplib = self.email_processor.smtplib
        sent = self._queue_and_smtp({"bad@example.com": smtplib.SMTPServerDisconnected("gone")})
        self.email_processor.send_pending_outgoing_emails()
        self.assertEqual(sent, [])
        self.assertEqual(self._queued(), ["bad@example.com", "sos1@example.com", "sos2@example.com"])
        self.assertEqual(self._quarantined(), [])

    def test_email_sent_before_a_run_is_cut_short_is_never_sent_again(self):
        import gb_locks

        class CutShortSMTP:
            sent = []

            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def starttls(self):
                return None

            def login(self, user, password):
                return None

            def send_message(self, msg):
                if CutShortSMTP.sent:
                    # a power cut here runs no cleanup at all: what is still queued at this moment
                    # would be sent again after the reboot
                    CutShortSMTP.queued_at_cut = [m["recipient"] for m in gb_db_ref.fetch_outgoing_emails()]
                    raise gb_locks.RunTimeLimit("time limit")
                CutShortSMTP.sent.append(msg["To"])

        gb_db_ref = self.email_processor.gb_db
        original = self.email_processor.smtplib.SMTP
        self.addCleanup(setattr, self.email_processor.smtplib, "SMTP", original)
        self.email_processor.smtplib.SMTP = CutShortSMTP
        self.email_processor.gb_db.load_subscribers_dict = lambda: {}
        for who in ("one", "two"):
            self.email_processor.gb_db.add_outgoing_email({"recipient": f"{who}@example.com", "subject": "s", "body": "b"})
        with self.assertRaises(gb_locks.RunTimeLimit):
            self.email_processor.send_pending_outgoing_emails()
        left = [m["recipient"] for m in self.email_processor.gb_db.fetch_outgoing_emails()]
        self.assertEqual(CutShortSMTP.sent, ["one@example.com"])
        self.assertEqual(left, ["two@example.com"])
        self.assertEqual(CutShortSMTP.queued_at_cut, ["two@example.com"])  # one left the queue right after sending

    def test_send_pending_outgoing_emails_deletes_already_sent_rows_on_partial_failure(self):
        class DummySMTP:
            def __init__(self, *args, **kwargs):
                self.calls = 0

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def starttls(self):
                return None

            def login(self, user, password):
                return None

            def send_message(self, msg):
                self.calls += 1
                if self.calls >= 2:
                    raise RuntimeError("smtp send failed")

        self.email_processor.smtplib.SMTP = DummySMTP
        self.email_processor.gb_db.load_subscribers_dict = lambda: {}

        self.email_processor.gb_db.add_outgoing_email(
            {
                "recipient": "one@example.com",
                "subject": "First",
                "body": "Message one",
                "sender_node": "!node1",
            }
        )
        self.email_processor.gb_db.add_outgoing_email(
            {
                "recipient": "two@example.com",
                "subject": "Second",
                "body": "Message two",
                "sender_node": "!node2",
            }
        )

        self.email_processor.send_pending_outgoing_emails()

        remaining = self.email_processor.gb_db.fetch_outgoing_emails()
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0].get("subject"), "Second")


if __name__ == "__main__":
    unittest.main()
