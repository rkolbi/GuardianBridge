"""Personal safety timer (TIMER <min> / BACK, 2026-12-19)."""
import importlib
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402

NODE = "!a1b2c3d4"
T0 = 1_800_000_000


class SafetyTimerTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.st = importlib.import_module("dispatcher.safety_timer")
        self.health = importlib.import_module("dispatcher.health")
        self.dms, self.notices, self.sos_raised = [], [], []
        self._patch(self.st, "send_meshtastic_message", lambda text, **kw: self.dms.append((kw["destinationId"], text)))
        self._patch(self.health, "notify_admins", lambda code, text, **kw: self.notices.append((code, text)))
        self._patch(self.sos, "handle_sos_alert", self._fake_sos)
        self._patch(self.st.settings, "SAFETY_TIMER_REMIND_MINS", 10)
        self._patch(self.st.settings, "SAFETY_TIMER_SOS_AFTER_MINS", 15)
        self._set_subscribers({NODE: {"name": "Pat"}})
        self._patch(self.st.time, "time", lambda: self.now)
        self.now = T0

    def _fake_sos(self, node, code, payload, from_safety_timer=False, timer_started=None):
        """Like the real one: ends the member's timer (unless the timer raised it), then opens the SOS."""
        if not from_safety_timer:
            self.st.end_for_sos(node)
        if getattr(self, "during_sos", None):
            self.during_sos()
        if getattr(self, "sos_fails", 0):
            self.sos_fails -= 1
            raise RuntimeError("database is locked")
        if timer_started is not None and not self.gb_db.safety_timer_run_exists(node, timer_started):
            return   # BACK came first: the real one saves no SOS
        self.sos_raised.append((node, code, payload))
        with self.core.active_sos_nodes_lock:
            self.core.active_sos_nodes.add(node)

    def at(self, minutes):
        self.now = T0 + minutes * 60
        self.st.run_safety_timers(datetime.fromtimestamp(self.now, timezone.utc))

    def test_start_status_and_back(self):
        reply = self.st.cmd_timer(NODE, "60 checking the creek road")
        self.assertIn("Safety timer set: send BACK by", reply)
        self.assertIn("the admins are alerted, and 15 min later an SOS is raised for you", reply)
        self.assertIn("Note: checking the creek road", reply)
        self.assertEqual(self.gb_db.get_safety_timer(NODE)["due_at"], T0 + 3600)
        self.now = T0 + 20 * 60
        self.assertIn("(40 min left)", self.st.cmd_timer(NODE, ""))
        self.assertIn("reset", self.st.cmd_timer(NODE, "30"))
        self.assertEqual(self.gb_db.get_safety_timer(NODE)["due_at"], T0 + 50 * 60)
        self.assertEqual(self.st.cmd_back(NODE, ""), "Welcome back. Safety timer ended.")
        self.assertIsNone(self.gb_db.get_safety_timer(NODE))
        self.assertEqual(self.st.cmd_back(NODE, ""), "No safety timer was running.")
        self.assertIn("No safety timer running", self.st.cmd_timer(NODE, ""))

    def test_bad_input(self):
        self.assertIn("5 to 1440 minutes", self.st.cmd_timer(NODE, "2"))
        self.assertIn("5 to 1440 minutes", self.st.cmd_timer(NODE, "5000"))
        self.assertIn("TIMER <minutes> [note]", self.st.cmd_timer(NODE, "soon"))
        self.assertIsNone(self.gb_db.get_safety_timer(NODE))
        self.st.cmd_timer(NODE, "30")
        self.assertIn("Welcome back", self.st.cmd_timer(NODE, "off"))

    def test_reminder_overdue_then_sos(self):
        self.st.cmd_timer(NODE, "60 roof repair at the barn")
        self.at(45)
        self.assertEqual(self.dms, [])
        self.at(50)
        self.at(51)
        self.assertEqual(len(self.dms), 1)
        self.assertIn("ends at", self.dms[0][1])
        self.at(60)
        self.at(61)
        self.assertEqual(len(self.dms), 2)
        self.assertIn("ran out. Send BACK now if you're safe, or an SOS is raised for you in 15 min", self.dms[1][1])
        self.assertEqual(len(self.notices), 1)
        code, text = self.notices[0]
        self.assertEqual(code, f"safety_timer:{NODE}")
        self.assertIn("Pat (!a1b2c3d4) set 60 min", text)
        self.assertIn('Note: "roof repair at the barn"', text)
        self.assertEqual(self.sos_raised, [])
        self.at(74)
        self.assertEqual(self.sos_raised, [])
        self.at(75)
        self.at(76)
        self.assertEqual(len(self.sos_raised), 1)
        node, code, payload = self.sos_raised[0]
        self.assertEqual((node, code), (NODE, "SOS"))
        self.assertIn("Safety timer ran out 15 min ago, no answer. Note:", payload)
        self.assertIsNone(self.gb_db.get_safety_timer(NODE))   # the SOS takes over

    def test_back_after_it_ran_out_stops_the_sos_and_tells_the_admins(self):
        self.st.cmd_timer(NODE, "30")
        self.at(31)
        self.notices.clear()
        self.assertIn("Welcome back", self.st.cmd_back(NODE, ""))
        self.assertIn("is back", self.notices[0][1])
        self.at(60)
        self.assertEqual(self.sos_raised, [])

    def test_a_failed_sos_is_tried_again(self):
        self.st.cmd_timer(NODE, "30")
        self.at(30)
        self.sos_fails = 1
        with self.assertLogs(level="ERROR") as logs:
            self.at(45)
        self.assertIn("trying again in 90 s", "\n".join(logs.output))
        self.assertEqual(self.sos_raised, [])
        self.assertIsNotNone(self.gb_db.get_safety_timer(NODE))   # the timer stays until the SOS is open
        self.at(46)                                               # within 90 s of the attempt: wait
        self.assertEqual(self.sos_raised, [])
        self.at(47)
        self.assertEqual(len(self.sos_raised), 1)
        self.assertIsNone(self.gb_db.get_safety_timer(NODE))
        self.at(49)
        self.assertEqual(len(self.sos_raised), 1)   # once only

    def test_a_stop_in_the_middle_of_raising_the_sos(self):
        """The dispatcher stopped (crash, power cut) after marking the attempt, before the SOS."""
        self.st.cmd_timer(NODE, "30")
        self.at(30)
        started = self.gb_db.get_safety_timer(NODE)["started_at"]
        self.assertTrue(self.gb_db.claim_safety_timer_sos(NODE, started, T0 + 45 * 60, 90))
        self.at(46)
        self.assertEqual(self.sos_raised, [])
        self.at(47)                                   # the unfinished attempt is made again
        self.assertEqual(len(self.sos_raised), 1)

    def test_a_stop_after_the_sos_opened_does_not_raise_a_second(self):
        self.st.cmd_timer(NODE, "30")
        self.at(30)
        with self.core.active_sos_nodes_lock:
            self.core.active_sos_nodes.add(NODE)    # opened; the timer row was never removed
        self.at(45)
        self.assertEqual(self.sos_raised, [])
        self.assertIsNone(self.gb_db.get_safety_timer(NODE))

    def test_back_during_a_failed_sos_attempt_is_not_undone(self):
        self.st.cmd_timer(NODE, "30")
        self.at(30)
        self.sos_fails = 1
        replies = []
        self.during_sos = lambda: replies.append(self.st.cmd_back(NODE, ""))
        with self.assertLogs(level="ERROR"):
            self.at(45)
        self.during_sos = None
        self.assertIn("ended", replies[0].lower())
        self.assertIsNone(self.gb_db.get_safety_timer(NODE))
        for minute in (46, 47, 50, 60):
            self.at(minute)
        self.assertEqual(self.sos_raised, [])

    def test_a_failed_overdue_notice_is_tried_again(self):
        self.st.cmd_timer(NODE, "30")
        calls = []

        def flaky(code, text, **kw):
            calls.append(code)
            if len(calls) == 1:
                raise RuntimeError("queue full")
            self.notices.append((code, text))
        self._patch(self.health, "notify_admins", flaky)
        with self.assertLogs(level="ERROR"):
            self.at(30)
        self.assertEqual(len(self.notices), 1)   # out at once from memory, not yet saved
        self.assertIsNone(self.gb_db.get_safety_timer(NODE)["overdue_at"])
        self.at(31)
        self.assertEqual(len(self.notices), 2)   # sent again a minute later, saved this time
        self.assertEqual(self.gb_db.get_safety_timer(NODE)["overdue_at"], T0 + 30 * 60)
        self.at(32)
        self.assertEqual(len(self.notices), 2)
        self.at(44)
        self.assertEqual(self.sos_raised, [])
        self.at(45)                      # SOS counted from the first "ran out" attempt (minute 30)
        self.assertEqual(len(self.sos_raised), 1)

    def test_late_notice_after_a_restart_still_gives_the_full_answer_time(self):
        self.st.cmd_timer(NODE, "30")
        self.at(90)                      # dispatcher was down: told now, 60 min after the due time
        self.assertEqual(len(self.notices), 1)
        self.at(91)
        self.at(104)
        self.assertEqual(self.sos_raised, [])
        self.at(105)
        self.assertEqual(len(self.sos_raised), 1)

    def test_back_during_an_sos_points_to_clear(self):
        with self.core.active_sos_nodes_lock:
            self.core.active_sos_nodes.add(NODE)
        self.assertIn("your SOS is still open. If you're safe, send CLEAR", self.st.cmd_back(NODE, ""))

    def test_restart_after_reminder_starts_fresh(self):
        self.st.cmd_timer(NODE, "30")
        self.at(25)
        self.assertEqual(len(self.dms), 1)
        self.now = T0 + 26 * 60
        self.st.cmd_timer(NODE, "30")
        self.at(46)
        self.assertEqual(len(self.dms), 2)   # reminded again for the new run
        self.at(56)
        self.assertEqual(len(self.notices), 1)

    def test_admins_only_and_no_reminder_settings(self):
        self._patch(self.st.settings, "SAFETY_TIMER_SOS_AFTER_MINS", 0)
        self._patch(self.st.settings, "SAFETY_TIMER_REMIND_MINS", 0)
        self.assertNotIn("SOS", self.st.cmd_timer(NODE, "30"))
        for m in (25, 30, 120):
            self.at(m)
        self.assertEqual((len(self.dms), len(self.notices), self.sos_raised), (1, 1, []))

    def test_short_timer_gets_no_reminder(self):
        self.st.cmd_timer(NODE, "8")
        self.at(1)
        self.at(7)
        self.assertEqual(self.dms, [])

    def test_own_sos_ends_the_timer(self):
        self.st.cmd_timer(NODE, "30")
        self.st.end_for_sos(NODE)
        self.assertIsNone(self.gb_db.get_safety_timer(NODE))

    def test_back_and_timer_are_urgent_commands(self):
        for text in ("BACK", "back", "timer 30", "Timer"):
            self.assertTrue(self.core.is_urgent_command(text), text)
        handler, _ = self.commands.get_command_handler("back")
        self.assertIs(handler, self.commands.handle_meshtastic_command)

    def test_timers_survive_a_restart(self):
        self.st.cmd_timer(NODE, "30 note")
        self.gb_db._initialized = False
        self.assertEqual(self.gb_db.get_safety_timer(NODE)["note"], "note")


# Run only this file's tests, not the base class's again.
for _name in dir(tr.DispatcherReviewTests):
    if _name.startswith("test") and _name not in SafetyTimerTests.__dict__:
        setattr(SafetyTimerTests, _name, None)


if __name__ == "__main__":
    unittest.main()
