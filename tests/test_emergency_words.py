"""Emergency words in a DM that is not SOS ("911 house on fire", 2026-12-19): admins are told, the
sender gets no reply (GB never answers words that are not commands)."""
import importlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402


class EmergencyWordTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.health = importlib.import_module("dispatcher.health")
        self.notices, self.replies = [], []
        self._patch(self.health, "notify_admins", lambda code, text, **kw: self.notices.append((code, text, kw)))
        self._patch(self.commands, "send_meshtastic_message", lambda text, **kw: self.replies.append(text))
        self._set_subscribers({"!a1b2c3d4": {"name": "Pat"}})

    def test_emergency_words_tell_the_admins_without_a_reply(self):
        for text in ("911 house on fire", "Emergency!", "my neighbor is hurt", "MAYDAY", "can't breathe", "please send help"):
            self.notices.clear()
            self.commands.handle_meshtastic_command("!a1b2c3d4", text)
            self.assertEqual(len(self.notices), 1, text)
        code, msg, kw = self.notices[0]
        self.assertEqual(code, "possible_emergency:!a1b2c3d4")
        self.assertIn('Pat (!a1b2c3d4) sent "please send help" to the gateway, not an SOS', msg)
        self.assertIn("No known position", msg)
        self.assertEqual(kw["cooldown_mins"], self.commands.EMERGENCY_NOTICE_COOLDOWN_MINS)
        self.assertEqual(self.replies, [])

    def test_ordinary_words_and_commands_are_left_alone(self):
        for text in ("good morning", "firefly", "screenshot", "shotgun wedding", "status", "wx", "tagsend/crew/fire pit at 6"):
            self.commands.handle_meshtastic_command("!a1b2c3d4", text)
        self.assertEqual(self.notices, [])

    def test_help_with_more_words_gets_the_help_reply_and_a_notice(self):
        self.commands.handle_meshtastic_command("!a1b2c3d4", "help my husband fell and is hurt")
        self.assertEqual(len(self.notices), 1)
        self.commands.handle_meshtastic_command("!a1b2c3d4", "help")
        self.assertEqual(len(self.notices), 1)

    def test_someone_already_in_an_sos_is_not_reported_again(self):
        with self.core.active_sos_nodes_lock:
            self.core.active_sos_nodes.add("!a1b2c3d4")
        self.commands.handle_meshtastic_command("!a1b2c3d4", "fire spreading to the barn")
        self.assertEqual(self.notices, [])

    def test_the_last_known_position_is_included(self):
        self._patch(self.sos, "_best_known_position", lambda node: (40.71280, -74.00600))
        self.commands.handle_meshtastic_command("!a1b2c3d4", "trapped in basement")
        self.assertIn("Last known position: 40.71280, -74.00600", self.notices[0][1])

    def test_group_chat_mode_still_tells_the_admins(self):
        """In tagin mode ordinary messages go to the group: "911" must still reach the admins."""
        self.gb_db.upsert_node_status("!a1b2c3d4", {"active_tag_channel": "CREW"})
        self.msg._route_slow("!a1b2c3d4", "911 fire at the barn")
        self.assertEqual(len(self.notices), 1)
        queued = self.core.command_queue.get_nowait()
        self.assertIn("tagsend/CREW/911 fire at the barn", str(queued))   # and it still goes to the group
        self.msg._route_slow("!a1b2c3d4", "dinner at six")
        self.assertEqual(len(self.notices), 1)

    def test_a_failure_never_breaks_message_handling(self):
        self._patch(self.sos, "_name_of", lambda node: 1 / 0)
        with self.assertLogs(level="ERROR"):
            self.commands.handle_meshtastic_command("!a1b2c3d4", "911")


# Run only this file's tests, not the base class's again.
for _name in dir(tr.DispatcherReviewTests):
    if _name.startswith("test") and _name not in EmergencyWordTests.__dict__:
        setattr(EmergencyWordTests, _name, None)


if __name__ == "__main__":
    unittest.main()
