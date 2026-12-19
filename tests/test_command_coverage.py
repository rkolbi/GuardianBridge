"""Mesh commands as subscribers type them, and panel actions as MAP and MOP queue them."""
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402

USER = "!user0001"
ADMIN = "!admn0001"
OTHER = "!othr0001"


class CommandTestBase(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.cmds = importlib.import_module("dispatcher.commands")
        self.sent = []
        self._patch(self.cmds, "send_meshtastic_message", self._capture)
        self._patch(self.core, "log_channel_message", lambda *a, **kw: None)
        self.core.subscribers = {
            USER: {"name": "Una", "tags": ["CERT"]},
            ADMIN: {"name": "Ada", "tags": ["ADMIN"]},
            OTHER: {"name": "Otto", "tags": ["CERT"], "blocked": False},
        }
        for node_id, data in self.core.subscribers.items():
            self.gb_db.upsert_subscriber(node_id, data)

    def _capture(self, text=None, destinationId=None, **kw):
        self.sent.append((destinationId, text))

    def say(self, sender, text):
        """What the gateway answers when `sender` sends `text`."""
        self.sent.clear()
        self.cmds.handle_meshtastic_command(sender, text)
        return "\n".join(t for dest, t in self.sent if dest == sender)

    def run_payload(self, data):
        self.sent.clear()
        return self.cmds._execute_command_payload(data, "test")

    def subscriber(self, node_id):
        return self.gb_db.load_subscribers_dict().get(node_id) or self.core.subscribers.get(node_id) or {}


class MeshCommandTests(CommandTestBase):
    def test_phone_numbers(self):
        self.assertIn("Phone 1 set", self.say(USER, "phone/1/555-0100"))
        self.assertIn("Phone 2 set", self.say(USER, "phone,2, 555-0199"))
        sub = self.subscriber(USER)
        self.assertEqual((sub.get("phone_1"), sub.get("phone_2")), ("555-0100", "555-0199"))
        for bad in ("phone", "phone/3/555", "phone/1/", "phone/555"):
            self.assertIn("Invalid format", self.say(USER, bad), bad)
        self.assertEqual(self.subscriber(USER).get("phone_1"), "555-0100")  # bad input changed nothing

    def test_address_forms(self):
        parse = self.cmds._parse_address_args
        self.assertEqual(parse("12 Oak St, Springfield, MO 65801"),
                         {"street": "12 Oak St", "city": "Springfield", "state": "MO", "zip": "65801"})
        self.assertEqual(parse("12 Oak St|Springfield|MO|65801"),
                         {"street": "12 Oak St", "city": "Springfield", "state": "MO", "zip": "65801"})
        self.assertEqual(parse("12 Oak St|Springfield"),
                         {"street": "12 Oak St", "city": "Springfield", "state": "", "zip": ""})
        self.assertEqual(parse("Rural Route 4"), {"street": "Rural Route 4", "city": "", "state": "", "zip": ""})
        self.assertEqual(parse("12 Oak St, Springfield"),
                         {"street": "12 Oak St", "city": "Springfield", "state": "", "zip": ""})
        self.assertIsNone(parse("   "))
        self.assertEqual(self.say(USER, "address/12 Oak St, Springfield, MO 65801"), f"{self.core.PREFIX_BOT_RESPONSE} Address set.")
        self.assertEqual(self.subscriber(USER)["address"]["city"], "Springfield")
        self.assertIn("Invalid format", self.say(USER, "address"))

    def test_active_sos_list(self):
        self.assertIn("No active SOS", self.say(USER, "active"))
        entry = {"timestamp": "2026-12-17T10:00:00", "sos_type": "SOSF", "node_id": OTHER, "active": True,
                 "responding_list": [USER, "!unknown1"], "acknowledged_by": []}
        self.gb_db.insert_sos_log(entry)
        self.gb_db.insert_sos_log(dict(entry, sos_type="SOSM", node_id=ADMIN, drill=True, responding_list=[]))
        reply = self.say(USER, "alertstatus")
        self.assertIn("1. SOSF from Otto (Responding: Una, !unknown1)", reply)
        self.assertIn("2. SOSM TEST from Ada (Responding: None)", reply)

    def test_email_blocklist_is_admin_only(self):
        blocklist = self.dispatcher.settings.EMAIL_BLOCKLIST_FILE
        self.assertIn("Access Denied", self.say(USER, "block/spam@example.com"))
        self.assertIn("Access Denied", self.say(USER, "unblock/spam@example.com"))
        self.assertIn("blocklist is empty", self.say(ADMIN, "block"))
        self.assertIn("Blocked: spam@example.com", self.say(ADMIN, "block/Spam@Example.com"))
        self.assertIn("already blocked", self.say(ADMIN, "block/spam@example.com"))
        self.assertIn("spam@example.com", self.say(ADMIN, "block"))
        self.assertEqual(self.core.load_json(blocklist), ["spam@example.com"])
        self.assertIn("Usage", self.say(ADMIN, "unblock"))
        self.assertIn("Unblocked: spam@example.com", self.say(ADMIN, "unblock/SPAM@example.com"))
        self.assertIn("was not on the blocklist", self.say(ADMIN, "unblock/spam@example.com"))
        self.assertEqual(self.core.load_json(blocklist), [])

    def test_tag_channels_in_and_out(self):
        self.assertIn("Usage", self.say(USER, "tagin"))
        self.assertIn("Invalid group name", self.say(USER, "tagin/x"))
        self.assertIn("do not have the 'ADMIN' tag", self.say(USER, "tagin/admin"))
        self.assertIn("transmitting to CERT tagged users", self.say(USER, "tagin/cert"))
        self.assertEqual(self.gb_db.get_node_status(USER)["active_tag_channel"], "CERT")
        self.assertIn("exited the tag", self.say(USER, "tagout"))
        self.assertIn("not in a tag", self.say(USER, "tagout"))
        self.assertIsNone((self.gb_db.get_node_status(USER) or {}).get("active_tag_channel"))

    def test_temporary_groups(self):
        self.assertIn("temporary group SEARCH2", self.say(USER, "tagin/search2"))
        self.assertEqual(self.gb_db.get_temp_group("SEARCH2")["members"], [USER])
        self.say(USER, "tagout")
        self.assertEqual(self.gb_db.get_temp_group("SEARCH2")["members"], [])
        self.gb_db.set_temp_group_locked("SEARCH2", True)
        self.assertIn("is locked", self.say(OTHER, "tagin/search2"))
        self.assertIsNone((self.gb_db.get_node_status(OTHER) or {}).get("active_tag_channel"))

    def test_tagout_keeps_the_rest_of_the_node_record(self):
        self.gb_db.upsert_node_status(USER, {"lastHeard": 1700000000, "latitude": 40.1})
        self.say(USER, "tagin/cert")
        self.say(USER, "tagout")
        self.assertEqual(self.gb_db.get_node_status(USER), {"lastHeard": 1700000000, "latitude": 40.1})

    def test_status_reply_lists_settings(self):
        self.say(USER, "phone/1/555-0100")
        reply = self.say(USER, "status")
        self.assertTrue(reply.startswith(self.core.PREFIX_BOT_RESPONSE), reply)
        self.assertGreater(len(reply), 20)


class PanelActionTests(CommandTestBase):
    def test_relay_dm_and_broadcast(self):
        self.assertEqual(self.run_payload({"command": "relay", "recipients": [USER, OTHER], "text": "hello"})[1]["recipient_count"], 2)
        self.assertEqual({d for d, _ in self.sent}, {USER, OTHER})
        self.assertTrue(all(t.startswith(self.core.PREFIX_EMAIL) for _, t in self.sent))
        self.run_payload({"command": "dm", "destinationId": USER, "recipient": "Una", "text": "hi"})
        self.assertEqual(self.sent, [(USER, "hi")])
        self.run_payload({"command": "broadcast", "text": "all hands"})
        self.assertEqual(self.sent, [(None, "all hands")])

    def test_missing_fields_are_refused_not_sent(self):
        for data in ({"command": "relay", "text": "x"}, {"command": "relay", "recipients": [USER]},
                     {"command": "dm", "destinationId": USER, "text": "x"}, {"command": "broadcast"},
                     {"command": "broadcast_subscribers", "text": "  "}, {"command": "tagsend", "text": "x"},
                     {"command": "admin_clear_sos"}, {"command": "admin_clear_sos", "node_id": USER, "incident_id": "3"},
                     {"command": "stock_admin", "item_id": "abc"}, {"command": "   ", "sender": USER}):
            with self.assertRaises(self.cmds.CommandPayloadError, msg=str(data)):
                self.run_payload(data)
        self.assertEqual(self.sent, [])

    def test_unknown_action_is_ignored(self):
        self.assertEqual(self.run_payload({"command": "launch_rockets"})[0], "ignored")
        self.assertEqual(self.sent, [])

    def test_tag_send_reaches_tagged_and_temporary_group_members_but_not_blocked(self):
        self.gb_db.upsert_subscriber(OTHER, dict(self.core.subscribers[OTHER], blocked=True))
        self.gb_db.add_temp_group_member("SEARCH2", ADMIN)
        status, details = self.run_payload({"command": "tagsend", "tags": "cert, search2", "text": "\x07Meet at the school"})
        self.assertEqual(details["recipient_count"], 2)
        self.assertEqual({d for d, _ in self.sent}, {USER, ADMIN})
        self.assertTrue(all(t == "\x07[CERT] Meet at the school" for _, t in self.sent))

    def test_tag_send_skips_a_locked_temporary_group(self):
        self.gb_db.add_temp_group_member("SEARCH2", ADMIN)
        self.gb_db.set_temp_group_locked("SEARCH2", True)
        self.assertEqual(self.run_payload({"command": "tagsend", "tags": "SEARCH2", "text": "x"})[1]["recipient_count"], 0)
        self.assertEqual(self.sent, [])

    def test_admin_clear_refuses_a_changed_incident(self):
        self._patch(self.cmds, "handle_sos_clear", lambda *a, **kw: False)
        with self.assertRaises(self.cmds.CommandPayloadError):
            self.run_payload({"command": "admin_clear_sos", "node_id": USER, "incident_id": 7})
        calls = []
        self._patch(self.cmds, "handle_sos_clear", lambda node, **kw: calls.append((node, kw)) or True)
        status, details = self.run_payload({"command": "admin_clear_sos", "node_id": USER, "incident_id": 7,
                                            "requested_by_actor": "ada"})
        self.assertEqual(details["incident_id"], 7)
        self.assertEqual(calls, [(USER, {"admin_clear": True, "incident_id": 7, "actor": "ada"})])

    def test_welfare_start_and_end_name_the_panel_user(self):
        seen = []
        self._patch(self.cmds, "start_welfare_check", lambda by, msg: seen.append(("start", by, msg)) or (5, 12))
        self._patch(self.cmds, "end_welfare_check", lambda by: seen.append(("end", by)) or "done")
        self.assertEqual(self.run_payload({"command": "welfare_start", "requested_by_actor": "ada", "message": "OK?"})[1]["recipients"], 12)
        self.assertEqual(self.run_payload({"command": "welfare_end"})[1]["summary"], "done")
        self.assertEqual(seen, [("start", "MAP:ada", "OK?"), ("end", "MAP:panel")])

    def test_radio_change_refused_is_recorded_not_retried(self):
        radio = importlib.import_module("dispatcher.radio")

        def refuse(data):
            raise radio.RadioChangeRefused("would lock the gateway out")
        self._patch(radio, "handle_command", refuse)
        status, details = self.run_payload({"command": "radio", "op": "set_channel"})
        self.assertEqual((status, details["ok"]), ("processed", False))
        self.assertIn("lock the gateway out", details["result"])
        self._patch(radio, "handle_command", lambda data: "changed")
        self.assertEqual(self.run_payload({"command": "radio", "op": "set_channel"})[1]["result"], "changed")

    def test_vacuum_and_queued_mesh_command(self):
        vacuumed = []
        self._patch(self.gb_db, "vacuum_database", lambda: vacuumed.append(1))
        self.assertEqual(self.run_payload({"command": "maintenance_vacuum_db"})[0], "processed")
        self.assertEqual(vacuumed, [1])
        queued = []
        self._patch(self.core, "enqueue_command", lambda sender, text: queued.append((sender, text)))
        self.assertEqual(self.run_payload({"command": "status", "sender": USER})[1]["sender"], USER)
        self.assertEqual(queued, [(USER, "status")])



class MemberReplyTests(CommandTestBase):
    """Setting changes confirm, unsubscribe asks first, unknown words get no reply."""

    def test_name_keeps_full_name(self):
        self.assertIn("Name set: Una Smith", self.say(USER, "name/Una   Smith"))
        self.assertEqual(self.gb_db.load_subscribers_dict()[USER]["name"], "Una Smith")
        self.assertIn("Name set: " + "x" * 40, self.say(USER, "name " + "x" * 60))
        self.assertIn("Invalid format", self.say(USER, "name/   "))

    def test_unsubscribe_needs_yes(self):
        self.assertIn("unsubscribe yes", self.say(USER, "unsubscribe"))
        self.assertIn(USER, self.gb_db.load_subscribers_dict())
        self.assertIn("Unsubscribed", self.say(USER, "unsubscribe yes"))
        self.assertNotIn(USER, self.gb_db.load_subscribers_dict())
        self.assertIn("not subscribed", self.say("!nobody01", "unsubscribe yes"))

    def test_toggles_confirm(self):
        self.assertIn("Alerts off.", self.say(USER, "alerts off"))
        self.assertIn("Weather on.", self.say(USER, "weather on"))
        self.assertIn("Forecasts off.", self.say(USER, "forecasts off"))

    def test_tagsend_confirms_with_count(self):
        self.core.subscribers[ADMIN]["node_tag_send"] = True
        self.gb_db.upsert_subscriber(ADMIN, self.core.subscribers[ADMIN])
        self.assertIn("Sent to 2 people.", self.say(ADMIN, "tagsend/CERT/Meeting at noon"))

    def test_unknown_words_get_no_reply(self):
        for text in ("he", "thanks", "2", "blah blah"):
            self.assertEqual(self.say(USER, text), "", text)

    def test_number_after_sos_menu_says_how_to_answer(self):
        with self.core.user_interaction_state_lock:
            self.core.user_interaction_state[USER] = "awaiting_sos_choice"
        self._patch(self.gb_db, "count_active_sos_logs", lambda: 2)
        self.assertIn("ACK 2 or RESPONDING 2", self.say(USER, "2"))
        self.assertIn("ACK 3 or RESPONDING 3", self.say(USER, "#3"))
        self.assertEqual(self.say(USER, "he"), "")  # words still get no reply
        self._patch(self.gb_db, "count_active_sos_logs", lambda: 0)
        self.assertEqual(self.say(USER, "2"), "")  # every SOS cleared: no reply
        with self.core.user_interaction_state_lock:
            self.core.user_interaction_state.pop(USER, None)
        self._patch(self.gb_db, "count_active_sos_logs", lambda: 2)
        self.assertEqual(self.say(OTHER, "2"), "")  # never shown the menu: no reply

# Run only the tests above, not the shared base class's own tests again with these stubs.
for _cls in (MeshCommandTests, PanelActionTests, MemberReplyTests):
    for _name in dir(tr.DispatcherReviewTests):
        if _name.startswith("test_") and _name not in _cls.__dict__:
            setattr(_cls, _name, None)
del CommandTestBase, _cls, _name
