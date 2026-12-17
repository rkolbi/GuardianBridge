"""Community stock: offers, needs, reservations, handovers, expiry, privacy and safety."""
import importlib
import os
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402


class StockTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.stock = importlib.import_module("dispatcher.stock")
        self.settings = self.dispatcher.settings
        self.settings.STOCK_ENABLED = True
        self.settings.STOCK_RESERVE_HOURS = 4
        self.settings.STOCK_OFFER_HOURS = 24
        self.settings.STOCK_NEED_HOURS = 72
        self.settings.STOCK_BORROW_DAYS = 7
        self.settings.STOCK_MODE_TIMEOUT_MINUTES = 10
        self.out = []  # (destination, text, priority)
        record = lambda text, **kw: self.out.append((kw.get("destinationId"), text, kw.get("priority")))
        self._patch(self.stock, "send_meshtastic_message", record)
        self._patch(self.commands, "send_meshtastic_message", record)
        self._set_subscribers({
            "!ann": {"name": "Ann", "address": {"street": "12 Oak St"}, "phone_1": "555-0101"},
            "!bob": {"name": "Bob"},
            "!cy": {"name": "Cy"},
            "!adm": {"name": "Ada", "tags": ["ADMIN"]},
            "!blk": {"name": "Blocked", "blocked": True},
        })

    # --- helpers ---------------------------------------------------------------
    def send(self, sender, text):
        """A DM arrives: route it like the radio does, then run every queued command."""
        self.msg._route_incoming_command(sender, text)
        for queued_sender, queued_text, _ in self._drain(self.core.command_queue):
            handler, args = self.commands.get_command_handler(queued_text)
            handler(queued_sender, *args)

    def to(self, node_id):
        texts = [t for d, t, _ in self.out if d == node_id]
        return "\n".join(texts)

    def clear(self):
        self.out.clear()

    def offer(self, sender, line):
        self.send(sender, f"stock offer/{line}")
        return int(self.to(sender).split("Listed #")[1].split()[0])

    # --- tests -------------------------------------------------------------------
    def test_offer_reserve_claim_return_borrowed_item(self):
        item = self.offer("!ann", "portable generator/borrow/North shelter/8h/bring fuel")
        self.assertIn("(borrow)", self.to("!ann"))
        self.clear()
        self.send("!bob", "stock available")
        listing = self.to("!bob")
        self.assertIn(f"#{item} portable generator (borrow) - North shelter", listing)
        self.assertNotIn("Ann", listing)  # owners are not named in public listings
        self.assertNotIn("bring fuel", listing)  # pickup notes only after reserving
        self.clear()
        self.send("!bob", f"stock reserve {item}")
        bob = self.to("!bob")
        self.assertIn("reserved for you until", bob)
        self.assertIn("Owner: Ann (!ann)", bob)
        self.assertIn("Pickup: bring fuel", bob)
        self.assertNotIn("12 Oak St", bob)  # never the home address
        self.assertNotIn("555-0101", bob)
        self.assertIn("reserved by Bob (!bob)", self.to("!ann"))
        self.clear()
        self.send("!cy", f"stock reserve {item}")
        self.assertIn("no longer available", self.to("!cy"))
        self.send("!cy", f"stock claim {item}")
        self.assertIn("Only the person holding", self.to("!cy"))
        self.clear()
        self.send("!bob", f"stock claim {item}")
        self.assertIn("pickup confirmed", self.to("!bob"))
        self.assertIn("Return by", self.to("!ann"))
        row = self.stock.get_item(item)
        self.assertEqual(row["status"], "claimed")
        self.assertGreater(row["return_by"], time.time() + 6 * 86400)
        self.clear()
        self.send("!bob", "stock mine")
        self.assertIn(f"Borrowed #{item}", self.to("!bob"))
        self.send("!ann", "stock mine")
        self.assertIn(f"Lent #{item}", self.to("!ann"))
        self.clear()
        self.send("!ann", f"stock return {item}")
        self.assertEqual(self.stock.get_item(item)["status"], "returned")
        self.assertIn("marked returned by Ann", self.to("!bob"))

    def test_cannot_reserve_own_and_only_one_reservation_wins(self):
        item = self.offer("!ann", "10 gal water")
        ok, msg = self.stock.reserve("!ann", item)
        self.assertFalse(ok)
        self.assertIn("own offer", msg)
        ok_bob, _ = self.stock.reserve("!bob", item)
        ok_cy, _ = self.stock.reserve("!cy", item)
        self.assertEqual((ok_bob, ok_cy), (True, False))
        with self.gb_db._conn() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM stock_reservations WHERE stock_item_id = ?", (item,)).fetchone()[0], 1)

    def test_release_makes_item_available_again(self):
        item = self.offer("!ann", "camp stove")
        self.stock.reserve("!bob", item)
        self.clear()
        self.send("!bob", f"stock release {item}")
        self.assertEqual(self.stock.get_item(item)["status"], "available")
        self.assertIn("released #", self.to("!ann"))

    def test_reservation_and_listing_expiry(self):
        item = self.offer("!ann", "tarp")
        self.stock.reserve("!bob", item)
        self.clear()
        later = datetime.fromtimestamp(time.time() + 5 * 3600, self.core.local_tz)
        self.stock.run_stock_tasks(later)
        self.assertEqual(self.stock.get_item(item)["status"], "available")
        self.assertIn("expired", self.to("!bob"))
        self.assertIn("expired", self.to("!ann"))
        self.clear()
        much_later = datetime.fromtimestamp(time.time() + 30 * 3600, self.core.local_tz)
        self.stock.run_stock_tasks(much_later)
        self.assertEqual(self.stock.get_item(item)["status"], "expired")
        self.assertIn("expired unreserved", self.to("!ann"))
        self.send("!bob", f"stock reserve {item}")
        self.assertIn("no longer available", self.to("!bob"))

    def test_step_by_step_offer_in_stock_mode(self):
        self.send("!ann", "stock")
        self.assertIn("Stock mode on", self.to("!ann"))
        self.send("!ann", "offer")
        self.assertIn("What are you offering?", self.to("!ann"))
        self.send("!ann", "Weather radio")  # 'weather' is also a command: the question gets the answer
        self.send("!ann", "2")
        self.send("!ann", "Community Hub")
        self.send("!ann", "tonight")
        self.send("!ann", "skip")
        self.assertIn("Listed #", self.to("!ann"))
        item = int(self.to("!ann").split("Listed #")[1].split()[0])
        row = self.stock.get_item(item)
        self.assertEqual((row["description"], row["offer_type"], row["location_label"], row["notes"]),
                         ("Weather radio", "borrow", "Community Hub", ""))
        self.assertTrue(self.gb_db.get_subscriber("!ann").get("weather", True) is not False)  # not toggled
        # Still in stock mode: short words work, then EXIT.
        self.clear()
        self.send("!bob", "stock")
        self.send("!bob", f"reserve {item}")
        self.assertIn("reserved for you", self.to("!bob"))
        self.send("!bob", "exit")
        self.assertIn("Left stock mode", self.to("!bob"))
        self.clear()
        self.send("!bob", "available")  # no longer in stock mode: not a stock command
        self.assertNotIn("Available community stock", self.to("!bob"))

    def test_sos_and_help_are_never_captured_by_stock_mode(self):
        self.send("!ann", "stock offer")
        self.msg._route_incoming_command("!ann", "SOS fire in kitchen")
        queued = self._drain(self.core.command_queue)
        self.assertEqual([q[1] for q in queued], ["SOS fire in kitchen"])
        self.msg._route_incoming_command("!ann", "help")
        self.assertEqual([q[1] for q in self._drain(self.core.command_queue)], ["help"])
        self.msg._route_incoming_command("!ann", "OK")
        self.assertEqual([q[1] for q in self._drain(self.core.command_queue)], ["OK"])

    def test_stock_messages_use_the_normal_queue(self):
        item = self.offer("!ann", "blankets")
        self.stock.reserve("!bob", item)
        self.assertTrue(self.out)
        self.assertTrue(all(priority is False for _, _, priority in self.out))

    def test_needs_and_matching(self):
        self.send("!cy", "stock need/infant formula/East shelter")
        self.assertIn("Request #", self.to("!cy"))
        need = int(self.to("!cy").split("Request #")[1].split()[0])
        self.clear()
        item = self.offer("!ann", "Infant formula, 2 cans/share/Main supply room")
        self.assertIn(f"Offer for your request #{need}", self.to("!cy"))
        self.assertIn(f"STOCK RESERVE {item}", self.to("!cy"))
        self.assertIn("1 member(s) asking", self.to("!ann"))
        self.clear()
        self.stock.reserve("!bob", item)
        self.stock.release("!bob", item)  # available again: Cy is not told twice
        self.assertNotIn("Offer for your request", self.to("!cy"))
        # A new need is answered with what is already on offer.
        self.clear()
        self.send("!bob", "stock need/formula")
        self.assertIn(f"#{item} Infant formula", self.to("!bob"))
        self.send("!adm", "stock needs")
        self.assertIn(f"#{need} infant formula - East shelter", self.to("!adm"))

    def test_blocked_members_are_left_out(self):
        self.stock.create_item("!blk", "offer", "free puppies", "share", "", "", None)
        self.clear()
        self.send("!bob", "stock available")
        self.assertNotIn("puppies", self.to("!bob"))
        self.send("!blk", "stock available")  # blocked users' messages are ignored
        self.assertEqual(self.to("!blk"), "")
        need = self.stock.create_item("!blk", "need", "water", "", "", "", None)
        self.offer("!ann", "water jugs")
        self.assertEqual(self.to("!blk"), "")  # no match notice to a blocked member
        self.assertFalse(self.stock.reserve("!bob", need)[0])
        # A member blocked after listing gets no further notices.
        item = self.offer("!cy", "lantern")
        self.stock.reserve("!bob", item)
        with self.core.subscribers_lock:
            self.core.subscribers["!cy"]["blocked"] = True
        self.clear()
        self.stock.release("!bob", item)
        self.assertEqual(self.to("!cy"), "")

    def test_non_subscriber_and_disabled(self):
        self.send("!stranger", "stock available")
        self.assertIn("SUBSCRIBE first", self.to("!stranger"))
        self.settings.STOCK_ENABLED = False
        self.send("!ann", "stock available")
        self.assertEqual(self.to("!ann"), "")  # turned off: an unknown word, no answer

    def test_turned_off_stock_does_not_exist_for_members(self):
        self.addCleanup(setattr, self.core, "lora_params", None)
        airtime = importlib.import_module("dispatcher.airtime")
        item = self.offer("!ann", "water jugs")
        self.send("!bob", "stock")  # Bob is in stock mode
        self.assertIsNotNone(self.stock.in_stock_mode("!bob"))
        self.settings.STOCK_ENABLED = False
        self.clear()
        for text in ("stock", "STOCK AVAILABLE", f"stock reserve {item}", "stock offer/rope", "available", f"reserve {item}"):
            self.send("!bob", text)
        self.assertEqual(self.to("!bob"), "")
        self.assertEqual(self.stock.get_item(item)["status"], "available")
        self.send("!bob", "? more")
        self.assertNotIn("stock", self.to("!bob").lower())
        self.clear()
        self.core.lora_params = airtime.params_for("LONG_SLOW")
        self.send("!bob", "?")
        self.assertIn("? more", self.to("!bob"))
        self.assertNotIn("stock", self.to("!bob").lower())
        self.assertEqual(self.stock.admin_action("remove", item, "op"), (False, "community stock is turned off"))
        self.assertIsNone(self.stock.cmd_stock("!bob", "available"))  # last line of defence: silent too
        # back on: everything is still there and the help offers it again
        self.settings.STOCK_ENABLED = True
        self.clear()
        self.send("!bob", "?")
        self.assertIn("stock", self.to("!bob"))
        self.clear()
        self.send("!bob", "stock available")
        self.assertIn(f"#{item} water jugs", self.to("!bob"))

    def test_switch_takes_effect_without_restart(self):
        import shutil
        import tempfile
        env = Path(tempfile.mkdtemp(prefix="gb-stock-env-")) / ".env"
        self.addCleanup(shutil.rmtree, env.parent, ignore_errors=True)
        self._patch(self.stock, "_env_seen", {"mtime": None})
        self.send("!bob", "stock")
        self.assertIsNotNone(self.stock.in_stock_mode("!bob"))
        env.write_text('LATITUDE=1\nSTOCK_ENABLED="False"\n')  # as MAP writes it
        self.stock.refresh_enabled_setting(str(env))
        self.assertFalse(self.settings.STOCK_ENABLED)
        self.assertIsNone(self.stock.get_session("!bob"))  # stock mode ended
        env.write_text("LATITUDE=1\nSTOCK_ENABLED=True\n")
        os.utime(env, ns=(time.time_ns() + 10**9, time.time_ns() + 10**9))
        self.stock.refresh_enabled_setting(str(env))
        self.assertTrue(self.settings.STOCK_ENABLED)
        env.write_text("LATITUDE=1\n")  # key missing: on, the default
        os.utime(env, ns=(time.time_ns() + 2 * 10**9, time.time_ns() + 2 * 10**9))
        self.stock.refresh_enabled_setting(str(env))
        self.assertTrue(self.settings.STOCK_ENABLED)
        self.stock.refresh_enabled_setting(str(env.with_name("missing")))  # unreadable: unchanged, no error
        self.assertTrue(self.settings.STOCK_ENABLED)
        src = (Path(__file__).resolve().parent.parent / "dispatcher" / "stock.py").read_text()
        body = src[src.index("def run_stock_tasks"):]
        self.assertLess(body.index("refresh_enabled_setting()"), body.index("if not enabled():"))

    def test_finished_listings_are_deleted_after_the_history_period(self):
        self.settings.STOCK_HISTORY_DAYS = 90
        self._patch(self.stock, "_last_history_prune", 0)
        ids = {}
        for name in ("old gift", "old loan", "old expired", "new expired", "open offer"):
            self.clear()
            ids[name] = self.offer("!ann", name)
        self.assertEqual(len(set(ids.values())), 5)
        now_ts = int(time.time())
        old, recent = now_ts - 100 * 86400, now_ts - 10 * 86400
        with self.gb_db._conn() as conn:
            rows = {"old gift": ("claimed", "give", old), "old loan": ("claimed", "borrow", old),
                    "old expired": ("expired", "share", old), "new expired": ("expired", "share", recent)}
            for name, (status, kind, ts) in rows.items():
                conn.execute("UPDATE stock_items SET status = ?, offer_type = ?, updated_at = ? WHERE id = ?", (status, kind, ts, ids[name]))
            conn.execute("INSERT INTO stock_matches (need_id, offer_id, notified_at) VALUES (?, ?, ?)", (999, ids["old gift"], old))
            conn.execute("INSERT INTO stock_reservations (stock_item_id, reserver_node_id, status, reserved_at, expires_at) "
                         "VALUES (?, '!bob', 'claimed', ?, ?)", (ids["old gift"], old, old))
        self.stock.run_stock_tasks(datetime.fromtimestamp(now_ts, self.core.local_tz))
        left = {name for name, item_id in ids.items() if self.stock.get_item(item_id)}
        self.assertEqual(left, {"old loan", "new expired", "open offer"})  # an item still out on loan is kept
        with self.gb_db._conn() as conn:
            for table, column in (("stock_events", "stock_item_id"), ("stock_reservations", "stock_item_id"), ("stock_matches", "offer_id")):
                n = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {column} IN (?, ?)", (ids["old gift"], ids["old expired"])).fetchone()[0]
                self.assertEqual(n, 0, table)
        self.settings.STOCK_HISTORY_DAYS = 0  # 0 keeps everything
        self._patch(self.stock, "_last_history_prune", 0)
        with self.gb_db._conn() as conn:
            conn.execute("UPDATE stock_items SET status = 'expired', updated_at = ? WHERE id = ?", (old, ids["new expired"]))
            self.assertEqual(self.stock.prune_history(conn, now_ts), 0)

    def test_owner_and_operator_removal(self):
        item = self.offer("!ann", "chainsaw help/service")
        self.stock.reserve("!bob", item)
        self.clear()
        self.send("!cy", f"stock remove {item}")
        self.assertIn("not yours", self.to("!cy"))
        self.send("!adm", f"stock remove {item}")
        self.assertEqual(self.stock.get_item(item)["status"], "removed")
        self.assertIn("removed by an operator", self.to("!ann"))
        self.assertIn("withdrawn by an operator", self.to("!bob"))

    def test_map_operator_override_via_command_job(self):
        item = self.offer("!ann", "first aid kit")
        self.stock.reserve("!bob", item)
        self.clear()
        status, details = self.commands._execute_command_payload(
            {"command": "stock_admin", "op": "claim", "item_id": item, "requested_by_actor": "admin"}, "test")
        self.assertEqual(status, "processed")
        self.assertTrue(details["ok"])
        self.assertEqual(self.stock.get_item(item)["status"], "claimed")
        self.assertIn("recorded by an operator", self.to("!ann"))
        with self.gb_db._conn() as conn:
            actions = [r[0] for r in conn.execute("SELECT action FROM stock_events WHERE stock_item_id = ? ORDER BY id", (item,))]
        self.assertEqual(actions, ["created", "reserved", "claimed"])

    def test_stock_command_inside_tag_channel_is_not_sent_to_the_group(self):
        node = self.gb_db.get_node_status("!ann") or {}
        node["active_tag_channel"] = "CERT"
        self.gb_db.upsert_node_status("!ann", node)
        self.msg._route_incoming_command("!ann", "stock offer/rope/share")
        self.assertEqual([q[1] for q in self._drain(self.core.command_queue)], ["stock offer/rope/share"])

    def test_parse_duration_and_matching(self):
        now = 1_800_000_000
        self.assertEqual(self.stock.parse_duration("8h", now), now + 8 * 3600)
        self.assertEqual(self.stock.parse_duration("2d", now), now + 2 * 86400)
        self.assertEqual(self.stock.parse_duration("6", now), now + 6 * 3600)
        self.assertEqual(self.stock.parse_duration("90d", now), now + 30 * 86400)  # capped
        self.assertIsNone(self.stock.parse_duration("soonish", now))
        self.assertTrue(self.stock.matches("diapers size 4", "Diaper pack"))
        self.assertFalse(self.stock.matches("need a box", "box of nails"))  # filler words do not match
        self.assertFalse(self.stock.matches("generator", "water"))

    def test_replies_fit_a_mesh_message(self):
        for n in range(9):
            self.offer("!ann", f"item number {n} with a fairly long description text/share/Somewhere far away")
        self.clear()
        self.send("!bob", "stock available")
        texts = [t for d, t, _ in self.out if d == "!bob"]
        self.assertTrue(all(len(t.encode()) <= self.settings.MAX_MESH_TEXT_LEN for t in texts))
        self.assertIn("more: STOCK AVAILABLE 2", "\n".join(texts))

    # --- refinements ---------------------------------------------------------------
    def at(self, seconds_from_now):
        return datetime.fromtimestamp(time.time() + seconds_from_now, self.core.local_tz)

    def test_reservation_reminder_once_before_it_ends(self):
        item = self.offer("!ann", "propane tank")
        self.stock.reserve("!bob", item)
        self.clear()
        self.stock.run_stock_tasks(self.at(3 * 3600))  # 1 h left: no reminder yet
        self.assertEqual(self.to("!bob"), "")
        self.stock.run_stock_tasks(self.at(3 * 3600 + 40 * 60))  # 20 min left
        self.assertIn("Reminder: your hold on", self.to("!bob"))
        self.clear()
        self.stock.run_stock_tasks(self.at(3 * 3600 + 45 * 60))
        self.assertEqual(self.to("!bob"), "")  # only once

    def test_overdue_borrowed_item_told_once_and_operator_can_close(self):
        item = self.offer("!ann", "ladder/borrow")
        self.stock.reserve("!bob", item)
        self.stock.claim("!bob", item)
        self.clear()
        self.stock.run_stock_tasks(self.at(8 * 86400))
        self.assertIn("was due back", self.to("!bob"))
        self.assertIn("is overdue", self.to("!ann"))
        self.clear()
        self.stock.run_stock_tasks(self.at(9 * 86400))
        self.assertEqual(self.to("!bob") + self.to("!ann"), "")
        self.assertFalse(self.stock.mark_lost("!ann", item)[0])  # members cannot
        ok, _ = self.stock.admin_action("lost", item, "admin")
        self.assertTrue(ok)
        self.assertEqual(self.stock.get_item(item)["status"], "lost")
        self.assertIn("not returned", self.to("!ann"))

    def test_pickup_closes_the_matching_request(self):
        self.send("!bob", "stock need/diapers size 4")
        need = int(self.to("!bob").split("Request #")[1].split()[0])
        item = self.offer("!ann", "Diaper pack")
        self.stock.reserve("!bob", item)
        self.clear()
        self.send("!bob", f"stock claim {item}")
        self.assertIn(f"Your request #{need} is marked done", self.to("!bob"))
        self.assertEqual(self.stock.get_item(need)["status"], "fulfilled")

    def test_have_tells_the_requester_once(self):
        self.send("!cy", "stock need/ride to clinic/East shelter")
        need = int(self.to("!cy").split("Request #")[1].split()[0])
        self.clear()
        self.send("!bob", f"stock have {need}")
        self.assertIn("Told Cy (!cy)", self.to("!bob"))
        self.assertIn("Where: East shelter", self.to("!bob"))
        self.assertIn("Bob (!bob) can help with your request", self.to("!cy"))
        self.clear()
        self.send("!bob", f"stock have {need}")
        self.assertEqual(self.to("!cy"), "")  # not repeated
        self.send("!cy", f"stock have {need}")
        self.assertIn("your own request", self.to("!cy"))

    def test_renew_expired_and_returned_listings(self):
        item = self.offer("!ann", "tent/borrow")
        self.stock.run_stock_tasks(self.at(25 * 3600))
        self.assertEqual(self.stock.get_item(item)["status"], "expired")
        self.clear()
        self.send("!ann", "stock mine")
        self.assertIn(f"STOCK RENEW {item}", self.to("!ann"))
        self.send("!bob", f"stock renew {item}")
        self.assertIn("not yours", self.to("!bob"))
        self.send("!ann", f"stock renew {item} 2d")
        row = self.stock.get_item(item)
        self.assertEqual(row["status"], "available")
        self.assertGreater(row["available_until"], time.time() + 47 * 3600)
        self.stock.reserve("!bob", item)
        self.stock.claim("!bob", item)
        self.stock.mark_returned("!bob", item)
        ok, _ = self.stock.renew("!ann", item)
        self.assertTrue(ok)
        self.assertIsNone(self.stock.get_item(item)["return_by"])

    def test_restricted_words_are_refused(self):
        self.settings.STOCK_RESTRICTED_WORDS = ["firearm", "ammunition"]
        self.send("!ann", "stock offer/Firearms cleaning kit")
        self.assertIn("cannot be listed", self.to("!ann"))
        self.assertEqual(self.stock.list_items("offer", ("available",)), [])
        self.send("!ann", "stock offer")
        self.send("!ann", "box of ammunition")
        self.assertIn("cannot be listed", self.to("!ann"))
        self.send("!bob", "stock need/ammunition")
        self.assertIn("cannot be requested", self.to("!bob"))
        self.settings.STOCK_RESTRICTED_WORDS = []

    def test_own_offers_are_marked(self):
        item = self.offer("!ann", "rope")
        self.clear()
        self.send("!ann", "stock available")
        self.assertRegex(self.to("!ann"), rf"#{item} rope.*\(yours\)")
        self.send("!bob", "stock available")
        self.assertNotIn("(yours)", self.to("!bob"))
