"""SUPPRESS / UNSUPPRESS: a member stops the repeats of the weather alerts active now."""
import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402

WIND = "Wind Advisory issued December 11 at 10:52PM CST until December 12 at 12:00PM CST by NWS"
WIND_REISSUE = "Wind Advisory issued December 12 at 3:40AM CST until December 12 at 6:00PM CST by NWS"
FLOOD = "Flood Watch issued December 12 at 4:10AM CST until December 13 at 6:00AM CST by NWS"


class AlertSuppressTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.settings = self.dispatcher.settings
        self.out = []  # (text, destination) for every DM queued
        record = lambda text, **kw: self.out.append((text, kw.get("destinationId")))  # noqa: E731
        self._patch(self.msg, "send_meshtastic_message", record)
        self._patch(self.weather, "send_meshtastic_message", record)
        self._patch(self.commands, "send_meshtastic_message", record)
        self.core.broadcasted_alert_headlines.clear()
        self.core.alert_suppressed.clear()
        self.core.dispatcher_state.pop("alert_suppressed", None)
        self.core.dispatcher_state.pop("last_nws_alert_reminder", None)
        sub = {"alerts": True, "weather": False, "scheduled_daily_forecast": False, "blocked": False}
        self._set_subscribers({"!ann": dict(sub, name="Ann"), "!bob": dict(sub, name="Bob")})
        self.now = datetime.now(self.core.local_tz).replace(minute=0, second=0, microsecond=0)

    def _alerts(self, *pairs):
        future = (datetime.now(timezone.utc) + timedelta(hours=6)).isoformat()
        with open(self.settings.WEATHER_ALERTS_FILE, "w") as f:
            json.dump([{"headline": h, "event": e, "expires": future} for h, e in pairs], f)

    def _to(self, node, contains):
        return [t for t, d in self.out if d == node and contains in t]

    def _remind(self):
        self.core.alert_sent_at.clear()  # every active alert is due
        self.core.dispatcher_state.pop("last_nws_alert_reminder", None)
        self.weather.handle_nws_alert_broadcasts(self.now)

    def _cmd(self, node, text):
        self.commands.handle_meshtastic_command(node, text)
        return self.out[-1][0]

    def test_suppress_stops_repeats_for_that_member_only(self):
        self._alerts((WIND, "Wind Advisory"))
        self.weather.handle_new_alert_broadcast()
        self.assertTrue(self._to("!ann", "Wind Advisory issued") and self._to("!bob", "Wind Advisory issued"))
        reply = self._cmd("!ann", "suppress")
        self.assertIn("Repeats stopped for: Wind Advisory", reply)
        self.out.clear()
        self._remind()
        self.assertEqual(self._to("!ann", "Wind Advisory issued"), [])
        self.assertEqual(len(self._to("!bob", "Wind Advisory issued")), 1)

    def test_new_alert_still_reaches_member_and_can_be_suppressed_separately(self):
        self._alerts((WIND, "Wind Advisory"))
        self.weather.handle_new_alert_broadcast()
        self._cmd("!ann", "SUPPRESS")
        self.out.clear()
        self._alerts((WIND, "Wind Advisory"), (FLOOD, "Flood Watch"))
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(len(self._to("!ann", "Flood Watch")), 1)  # first send reaches everyone
        self.out.clear()
        self._remind()
        self.assertEqual(self._to("!ann", "Wind Advisory issued"), [])
        self.assertEqual(len(self._to("!ann", "Flood Watch")), 1)  # not suppressed yet
        self._cmd("!ann", "suppress")
        self.out.clear()
        self._remind()
        self.assertEqual(self._to("!ann", "issued"), [])

    def test_member_told_once_when_suppressed_alert_ends(self):
        self._alerts((WIND, "Wind Advisory"))
        self.weather.handle_new_alert_broadcast()
        self._cmd("!ann", "suppress")
        self.out.clear()
        self._alerts()  # ended
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(self._to("!ann", "Ended"), ["✅ Ended: Wind Advisory is no longer in effect."])
        self.assertEqual(self._to("!bob", "Ended"), [])  # Bob kept getting the repeats
        self.assertEqual(self.core.alert_suppressed, {})
        self.out.clear()
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(self.out, [])  # only once

    def test_reissue_is_a_new_alert_not_an_end(self):
        self._alerts((WIND, "Wind Advisory"))
        self.weather.handle_new_alert_broadcast()
        self._cmd("!ann", "suppress")
        self.out.clear()
        self._alerts((WIND_REISSUE, "Wind Advisory"))
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(self._to("!ann", "Ended"), [])
        self.assertEqual(len(self._to("!ann", "3:40AM")), 1)
        self.assertEqual(self.core.alert_suppressed, {})

    def test_unsuppress_turns_repeats_back_on(self):
        self._alerts((WIND, "Wind Advisory"))
        self.weather.handle_new_alert_broadcast()
        self._cmd("!ann", "suppress")
        self.assertIn("Repeats back on for: Wind Advisory", self._cmd("!ann", "unsuppress"))
        self.assertEqual(self._cmd("!ann", "unsuppress"), f"{self.core.PREFIX_BOT_RESPONSE} No alert repeats are stopped for you.")
        self.out.clear()
        self._remind()
        self.assertEqual(len(self._to("!ann", "Wind Advisory issued")), 1)

    def test_suppression_survives_a_restart(self):
        self._alerts((WIND, "Wind Advisory"))
        self.weather.handle_new_alert_broadcast()
        self._cmd("!ann", "suppress")
        saved = json.load(open(self.settings.DISPATCHER_STATE_FILE))["alert_suppressed"]
        self.assertEqual(saved, {WIND: {"event": "Wind Advisory", "nodes": ["!ann"]}})
        self.core.alert_suppressed.clear()
        self.core.dispatcher_state.clear()
        self.core.dispatcher_state.update(json.load(open(self.settings.DISPATCHER_STATE_FILE)))
        with self.core.broadcasted_alert_lock:
            self.core.restore_alert_suppressed()  # what the dispatcher runs at start-up
        self.out.clear()
        self._remind()
        self.assertEqual(self._to("!ann", "Wind Advisory issued"), [])

    def test_replies_when_nothing_to_suppress_or_not_subscribed(self):
        self._alerts()
        self.weather.handle_new_alert_broadcast()
        self.assertIn("No weather alert is active now", self._cmd("!ann", "suppress"))
        self.core.subscribers["!bob"]["alerts"] = False
        self.assertIn("not getting weather alerts", self._cmd("!bob", "suppress"))


for _name in [n for n in dir(tr.DispatcherReviewTests) if n.startswith("test_")]:
    if _name not in AlertSuppressTests.__dict__:
        setattr(AlertSuppressTests, _name, None)


if __name__ == "__main__":
    unittest.main()
