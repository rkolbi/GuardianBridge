"""Urgent phone notifications (MESH_URGENT_ALERTS, 2026-12-19): a new life-threatening warning
gets a short notice on Meshtastic's alert port, then the full alert as ordinary text as before."""
import importlib
import sys
import time
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402

TEXT, ALERT = 1, 11


class PortRadio:
    """Fake radio: records the port of each direct message."""

    def __init__(self):
        self.ports, self.texts, self.next_id = [], [], 100

    def sendData(self, data, onResponse=None, **kw):
        self.ports.append(kw.get("portNum"))
        self.texts.append(data.decode())
        self.next_id += 1
        return types.SimpleNamespace(id=self.next_id)

    def sendText(self, text=None, **kw):
        assert "_urgent" not in kw
        self.ports.append("sendText")
        self.texts.append(text)


class UrgentAlertTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        self.weather = importlib.import_module("dispatcher.weather")
        self._patch(self.core, "MIN_SEND_INTERVAL_SECONDS", 0.0)
        self._patch(self.core, "log_channel_message", lambda *a, **kw: None)
        self._patch(self.core, "fatal_radio_failure", lambda reason: None)
        self.addCleanup(setattr, self.core, "iface", None)
        portnums = types.ModuleType("meshtastic.protobuf.portnums_pb2")
        portnums.PortNum = type("PortNum", (), {"TEXT_MESSAGE_APP": TEXT, "PRIVATE_APP": 256, "ALERT_APP": ALERT})
        pkg = sys.modules["meshtastic.protobuf"]
        patcher = mock.patch.object(pkg, "portnums_pb2", portnums, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.dict(sys.modules, {"meshtastic.protobuf.portnums_pb2": portnums})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.radio = self.core.iface = PortRadio()
        self.settings = self.dispatcher.settings
        self._patch(self.settings, "MESH_URGENT_ALERTS", "critical")

    def _send_all(self, age=0):
        for q in (self.core.send_priority_queue, self.core.send_queue):
            while not q.empty():
                job = q.get_nowait()
                job["_queued_at"] -= age
                with mock.patch.object(self.msg, "_pace_after_send"):
                    self.msg._send_one(job, 0)

    # --- which alerts ------------------------------------------------------------------
    def test_which_events_are_urgent(self):
        urgent = lambda event, mode="critical": (self._patch(self.settings, "MESH_URGENT_ALERTS", mode),
                                                 self.weather._is_urgent({"event": event}))[1]
        for event in ("Tornado Warning", "severe thunderstorm warning", "Flash Flood Warning",
                      "Evacuation Immediate", "Emergency Action Notification", "Shelter in Place Warning"):
            self.assertTrue(urgent(event), event)
        for event in ("Tornado Watch", "Winter Storm Warning", "Severe Weather Statement", "Required Weekly Test",
                      "Special Weather Statement", "", "Practice/Demo Warning"):
            self.assertFalse(urgent(event), event)
        self.assertTrue(urgent("Winter Storm Warning", "all"))
        self.assertFalse(urgent("Tornado Watch", "all"))
        self.assertFalse(urgent("Tornado Warning", "off"))

    def test_new_alert_broadcast_marks_only_urgent_events(self):
        sent = []
        self._patch(self.weather, "_broadcast_to_subscribers_with_optional_wait_warning",
                    lambda m, k, **kw: sent.append((m, kw.get("urgent", False))))
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        with open(self.settings.SAME_ALERTS_FILE, "w") as f:
            import json
            json.dump([{"headline": "Tornado Warning until 5 PM (NOAA Weather Radio)", "event": "Tornado Warning",
                        "expires": future, "source": "NOAA Weather Radio"},
                       {"headline": "Flood Watch until 9 PM (NOAA Weather Radio)", "event": "Flood Watch",
                        "expires": future, "source": "NOAA Weather Radio"}], f)
        self.weather.handle_new_alert_broadcast()
        self.assertEqual(sorted((("Tornado" in m), u) for m, u in sent),
                         [(False, None), (True, "\u26a0\ufe0f URGENT: Tornado Warning. Details follow.")])

    # --- how it is sent -------------------------------------------------------------------
    def test_notice_then_the_full_alert_as_ordinary_text(self):
        self._set_subscribers({"!a": {"alerts": True}, "!b": {"alerts": True}, "!c": {"alerts": False}})
        self.msg.broadcast_to_subscribers("Tornado Warning until 5 PM", "alerts", priority=True,
                                          urgent="URGENT: Tornado Warning. Details follow.")
        self._send_all()
        sent = list(zip(self.radio.ports, self.radio.texts))
        self.assertEqual(sorted(sent), sorted([(ALERT, "URGENT: Tornado Warning. Details follow."),
                                               (TEXT, "Tornado Warning until 5 PM")] * 2))
        self.assertEqual([p for p, _ in sent][:2], [ALERT, TEXT])   # the notice comes first
        self.assertEqual(self.gb_db.mesh_ack_count(), 2)            # only the full alerts wait for ACKs

    def test_ordinary_sends_have_no_notice(self):
        self._set_subscribers({"!a": {"alerts": True}})
        self.msg.broadcast_to_subscribers("Tornado Warning reminder", "alerts", priority=True)
        self._send_all()
        self.assertEqual(self.radio.ports, [TEXT])

    def test_a_held_up_notice_is_dropped_but_the_alert_still_goes(self):
        self._set_subscribers({"!a": {"alerts": True}})
        self.msg.broadcast_to_subscribers("Tornado Warning", "alerts", priority=True, urgent="URGENT: Tornado Warning.")
        self._send_all(age=self.msg.URGENT_MAX_AGE_SECONDS + 5)
        self.assertEqual(list(zip(self.radio.ports, self.radio.texts)), [(TEXT, "Tornado Warning")])
        self.assertEqual(self.gb_db.count_outgoing_mesh(), 1)   # the alert awaits its ACK; the notice is gone

    def test_the_notice_is_never_retried(self):
        class Broken(PortRadio):
            def sendData(self, data, onResponse=None, **kw):
                if kw.get("portNum") == ALERT:
                    raise OSError("radio busy")
                return super().sendData(data, onResponse, **kw)
        self.radio = self.core.iface = Broken()
        self._set_subscribers({"!a": {"alerts": True}})
        self.msg.broadcast_to_subscribers("Tornado Warning", "alerts", priority=True, urgent="URGENT: Tornado Warning.")
        self._send_all()
        self.assertEqual(self.radio.ports, [TEXT])
        self.assertEqual(self.gb_db.count_failed_dm_queue(), 0)

# Run only this file's tests, not the base class's again.
for _name in dir(tr.DispatcherReviewTests):
    if _name.startswith("test") and _name not in UrgentAlertTests.__dict__:
        setattr(UrgentAlertTests, _name, None)


if __name__ == "__main__":
    unittest.main()
