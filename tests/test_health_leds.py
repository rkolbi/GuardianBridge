"""MAP health lights (www/map-items/health_leds.php): each light's colour and text for the
gateway states an operator must be able to read at a glance."""
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LIB = REPO / "www" / "map-items" / "health_leds.php"


def iso(seconds_ago=0):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat()


@unittest.skipUnless(shutil.which("php"), "php not installed")
class HealthLedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name)
        (self.data / "weather_current.json").write_text("{}")
        (self.data / "restore_drill.json").write_text(json.dumps({"ok": True, "at": iso(3600)}))

    def healthy(self, **health):
        h = {
            "internet": "up", "internet_since": iso(7200),
            "radio_last_rx": iso(60), "radio_rx_alert": False,
            "noaa_receiver": {"state": "listening", "frequency_mhz": 162.525},
            "email": {"configured": True, "send_failures": 0, "receive_failures": 0, "oldest_waiting_mins": 0},
            "last_backup": {"local": iso(1800)},
        }
        h.update(health)
        return {"last_update": iso(10), "radio_connected": True, "health": h}

    def leds(self, status, maintenance=None):
        code = ("require $argv[1]; $in = json_decode(file_get_contents('php://stdin'), true);"
                " echo json_encode(gb_health_leds($argv[2], $in['status'], $in['maintenance']));")
        out = subprocess.run(["php", "-r", code, str(LIB), str(self.data)], input=json.dumps(
            {"status": status, "maintenance": maintenance}), capture_output=True, text=True, timeout=30, check=True)
        return {l["key"]: l for l in json.loads(out.stdout)}

    def test_all_well_is_all_green_in_order(self):
        leds = self.leds(self.healthy())
        self.assertEqual(list(leds), ["dispatcher", "radio", "mesh", "internet", "noaa", "email", "weather", "backups"])
        self.assertEqual({k: l["state"] for k, l in leds.items()}, {k: "ok" for k in leds})
        self.assertEqual(leds["internet"]["value"], "UP")
        self.assertEqual(leds["internet"]["label"], "Internet")
        self.assertEqual(leds["noaa"]["label"], "NOAA Weather Radio")
        self.assertEqual(leds["noaa"]["value"], "162.525 MHz")
        self.assertEqual((leds["noaa"]["tab"], leds["noaa"]["target"]), ("radio", "radio-noaa-card"))

    def test_internet_down(self):
        led = self.leds(self.healthy(internet="down", internet_since=iso(3 * 3600)))["internet"]
        self.assertEqual((led["state"], led["value"]), ("bad", "DOWN"))
        self.assertIn("since 3 h ago", led["detail"])
        self.assertIn("SOS, mesh and NOAA Weather Radio still work", led["detail"])

    def test_noaa_receiver_states(self):
        cases = {"absent": ("warn", "No receiver"), "scanning": ("warn", "Scanning"), "disabled": ("off", "Off"),
                 "error": ("bad", "Error"), "stopped": ("bad", "Not running")}
        for state, expected in cases.items():
            led = self.leds(self.healthy(noaa_receiver={"state": state}))["noaa"]
            self.assertEqual((led["state"], led["value"]), expected, state)

    def test_stopped_dispatcher_greys_what_it_reports(self):
        status = self.healthy()
        status["last_update"] = iso(600)
        leds = self.leds(status)
        self.assertEqual((leds["dispatcher"]["state"], leds["dispatcher"]["value"]), ("bad", "Stopped"))
        for key in ("radio", "mesh", "internet", "noaa", "email"):
            self.assertEqual((leds[key]["state"], leds[key]["value"]), ("off", "Unknown"), key)  # old news, not green

    def test_planned_restart_is_amber_not_red(self):
        status = self.healthy()
        status["last_update"] = iso(600)
        led = self.leds(status, {"kind": "restart", "text": "Dispatcher restart requested from MAP", "expect": "back in a minute"})["dispatcher"]
        self.assertEqual((led["state"], led["value"]), ("warn", "Restarting"))
        led = self.leds(status, {"kind": "firmware", "text": "Radio firmware update in progress", "expect": ""})["dispatcher"]
        self.assertEqual((led["state"], led["value"]), ("warn", "Radio update"))

    def test_radio_mesh_email_and_backups_problems(self):
        status = self.healthy(radio_rx_alert=True, radio_last_rx=iso(3 * 3600),
                              email={"configured": True, "send_failures": 2, "receive_failures": 0})
        status["radio_connected"] = False
        leds = self.leds(status)
        self.assertEqual((leds["radio"]["state"], leds["radio"]["value"]), ("bad", "Not connected"))
        self.assertEqual((leds["mesh"]["state"], leds["mesh"]["value"]), ("bad", "Silent"))
        self.assertEqual((leds["email"]["state"], leds["email"]["value"]), ("bad", "Failing"))
        (self.data / "restore_drill.json").write_text(json.dumps({"ok": False, "at": iso(60), "problems": ["x"]}))
        self.assertEqual(self.leds(self.healthy())["backups"]["state"], "bad")
        (self.data / "restore_drill.json").unlink()
        self.assertEqual(self.leds(self.healthy())["backups"]["value"], "Not tested")
        self.assertEqual(self.leds(self.healthy(last_backup={}))["backups"]["value"], "None found")

    def test_old_weather_and_unset_email(self):
        old = time.time() - 5 * 3600
        os.utime(self.data / "weather_current.json", (old, old))
        leds = self.leds(self.healthy(email={"configured": False}))
        self.assertEqual((leds["weather"]["state"], leds["weather"]["value"]), ("warn", "Old"))
        self.assertEqual((leds["email"]["state"], leds["email"]["value"]), ("off", "Not set up"))

    def test_html_escapes_and_labels_state_for_screen_readers(self):
        code = ("require $argv[1]; echo gb_health_leds_html([['key' => 'x', 'label' => '<b>', 'state' => 'bad',"
                " 'value' => 'a\"b', 'detail' => \"it's\", 'tab' => 'status', 'target' => 'y']]);")
        html = subprocess.run(["php", "-r", code, str(LIB)], capture_output=True, text=True, timeout=30, check=True).stdout
        self.assertIn("&lt;b&gt;", html)
        self.assertIn("a&quot;b", html)
        self.assertIn('title="it&#039;s"', html)
        self.assertIn('class="gb-led gb-led-bad"', html)
        self.assertIn('<span class="gb-sr">(problem)</span>', html)


if __name__ == "__main__":
    unittest.main()
