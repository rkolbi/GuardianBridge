"""NOAA station choice: Auto (strongest) or Manual (admin's frequency), changed live from MAP."""
import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))


class NoaaStationTests(unittest.TestCase):
    def setUp(self):
        self.r = importlib.import_module("noaa_same_receiver")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        self.env = os.path.join(d, ".env")
        self.request = os.path.join(d, "noaa_scan_request")
        patcher = mock.patch.multiple(
            self.r.settings,
            SAME_ALERTS_FILE=os.path.join(d, "a.json"),
            SAME_RECEIVER_STATUS_FILE=os.path.join(d, "s.json"),
            NOAA_SCAN_REQUEST_FILE=self.request,
            NOAA_AUDIO_SOCKET=os.path.join(d, "noaa_audio.sock"),  # never the live receiver's socket
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.r._stop = False
        self.addCleanup(setattr, self.r, "_stop", False)
        # Other test files replace dotenv with a stub that lacks dotenv_values: use the real one here.
        if not hasattr(sys.modules.get("dotenv"), "dotenv_values"):
            stub = sys.modules.pop("dotenv", None)
            importlib.import_module("dotenv")
            self.addCleanup(sys.modules.__setitem__, "dotenv", stub) if stub else None

    def write_env(self, **values):
        Path(self.env).write_text("".join(f"{k}={v}\n" for k, v in values.items()))

    def cfg(self, mode="auto", frequency=None, raw=""):
        return {"enabled": True, "mode": mode, "frequency": frequency, "raw_frequency": raw, "gain": "", "ppm": 0}

    # --- settings parsing ---------------------------------------------------------------
    def test_parse_frequency_snaps_to_channels(self):
        self.assertEqual(self.r.parse_frequency("162.475"), 162.475)
        self.assertEqual(self.r.parse_frequency("162.47"), 162.475)
        self.assertEqual(self.r.parse_frequency("162.55"), 162.550)
        self.assertIsNone(self.r.parse_frequency("162.6"))
        self.assertIsNone(self.r.parse_frequency("146.52"))
        self.assertIsNone(self.r.parse_frequency("abc"))

    def test_live_config_modes(self):
        self.write_env(NOAA_SDR_ENABLED="True", NOAA_FREQUENCY_MODE="manual", NOAA_FREQUENCY_MHZ="162.475")
        c = self.r.live_config(self.env)
        self.assertEqual((c["mode"], c["frequency"], c["enabled"]), ("manual", 162.475, True))
        self.assertEqual(self.r.configured_frequency(c), 162.475)
        # Auto keeps the saved frequency for later but does not use it.
        self.write_env(NOAA_SDR_ENABLED="True", NOAA_FREQUENCY_MODE="auto", NOAA_FREQUENCY_MHZ="162.475")
        self.assertIsNone(self.r.configured_frequency(self.r.live_config(self.env)))
        # Older installs without a mode: a frequency means manual, blank means auto.
        self.write_env(NOAA_FREQUENCY_MHZ="162.400")
        self.assertEqual(self.r.live_config(self.env)["mode"], "manual")
        self.write_env(NOAA_FREQUENCY_MHZ="")
        self.assertEqual(self.r.live_config(self.env)["mode"], "auto")
        # A bad manual value scans instead of listening to nothing.
        self.write_env(NOAA_FREQUENCY_MODE="manual", NOAA_FREQUENCY_MHZ="163.1")
        with self.assertLogs(level="ERROR"):
            self.assertIsNone(self.r.configured_frequency(self.r.live_config(self.env)))
        self.write_env(NOAA_SDR_ENABLED="False")
        self.assertFalse(self.r.live_config(self.env)["enabled"])

    def test_scan_request_is_consumed_once(self):
        self.assertFalse(self.r.scan_requested())
        Path(self.request).write_text("x")
        self.assertTrue(self.r.scan_requested())
        self.assertFalse(os.path.exists(self.request))
        self.assertFalse(self.r.scan_requested())

    def test_scan_report_strongest_first_with_channel_names(self):
        report = self.r.scan_report({162.400: -30.0, 162.475: -12.5, 162.550: -20.0})
        self.assertEqual([row["frequency_mhz"] for row in report], [162.475, 162.550, 162.400])
        self.assertEqual(report[0]["channel"], "WX3")
        self.assertEqual(report[1]["channel"], "WX1")

    # --- main loop ----------------------------------------------------------------------
    def run_loop(self, configs, powers=None, request=False):
        """Run the receiver loop once per config; returns (listen calls, scan calls)."""
        rec = self.r.Receiver()
        configs = list(configs)
        listens, scans = [], []

        def fake_listen(frequency, until=None, config=None):
            listens.append((frequency, until))
            if len(listens) >= len(configs):
                self.r._stop = True
            return "retune"

        def fake_scan(config=None, timeout=90):
            scans.append(config["mode"])
            return dict(powers or {162.400: -30.0, 162.550: -8.0})

        if request:
            Path(self.request).write_text("x")
        with mock.patch.object(self.r, "live_config", side_effect=configs + [configs[-1]] * 5), \
                mock.patch.object(self.r, "sdr_present", return_value=True), \
                mock.patch.object(self.r, "scan_channels", side_effect=fake_scan), \
                mock.patch.object(rec, "listen", side_effect=fake_listen):
            rec.run()
        return listens, scans, rec

    def test_auto_listens_on_strongest(self):
        listens, scans, rec = self.run_loop([self.cfg()])
        self.assertEqual(scans, ["auto"])
        self.assertEqual(listens[0][0], 162.550)
        self.assertIsNotNone(listens[0][1])  # periodic rescan in auto mode
        self.assertEqual(rec.status.data["mode"], "auto")
        self.assertEqual(rec.status.data["scan"][0]["channel"], "WX1")

    def test_manual_listens_on_chosen_station_without_scanning(self):
        listens, scans, rec = self.run_loop([self.cfg("manual", 162.475, "162.475")])
        self.assertEqual(scans, [])
        self.assertEqual(listens, [(162.475, None)])
        self.assertEqual(rec.status.data["mode"], "manual")

    def test_scan_now_in_manual_reports_but_keeps_station(self):
        listens, scans, rec = self.run_loop([self.cfg("manual", 162.475, "162.475")], request=True)
        self.assertEqual(scans, ["manual"])
        self.assertEqual(listens[0][0], 162.475)
        self.assertTrue(rec.status.data["scan"])
        self.assertFalse(os.path.exists(self.request))

    def test_switch_manual_to_auto_rescans(self):
        listens, scans, _ = self.run_loop([self.cfg("manual", 162.475, "162.475"), self.cfg()])
        self.assertEqual([l[0] for l in listens], [162.475, 162.550])
        self.assertEqual(scans, ["auto"])

    def test_invalid_manual_value_scans_and_reports_error(self):
        with self.assertLogs(level="ERROR"):
            listens, scans, rec = self.run_loop([self.cfg("manual", None, "163.1")])
        self.assertEqual(scans, ["manual"])
        self.assertEqual(listens[0][0], 162.550)
        self.assertIn("163.1", rec.status.data["manual_error"])

    def test_listen_retunes_when_settings_change(self):
        rec = self.r.Receiver()
        first, changed = self.cfg("manual", 162.475, "162.475"), self.cfg("manual", 162.400, "162.400")
        with mock.patch.object(self.r, "build_pipeline", return_value=(["sleep", "30"], ["cat"])), \
                mock.patch.object(self.r, "CONFIG_CHECK_SECONDS", 0), \
                mock.patch.object(self.r, "live_config", return_value=changed):
            self.assertEqual(rec.listen(162.475, config=first), "retune")

    def test_new_alert_area_applies_while_listening(self):
        rec = self.r.Receiver()
        rec.fips_codes = ["029091"]
        first = self.cfg("manual", 162.475, "162.475")
        changed = dict(self.cfg("manual", 162.400, "162.400"), fips_codes=["829149"])
        with mock.patch.object(self.r, "build_pipeline", return_value=(["sleep", "30"], ["cat"])), \
                mock.patch.object(self.r, "CONFIG_CHECK_SECONDS", 0), \
                mock.patch.object(self.r, "live_config", return_value=changed):
            rec.listen(162.475, config=first)
        self.assertEqual(rec.fips_codes, ["829149"])

    def test_listen_retunes_when_scan_requested(self):
        rec = self.r.Receiver()
        config = self.cfg("manual", 162.475, "162.475")
        Path(self.request).write_text("x")
        with mock.patch.object(self.r, "build_pipeline", return_value=(["sleep", "30"], ["cat"])), \
                mock.patch.object(self.r, "CONFIG_CHECK_SECONDS", 0), \
                mock.patch.object(self.r, "live_config", return_value=config):
            self.assertEqual(rec.listen(162.475, config=config), "retune")
        self.assertTrue(os.path.exists(self.request))  # left for run() to consume


if __name__ == "__main__":
    unittest.main()
