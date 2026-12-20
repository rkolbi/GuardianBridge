"""scripts/dispatcher_restart.py: MAP's Restart dispatcher request is checked before systemd restarts."""
import importlib.util
import json
import os
import sys
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
spec = importlib.util.spec_from_file_location("dispatcher_restart", ROOT / "scripts" / "dispatcher_restart.py")
dr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dr)


class DispatcherRestartTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp(prefix="gb-restart-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for name, value in (("REQUEST_FILE", tmp / "req.json"), ("STATE_FILE", tmp / "state.json")):
            p = mock.patch.object(dr, name, str(value))
            p.start()
            self.addCleanup(p.stop)
        import gb_db
        from dispatcher import firmware
        self.sos = mock.patch.object(gb_db, "load_active_sos_logs", return_value=[])
        self.fw = mock.patch.object(firmware, "update_in_progress", return_value=False)
        self.sos_mock = self.sos.start()
        self.fw_mock = self.fw.start()
        self.addCleanup(self.sos.stop)
        self.addCleanup(self.fw.stop)

    def request(self):
        Path(dr.REQUEST_FILE).write_text(json.dumps({"requested_by": "admin", "requested_at": "now"}))

    def state(self):
        return json.loads(Path(dr.STATE_FILE).read_text())

    def test_allowed_restart(self):
        self.request()
        self.assertEqual(dr.main(), 0)  # systemd runs the restart only on 0
        self.assertFalse(os.path.exists(dr.REQUEST_FILE))
        self.assertEqual(self.state()["result"], "restarting")
        self.assertAlmostEqual(self.state()["restarted_at"], time.time(), delta=5)

    def test_refusals_do_not_restart(self):
        cases = [
            (lambda: setattr(self.sos_mock, "return_value", [{"node_id": "!a"}]), "An SOS is active"),
            (lambda: setattr(self.fw_mock, "return_value", True), "firmware update is running"),
            (lambda: Path(dr.STATE_FILE).write_text(json.dumps({"restarted_at": time.time() - 60})), "less than 3 minutes"),
            (lambda: setattr(self.sos_mock, "side_effect", OSError("db locked")), "Could not check for active SOS"),
        ]
        for arrange, text in cases:
            self.sos_mock.return_value, self.sos_mock.side_effect, self.fw_mock.return_value = [], None, False
            if os.path.exists(dr.STATE_FILE):
                os.remove(dr.STATE_FILE)
            arrange()
            self.request()
            self.assertEqual(dr.main(), 2, text)
            self.assertFalse(os.path.exists(dr.REQUEST_FILE))
            self.assertEqual(self.state()["result"], "refused")
            self.assertIn(text, self.state()["message"])

    def test_no_request_no_restart(self):
        self.assertEqual(dr.main(), 2)

    def test_gap_keeps_last_restart_time_after_refusal(self):
        Path(dr.STATE_FILE).write_text(json.dumps({"restarted_at": time.time() - 30}))
        self.request()
        self.assertEqual(dr.main(), 2)
        self.request()
        self.assertEqual(dr.main(), 2)  # a refusal must not reset the clock to 0

    def test_units_run_privileged_restart_only_after_the_check(self):
        unit = (ROOT / "scripts" / "systemd" / "guardianbridge-restart.service").read_text()
        self.assertIn("User=meshweather", unit)
        self.assertIn("ExecStart=/opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/dispatcher_restart.py", unit)
        self.assertIn("ExecStartPost=+/bin/systemctl restart --no-block guardianbridge.service", unit)
        self.assertIn("StartLimitBurst=5", unit)
        path = (ROOT / "scripts" / "systemd" / "guardianbridge-restart.path").read_text()
        self.assertIn("PathExists=/opt/GuardianBridge/data/dispatcher_restart_request.json", path)


if __name__ == "__main__":
    unittest.main()
