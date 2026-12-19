"""scripts/restore_drill.py: backups are restored into scratch and checked every day."""
import importlib.util
import json
import os
import sqlite3
import shutil
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("restore_drill", ROOT / "scripts" / "restore_drill.py")
drill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(drill)


def make_db(path, tables=("subscribers", "chat", "welfare_checks"), subscribers=3):
    conn = sqlite3.connect(path)
    for t in tables:
        conn.execute(f'CREATE TABLE "{t}" (id INTEGER PRIMARY KEY, v TEXT)')
    if "subscribers" in tables:
        conn.executemany("INSERT INTO subscribers (v) VALUES (?)", [("x",)] * subscribers)
    conn.commit()
    conn.close()


class RestoreDrillTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="gb-drill-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.live = self.dir / "live.db"
        make_db(self.live)
        self.auto = self.dir / "AutoBackUp"
        self.drive = self.dir / "drive"
        self.auto.mkdir()
        self.drive.mkdir()
        make_db(self.auto / "guardianbridge_db_20261211_100000.db")
        make_db(self.drive / "guardianbridge_db_20261211_100000.db")
        (self.drive / "env_20261211.txt").write_text("LATITUDE=1\n")
        (self.drive / "radio_config_20261211.json").write_text("{}")
        self.make_kit(drill.KIT_REQUIRED)
        self.result = self.dir / "restore_drill.json"

    def make_kit(self, members):
        import io
        import tarfile
        with tarfile.open(self.drive / "rebuild_kit_20261211.tar.gz", "w:gz") as tar:
            for m in members:
                info = tarfile.TarInfo(m)
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))

    def run_drill(self):
        data = drill.run(str(self.live), str(self.auto), str(self.drive), str(self.result), 6)
        self.assertEqual(json.loads(self.result.read_text()), data)
        self.assertEqual(self.result.stat().st_mode & 0o777, 0o640)
        return data

    def test_good_backups_pass(self):
        data = self.run_drill()
        self.assertTrue(data["ok"], data)
        self.assertEqual([c["source"] for c in data["checks"]], ["AutoBackUp", "backup drive"])
        self.assertEqual(data["checks"][0]["rows"], {"subscribers": 3})

    def test_last_success_survives_failed_restore(self):
        first = self.run_drill()
        (self.drive / "env_20261211.txt").unlink()
        second = self.run_drill()
        self.assertFalse(second["ok"])
        self.assertEqual(second["last_success"], first["at"])

    def test_corrupt_backup_fails(self):
        newest = self.auto / "guardianbridge_db_20261211_120000.db"
        make_db(newest)
        conn = sqlite3.connect(newest)
        conn.executemany("INSERT INTO chat (v) VALUES (?)", [("m" * 400,)] * 200)  # chat fills the last pages
        conn.commit()
        conn.close()
        raw = bytearray(newest.read_bytes())
        raw[-4096 + 8:-4096 + 40] = b"\xff" * 32  # damage a chat page: subscribers still read fine
        newest.write_bytes(bytes(raw))
        data = self.run_drill()
        self.assertFalse(data["ok"])
        self.assertTrue(any(p.startswith("AutoBackUp: integrity_check: ") for p in data["problems"]), data["problems"])

    def test_empty_subscribers_and_old_backup_fail(self):
        os.remove(self.auto / "guardianbridge_db_20261211_100000.db")
        make_db(self.auto / "guardianbridge_db_20261211_100000.db", subscribers=0)
        old = time.time() - 80 * 3600
        os.utime(self.drive / "guardianbridge_db_20261211_100000.db", (old, old))
        data = self.run_drill()
        self.assertFalse(data["ok"])
        text = " | ".join(data["problems"])
        self.assertIn("AutoBackUp: subscribers is empty in the backup but has 3 rows live", text)
        self.assertIn("backup drive: newest backup is 80 h old (limit 24 h)", text)

    def test_backup_from_before_an_upgrade_is_a_warning(self):
        os.remove(self.drive / "guardianbridge_db_20261211_100000.db")
        make_db(self.drive / "guardianbridge_db_20261211_100000.db", tables=("subscribers", "chat"))
        data = self.run_drill()
        self.assertTrue(data["ok"])
        self.assertEqual(data["warnings"], ["backup drive: made before the last upgrade, so it lacks: welfare_checks (the next backup includes them)"])

    def test_missing_backups_and_rebuild_files_fail(self):
        for f in self.auto.iterdir():
            f.unlink()
        (self.drive / "env_20261211.txt").unlink()
        (self.drive / "radio_config_20261211.json").write_text("{broken")
        data = self.run_drill()
        self.assertFalse(data["ok"])
        text = " | ".join(data["problems"])
        self.assertIn("AutoBackUp: no database backup found", text)
        self.assertIn("backup drive: no .env copy on the backup drive", text)
        self.assertIn("backup drive: radio settings copy unreadable", text)

    def test_rebuild_kit_checked(self):
        self.make_kit([m for m in drill.KIT_REQUIRED if m != "system/pip-freeze.txt"])
        data = self.run_drill()
        self.assertFalse(data["ok"])
        self.assertIn("backup drive: rebuild kit rebuild_kit_20261211.tar.gz lacks: system/pip-freeze.txt", data["problems"])
        (self.drive / "rebuild_kit_20261211.tar.gz").write_bytes(b"not a tarball")
        self.assertTrue(any("unreadable" in p for p in self.run_drill()["problems"]))

    def test_live_database_is_not_changed(self):
        before = self.live.read_bytes()
        self.run_drill()
        self.assertEqual(self.live.read_bytes(), before)

    def test_daily_cron_entry(self):
        cron = (ROOT / "scripts" / "crontab.meshweather").read_text()
        self.assertIn("15 4 * * * /opt/GuardianBridge/.venv/bin/python /opt/GuardianBridge/scripts/restore_drill.py >> /opt/GuardianBridge/data/cron.log 2>&1", cron)


if __name__ == "__main__":
    unittest.main()
