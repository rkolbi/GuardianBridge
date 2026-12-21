import importlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


def load_settings(**env):
    with patch.dict(os.environ, env, clear=True), patch("dotenv.load_dotenv"):
        import settings
        return importlib.reload(settings)


class BatchBTests(unittest.TestCase):
    def setUp(self):
        # load_settings() reloads the shared settings module: put every setting back afterwards so later
        # tests never see defaults (which point at the live data folder).
        import settings
        saved = {k: v for k, v in vars(settings).items() if k.isupper()}

        def restore():
            for k in [k for k in vars(settings) if k.isupper() and k not in saved]:
                delattr(settings, k)
            for k, v in saved.items():
                setattr(settings, k, v)
        self.addCleanup(restore)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_weather_settings(self):
        s = load_settings(WEATHER_UPDATE_INTERVAL_MINS="0", WEATHER_ALERT_INTERVAL_MINS="bad",
                          FORECAST_MORNING_SEND_TIME="bad", FORECAST_AFTERNOON_SEND_TIME="19:00")
        self.assertEqual(s.WEATHER_UPDATE_INTERVAL_MINS, 1)
        self.assertEqual(s.WEATHER_ALERT_INTERVAL_MINS, 15)
        self.assertEqual(s.FORECAST_SEND_TIMES, ["19:00"])

    def test_boolean_and_number_warnings(self):
        with self.assertLogs(level="WARNING"):
            s = load_settings(SOS_EMAIL_ENABLED=" YES ", SOSM_EMAIL_ENABLED="on", SOSF_EMAIL_ENABLED="bad",
                              WEATHER_MAX_STATIONS="invalid")
        self.assertTrue(s.SOS_EMAIL_ENABLED)
        self.assertTrue(s.SOSM_EMAIL_ENABLED)
        self.assertFalse(s.SOSF_EMAIL_ENABLED)
        self.assertEqual(s.WEATHER_MAX_STATIONS, 5)

    def test_example_defaults(self):
        s = load_settings()
        values = dict(line.split("=", 1) for line in Path(".env.example").read_text().splitlines()
                      if line and not line.startswith("#") and "=" in line)
        for name in ("MAX_EMAIL_BODY_LEN", "WEATHER_ALERT_INTERVAL_MINS", "WEATHER_UPDATE_INTERVAL_MINS",
                     "FORECAST_MORNING_SEND_TIME", "FORECAST_AFTERNOON_SEND_TIME", "SOS_EMAIL_ENABLED",
                     "SOSM_EMAIL_ENABLED", "SOSF_EMAIL_ENABLED", "SOSP_EMAIL_ENABLED"):
            actual = getattr(s, name, None)
            if name == "FORECAST_MORNING_SEND_TIME":
                actual = s.morning_time
            if name == "FORECAST_AFTERNOON_SEND_TIME":
                actual = s.afternoon_time
            self.assertEqual(values[name].lower(), str(actual).lower(), name)

    def test_restore_preserves_destination_on_failure(self):
        from scripts.rollback_guardianbridge import _sqlite_backup
        dest = self.root / "dest.db"
        src = self.root / "source.db"
        for path in (dest, src):
            with sqlite3.connect(path) as conn:
                conn.execute("create table sample (n integer)")
                conn.execute("insert into sample values (1)")
        _sqlite_backup(src, dest)
        original = dest.read_bytes()
        src.write_bytes(b"not a sqlite database")
        with self.assertRaises(sqlite3.Error):
            _sqlite_backup(src, dest)
        self.assertEqual(dest.read_bytes(), original)
        with self.assertRaises(FileNotFoundError):
            _sqlite_backup(self.root / "missing", dest)
        self.assertEqual(dest.read_bytes(), original)

    def test_prune_preserves_unrelated(self):
        from scripts.copy_backups_to_usb import prune
        unrelated = self.root / "notes.txt"
        unrelated.write_text("keep")
        os.utime(unrelated, (1, 1))
        prune(self.root, 1)
        self.assertTrue(unrelated.exists())

    def test_backup_selection_excludes_snapshots(self):
        from scripts.rollback_guardianbridge import _find_backups
        from scripts.copy_backups_to_usb import newest_db_backup
        snapshot = self.root / "guardianbridge_db_pre_rollback_20261221_123456.db"
        snapshot.touch()
        self.assertEqual(_find_backups(self.root), [])
        self.assertIsNone(newest_db_backup(self.root))

    def test_rollback_removes_stale_wal_files_before_the_swap(self):
        from scripts.rollback_guardianbridge import _sqlite_backup

        def make(path, rows):
            c = sqlite3.connect(path)
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("create table t(x)")
            c.executemany("insert into t values(?)", [(r,) for r in rows])
            c.commit()
            return c
        dest = self.root / "dest.db"
        live = make(dest, range(5))
        live.execute("insert into t values(777)")
        live.commit()                                    # leaves dest.db-wal / -shm beside it
        good = self.root / "good.db"
        make(good, range(10)).close()
        _sqlite_backup(good, dest)
        live.close()
        check = sqlite3.connect(dest)
        self.assertEqual(check.execute("select count(*) from t").fetchone()[0], 10)   # not a mix with the old log
        self.assertEqual(check.execute("pragma integrity_check").fetchone()[0], "ok")
        check.close()

