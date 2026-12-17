"""Feed versions must change for same-second writes and nonmax-row deletes."""
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PHP = shutil.which("php")


@unittest.skipUnless(PHP, "php is not installed")
class FeedRevisionTests(unittest.TestCase):
    def test_python_bootstrap_installs_all_feed_triggers(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "guardianbridge.db"
            script = "import sys; sys.path.insert(0, sys.argv[1]); import settings, gb_db; settings.DB_PATH = sys.argv[2]; gb_db.ensure_db()"
            result = subprocess.run([sys.executable, "-c", script, str(ROOT), str(db_path)],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            with sqlite3.connect(db_path) as db:
                keys = dict(db.execute("SELECT key, value FROM gb_meta WHERE key IN ('subscribers_rev', 'node_status_rev', 'dispatcher_jobs_rev')"))
                triggers = db.execute("SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND (name LIKE 'subscribers_rev_%' OR name LIKE 'node_status_rev_%' OR name LIKE 'dispatcher_jobs_rev_%')").fetchone()[0]
            self.assertEqual(keys, {"subscribers_rev": 0, "node_status_rev": 0, "dispatcher_jobs_rev": 0})
            self.assertEqual(triggers, 9)

    def test_php_bootstrap_and_all_feed_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "data").mkdir()
            source = (ROOT / "www" / "db.php").read_text()
            lib = base / "db.php"
            lib.write_text(source.replace("/opt/GuardianBridge/data/guardianbridge.db", str(base / "data" / "guardianbridge.db")))
            script = r'''
                require $argv[1];
                $db = gb_db();
                $versions = function () { return [gb_get_subscribers_mtime(), gb_get_node_status_mtime(), gb_get_dispatcher_jobs_mtime()]; };
                $seen = [$versions()];
                $db->exec("INSERT INTO subscribers VALUES ('!a', '{}', 100), ('!b', '{}', 100)");
                $seen[] = $versions();
                $db->exec("DELETE FROM subscribers WHERE node_id = '!a'");
                $seen[] = $versions();
                $db->exec("UPDATE subscribers SET data_json = '{\"name\":\"B\"}' WHERE node_id = '!b'");
                $seen[] = $versions();
                $db->exec("INSERT INTO node_status VALUES ('!a', '{}', 100)");
                $seen[] = $versions();
                $db->exec("UPDATE node_status SET data_json = '{\"x\":1}' WHERE node_id = '!a'");
                $seen[] = $versions();
                $db->exec("DELETE FROM node_status WHERE node_id = '!a'");
                $seen[] = $versions();
                $db->exec("INSERT INTO dispatcher_jobs (position, data_json, updated_at) VALUES (0, '{}', 100)");
                $seen[] = $versions();
                $db->exec("UPDATE dispatcher_jobs SET data_json = '{\"x\":1}'");
                $seen[] = $versions();
                $db->exec("DELETE FROM dispatcher_jobs");
                $seen[] = $versions();
                echo json_encode($seen);
            '''
            result = subprocess.run([PHP, "-r", script, str(lib)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            # Reported revisions are the stored counter + 1, so never 0 (0 means "nothing received yet").
            self.assertEqual(json.loads(result.stdout), [
                [1, 1, 1], [3, 1, 1], [4, 1, 1], [5, 1, 1],
                [5, 2, 1], [5, 3, 1], [5, 4, 1],
                [5, 4, 2], [5, 4, 3], [5, 4, 4],
            ])

            # An existing database can already have the old subscriber trigger.
            # The PHP schema check must still add missing feed triggers on open.
            db_path = base / "data" / "guardianbridge.db"
            with sqlite3.connect(db_path) as db:
                for table in ("node_status", "dispatcher_jobs"):
                    for event in ("insert", "update", "delete"):
                        db.execute(f"DROP TRIGGER {table}_rev_{event}")
                    db.execute("DELETE FROM gb_meta WHERE key = ?", (table + "_rev",))
            result = subprocess.run([PHP, "-r", "require $argv[1]; echo json_encode([gb_get_node_status_mtime(), gb_get_dispatcher_jobs_mtime()]);", str(lib)],
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), [1, 1])
            with sqlite3.connect(db_path) as db:
                count = db.execute("SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND (name LIKE 'node_status_rev_%' OR name LIKE 'dispatcher_jobs_rev_%')").fetchone()[0]
            self.assertEqual(count, 6)


if __name__ == "__main__":
    unittest.main()
