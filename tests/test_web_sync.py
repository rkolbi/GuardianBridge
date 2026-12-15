import tempfile
import unittest
from pathlib import Path

from scripts.pre_release_preflight import check_web_sync


class WebSyncTests(unittest.TestCase):
    def test_missing_and_changed_files_fail_but_tiles_are_independent(self):
        with tempfile.TemporaryDirectory() as d:
            source, target = Path(d) / "source", Path(d) / "target"
            for root in (source, target):
                (root / "map-items/map-tiles").mkdir(parents=True)
                for name in ("map.php", "mop.php", "gb_session.php", "gb_login_guard.php", "db.php",
                             "map-items/weather_alerts.php", "map-items/health_leds.php", "map-items/upload_limits.php"):
                    (root / name).write_text("original")
            (source / "map-items/map-tiles/test.png").write_bytes(b"tile")
            self.assertEqual(check_web_sync(source, target).status, "PASS")
            (target / "map.php").write_text("modified")
            (target / "mop.php").unlink()
            result = check_web_sync(source, target)
            self.assertEqual(result.status, "FAIL")
            self.assertIn("map.php", result.message)
            self.assertIn("mop.php", result.message)
