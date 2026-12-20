"""copy_backups_to_usb.py: the nightly rebuild kit holds what a rebuild on new hardware needs."""
import importlib.util
import sys
import tarfile
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("copy_backups_to_usb", ROOT / "scripts" / "copy_backups_to_usb.py")
cb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cb)
spec2 = importlib.util.spec_from_file_location("restore_drill", ROOT / "scripts" / "restore_drill.py")
drill = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(drill)


class RebuildKitTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="gb-kit-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        base = self.dir / "opt"
        for rel, text in {"settings.py": "X=1", "dispatcher/core.py": "pass", "Docs/REBUILD.md": "# Rebuild",
                          ".env": "SECRET=1", "data/guardianbridge.db": "db", "AutoBackUp/x.db": "db",
                          ".venv/bin/python": "", "dispatcher/__pycache__/core.pyc": "", "data/x.flock": ""}.items():
            (base / rel).parent.mkdir(parents=True, exist_ok=True)
            (base / rel).write_text(text)
        www = self.dir / "www"
        for rel in ("map.php", "mop.php", "db.php", "gb_session.php", "gb_login_guard.php", "map-items/map.css",
                    "map-items/map_tabs/status.php", "map-items/map-tiles/1/2/3.png", "bp_log.txt"):
            (www / rel).parent.mkdir(parents=True, exist_ok=True)
            (www / rel).write_text("x")
        sysd = self.dir / "systemd"
        (sysd / "guardianbridge.service.d").mkdir(parents=True)
        (sysd / "guardianbridge.service").write_text("[Service]")
        (sysd / "guardianbridge.service.d" / "20-venv.conf").write_text("[Service]")
        (sysd / "guardianbridge-restart.path").write_text("[Path]")
        (sysd / "other.service").write_text("[Service]")
        (self.dir / "logrotate").write_text("x")
        self.args = dict(base_dir=base, www_dir=www, systemd_dir=sysd,
                         system_files={"system/logrotate.guardianbridge": self.dir / "logrotate"},
                         apache_sites_dir=self.dir / "sites-enabled",
                         commands={"system/crontab.meshweather": [sys.executable, "-c", "print('*/5 * * * * job')"],
                                   "system/pip-freeze.txt": [sys.executable, "-c", "print('esptool==5.7.0')"]})
        self.target = self.dir / "rebuild_kit_20261211.tar.gz"

    def test_kit_contents(self):
        included, missing = cb.build_rebuild_kit(self.target, **self.args)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)
        with tarfile.open(self.target) as tar:
            names = set(tar.getnames())
            manifest = tar.extractfile("manifest.txt").read().decode()
            perms = tar.extractfile("system/permissions.txt").read().decode()
        for required in cb.KIT_REQUIRED:
            self.assertIn(required, names)
        for present in ("code/opt/GuardianBridge/dispatcher/core.py", "code/www/map-items/map_tabs/status.php",
                        "system/systemd/guardianbridge.service.d/20-venv.conf", "system/systemd/guardianbridge-restart.path",
                        "system/logrotate.guardianbridge"):
            self.assertIn(present, names)
        joined = "\n".join(names)
        for secret_or_bulk in (".env", "guardianbridge.db", "AutoBackUp", ".venv", "__pycache__", "map-tiles", "bp_log", "other.service", ".flock"):
            self.assertNotIn(secret_or_bulk, joined)  # secrets and member data travel separately; others' files never
        self.assertEqual(missing, ["system/apache-site.conf"])
        self.assertIn("Missing (collect by hand):\n  system/apache-site.conf", manifest)
        self.assertIn("# ACL of data/", perms)

    def test_kit_captures_installer_apache_site(self):
        sites = self.args["apache_sites_dir"]
        sites.mkdir()
        available = self.dir / "sites-available"
        available.mkdir()
        (available / "guardianbridge.conf").write_text("DocumentRoot /var/www\n")
        (sites / "guardianbridge.conf").symlink_to(available / "guardianbridge.conf")
        (sites / "000-default.conf").write_text("DocumentRoot /var/www/html\n")
        included, missing = cb.build_rebuild_kit(self.target, **self.args)
        self.assertIn("system/apache-site.conf", included)
        self.assertEqual(missing, [])
        with tarfile.open(self.target) as tar:
            self.assertEqual(tar.extractfile("system/apache-site.conf").read(), b"DocumentRoot /var/www\n")

    def test_kit_captures_legacy_apache_site(self):
        sites = self.args["apache_sites_dir"]
        sites.mkdir()
        (sites / "000-default.conf").write_text("DocumentRoot /var/www\n")
        included, missing = cb.build_rebuild_kit(self.target, **self.args)
        self.assertIn("system/apache-site.conf", included)
        self.assertEqual(missing, [])

    def test_drill_and_kit_agree_on_required_files(self):
        self.assertEqual(cb.KIT_REQUIRED, drill.KIT_REQUIRED)

    def test_kit_failure_never_stops_the_database_copy(self):
        src = (ROOT / "scripts" / "copy_backups_to_usb.py").read_text()
        block = src[src.index("        kit = dest / f\"rebuild_kit_{stamp}.tar.gz\""):src.index("    removed = prune(")]
        self.assertIn("except Exception as e:  # never let the kit stop the database copy", block)
        self.assertLess(src.index("db_backup = newest_db_backup(backup_dir)"), src.index("build_rebuild_kit(kit)"))


if __name__ == "__main__":
    unittest.main()
