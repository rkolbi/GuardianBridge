"""Weather station lookups, the data-clearing script, the release package and unused imports."""
import ast
import importlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


class WeatherStationLookupTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="gb-wx-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.wf = importlib.import_module("weather_fetcher")
        self.settings = self.wf.settings
        for name, value in {"NWS_POINTS_CACHE_FILE": os.path.join(self.dir, "nws_points_cache.json"),
                            "LATITUDE": 40.0, "LONGITUDE": -90.0}.items():
            patcher = mock.patch.object(self.settings, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.points_calls = 0
        self.points = {"forecast": "https://example.invalid/f", "observationStations": "https://example.invalid/s"}
        self.stations = [f"K{i:03d}" for i in range(27)]

    def _fetch_points(self):
        self.points_calls += 1
        return self.points

    def test_point_and_stations_are_cached_for_a_day(self):
        with mock.patch.object(self.wf, "fetch_nws_points", self._fetch_points), \
             mock.patch.object(self.wf, "fetch_station_ids", lambda url: list(self.stations)):
            first = self.wf.nws_points_and_stations(now=1000)
            again = self.wf.nws_points_and_stations(now=1000 + 23 * 3600)
            self.assertEqual(self.points_calls, 1)  # second run used the cache
            self.assertEqual(first[1], again[1])
            self.assertEqual(again[0]["forecast"], self.points["forecast"])
            self.wf.nws_points_and_stations(now=1000 + 25 * 3600)
            self.assertEqual(self.points_calls, 2)  # a day later it asks again

    def test_a_failed_lookup_uses_the_saved_list_and_a_move_ignores_it(self):
        with mock.patch.object(self.wf, "fetch_nws_points", self._fetch_points), \
             mock.patch.object(self.wf, "fetch_station_ids", lambda url: list(self.stations)):
            self.wf.nws_points_and_stations(now=1000)
        with mock.patch.object(self.wf, "fetch_nws_points", lambda: None):
            points, stations = self.wf.nws_points_and_stations(now=1000 + 30 * 86400)
            self.assertEqual(stations, self.stations)  # NWS down: old list is still right
            with mock.patch.object(self.settings, "LATITUDE", 41.0):
                self.assertEqual(self.wf.nws_points_and_stations(now=2000), (None, []))  # gateway moved

    def test_only_the_nearest_stations_are_tried(self):
        source = (ROOT / "weather_fetcher.py").read_text()
        self.assertIn("for station_id in station_ids[:settings.WEATHER_MAX_STATIONS]:", source)
        self.assertEqual(self.settings.WEATHER_MAX_STATIONS, 5)


class ClearAllDataTests(unittest.TestCase):
    def _run(self, *args, running_units=()):
        tmp = Path(tempfile.mkdtemp(prefix="gb-clear-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "data").mkdir()
        (tmp / "data" / "guardianbridge.db").write_text("db")
        stub = tmp / "bin"
        stub.mkdir()
        active = " ".join(running_units)
        (stub / "systemctl").write_text(f'#!/bin/sh\nfor u in {active}; do [ "$3" = "$u" ] && exit 0; done\nexit 3\n')
        (stub / "pgrep").write_text("#!/bin/sh\nexit 1\n")
        for f in stub.iterdir():
            f.chmod(0o755)
        env = dict(os.environ, PATH=f"{stub}:{os.environ['PATH']}")
        result = subprocess.run(["bash", str(ROOT / "scripts" / "clear_all_data.sh"), "--data-dir", str(tmp / "data"), *args],
                                env=env, capture_output=True, text=True)
        return result, tmp

    def test_refuses_while_the_gateway_runs(self):
        result, tmp = self._run("--yes", running_units=("guardianbridge.service",))
        self.assertEqual(result.returncode, 1)
        self.assertIn("Refusing: GuardianBridge is running", result.stderr)
        self.assertTrue((tmp / "data" / "guardianbridge.db").exists())
        self.assertFalse((tmp / "AutoBackUp").exists())  # nothing touched, not even a backup folder

    def test_clears_with_a_backup_when_stopped(self):
        result, tmp = self._run("--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((tmp / "data" / "guardianbridge.db").exists())
        backups = list((tmp / "AutoBackUp").glob("data_reset_*/guardianbridge.db"))
        self.assertEqual(len(backups), 1)


class ReleasePackageTests(unittest.TestCase):
    def test_every_top_level_file_is_packaged_and_nothing_listed_is_missing(self):
        spec = importlib.util.spec_from_file_location("build_release_artifact", ROOT / "scripts" / "build_release_artifact.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        listed = set(mod.INCLUDE_PATHS)
        for name in listed:
            self.assertTrue((ROOT / name).exists(), f"{name} is listed but does not exist")
        tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, text=True).stdout.split("\0")
        tracked = [path for path in tracked if path]
        if not tracked:
            self.skipTest("not a git checkout")
        top = {path.split("/")[0] for path in tracked}
        not_shipped = {".gitignore", "go"}  # development only
        self.assertEqual(top - listed - not_shipped, set(), "tracked but left out of the release package")
        self.assertIn("LICENSE", listed)


class UnusedImportTests(unittest.TestCase):
    """A small stand-in for a linter (none is installed on the gateway): app modules import
    only what they use."""

    def test_app_modules_have_no_unused_imports(self):
        paths = [p for p in ROOT.glob("*.py") if p.name != "meshtastic_dispatcher.py"]  # that one re-exports
        paths += list((ROOT / "dispatcher").glob("*.py")) + list((ROOT / "scripts").glob("*.py"))
        problems = []
        for path in paths:
            if path.name == "__init__.py":
                continue
            tree = ast.parse(path.read_text(), str(path))
            imported = {}
            for node in tree.body:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported[alias.asname or alias.name.split(".")[0]] = node.lineno
                elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
                    for alias in node.names:
                        if alias.name != "*":
                            imported[alias.asname or alias.name] = node.lineno
            used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
            exported = set()
            for node in tree.body:
                if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
                    exported = {e.value for e in node.value.elts}
            for name, line in imported.items():
                if name not in used and name not in exported:
                    problems.append(f"{path.relative_to(ROOT)}:{line} {name}")
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()


class SettingsReferenceTests(unittest.TestCase):
    """Docs/SETTINGS.md lists every setting, with the default the code uses."""

    INTERNAL = {"NOTIFY_SOCKET", "GB_ESPTOOL_CMD"}  # set by systemd / the tests, not by people

    def setUp(self):
        import re
        self.re = re
        self.doc = (ROOT / "Docs" / "SETTINGS.md").read_text()
        self.rows = {}
        for line in self.doc.splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) >= 3 and cells[0].startswith("`"):
                for name in re.findall(r"`([A-Z][A-Z0-9_]+)`", cells[0]):
                    self.rows[name] = cells

    def _read_by_code(self):
        names = set()
        for path in [ROOT / "settings.py", *ROOT.glob("*.py"), *(ROOT / "dispatcher").glob("*.py")]:
            names |= set(self.re.findall(r"(?:getenv\w*|environ\.get|_getenv_\w+)\(\s*['\"]([A-Z][A-Z0-9_]+)['\"]", path.read_text()))
        for path in (ROOT / "www").rglob("*.php"):
            names |= set(self.re.findall(r"(?:get_env_value)\(\s*'([A-Z][A-Z0-9_]+)'", path.read_text()))
        map_php = (ROOT / "www" / "map.php").read_text()
        names |= set(self.re.findall(r"'([A-Z][A-Z0-9_]+)'", map_php[map_php.index("$manageable_settings = ["):][:3000].split("];")[0]))
        return names - self.INTERNAL

    def test_every_setting_is_documented(self):
        missing = sorted(self._read_by_code() - set(self.rows))
        self.assertEqual(missing, [], "add these to Docs/SETTINGS.md")
        self.assertIn("ADMIN_PASSWORD_HASH", self.rows)

    def test_the_map_column_matches_what_map_edits(self):
        map_php = (ROOT / "www" / "map.php").read_text()
        editable = set(self.re.findall(r"'([A-Z][A-Z0-9_]+)'", map_php[map_php.index("$manageable_settings = ["):][:3000].split("];")[0]))
        marked = {name for name, cells in self.rows.items() if len(cells) == 4 and cells[2] == "MAP"}
        self.assertEqual(sorted(marked - editable), [], "marked MAP but not editable there")
        unmarked = {name for name, cells in self.rows.items() if len(cells) == 4 and cells[2] != "MAP"}
        self.assertEqual(sorted(unmarked & editable), [], "editable in MAP but not marked")

    def test_documented_numeric_defaults_match_the_code(self):
        source = (ROOT / "settings.py").read_text()
        checked = 0
        for name, default in self.re.findall(r'_getenv_(?:int|float)\("([A-Z_]+)",\s*([-0-9.]+)\)', source):
            cells = self.rows.get(name)
            if not cells or "," in cells[0]:
                continue  # grouped rows (LATITUDE, LONGITUDE) list several defaults
            self.assertEqual(float(cells[1]), float(default), name)
            checked += 1
        self.assertGreater(checked, 40)


class DocLinkTests(unittest.TestCase):
    def test_relative_links_in_the_docs_resolve(self):
        import re
        import urllib.parse
        broken = []
        for path in [*ROOT.glob("*.md"), *(ROOT / "Docs").glob("*.md")]:
            for m in re.finditer(r'\]\(([^)\s]+)\)|src="([^"]+)"', path.read_text()):
                target = m.group(1) or m.group(2)
                if re.match(r"^(https?:|mailto:|#)", target):
                    continue
                rel = urllib.parse.unquote(target.split("#")[0])
                if rel and not (path.parent / rel).exists():
                    broken.append(f"{path.relative_to(ROOT)} -> {target}")
        self.assertEqual(broken, [])


class TempCleanupTests(unittest.TestCase):
    """/tmp is RAM-backed on many hosts: tests must remove the folders they make."""

    def test_every_mkdtemp_in_the_tests_is_removed_again(self):
        offenders = []
        for path in sorted(Path(__file__).resolve().parent.glob("*.py")):
            text = path.read_text(encoding="utf-8")
            if path.name == Path(__file__).name:
                text = text.split("class TempCleanupTests")[0]
            if "mkdtemp(" in text and text.count("mkdtemp(") > text.count("rmtree"):
                offenders.append(path.name)
        self.assertEqual(offenders, [], "tempfile.mkdtemp() without a matching shutil.rmtree cleanup")


class SmallComputerLimitTests(unittest.TestCase):
    """GuardianBridge must stay within a Raspberry Pi's memory and SD card."""
    ROOT = Path(__file__).resolve().parent.parent

    def _read(self, rel):
        return (self.ROOT / rel).read_text(encoding="utf-8")

    def _value(self, text, key):
        for line in text.splitlines():
            if line.strip().startswith(key + "="):
                return line.split("=", 1)[1].strip()
        return None

    def test_services_have_memory_ceilings_and_are_protected_from_the_oom_killer(self):
        for rel in ("scripts/systemd/guardianbridge-reliability.conf", "scripts/systemd/guardianbridge-noaa.service"):
            text = self._read(rel)
            high, top = self._value(text, "MemoryHigh"), self._value(text, "MemoryMax")
            self.assertTrue(high and top, rel)
            self.assertLess(int(high.rstrip("M")), int(top.rstrip("M")), rel)
            self.assertGreaterEqual(int(high.rstrip("M")), 96, rel)  # far above normal use: no throttling
            self.assertLess(int(self._value(text, "OOMScoreAdjust")), 0, rel)
            self.assertEqual(self._value(text, "Restart"), "always", rel)  # a service stopped at the ceiling comes back

    def test_installer_caps_apache_workers_by_ram_and_the_system_log(self):
        text = self._read("scripts/install_guardianbridge.sh")
        self.assertIn("MaxRequestWorkers       ${workers}", text)
        self.assertIn("(( workers > 40 )) && workers=40", text)
        self.assertIn("MaxConnectionsPerChild  1000", text)
        self.assertIn("a2enconf guardianbridge-limits", text)
        self.assertLess(text.index("a2enconf guardianbridge-limits"), text.index("apache2ctl configtest"))
        self.assertIn("SystemMaxUse=100M", text)
        self.assertIn("RuntimeMaxUse=32M", text)
