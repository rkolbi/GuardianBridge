"""Weather station lookups, the data-clearing script, the release package and unused imports."""
import ast
import datetime
import importlib
import json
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


class FakeResponse:
    def __init__(self, payload=None, status=200, text=None):
        self.payload, self.status_code = payload, status
        self.text = text if text is not None else json.dumps(payload)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise self_requests().exceptions.HTTPError(f"{self.status_code} error")

    def json(self):
        return json.loads(self.text)


def self_requests():
    return importlib.import_module("requests")


class WeatherCycleTests(unittest.TestCase):
    """One weather run from start to end, with NWS replaced by canned answers."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="gb-wxc-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.wf = importlib.import_module("weather_fetcher")
        self.files = {name: os.path.join(self.dir, f"{name.lower()}.json") for name in
                      ("WEATHER_CURRENT_FILE", "WEATHER_FORECAST_FILE", "WEATHER_ALERTS_FILE", "NWS_POINTS_CACHE_FILE",
                       "SUN_MOON_FILE")}
        values = dict(self.files, WEATHER_FETCHER_LASTRUN_FILE=os.path.join(self.dir, "weather_fetcher.lastrun"),
                      DATA_DIR=self.dir, LATITUDE=40.0, LONGITUDE=-90.0,
                      FEMA_ALERTS_FILE=os.path.join(self.dir, "fema_alerts.json"), FEMA_ALERTS_ENABLED=False)
        for name, value in values.items():
            patcher = mock.patch.object(self.wf.settings, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        # The USNO tables: canned, never the real site (and never the live data/sun_moon.json).
        self.usno_calls = []

        def usno(url):
            self.usno_calls.append(url)
            raise OSError("no network in tests")
        patcher = mock.patch.object(self.wf.sun_moon, "_http_get_text", usno)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now = datetime.datetime.now(datetime.timezone.utc)
        self.routes = {
            "/points/": {"properties": {"forecast": "https://nws.invalid/forecast",
                                        "observationStations": "https://nws.invalid/stations"}},
            "/stations": {"features": [{"properties": {"stationIdentifier": s}} for s in ("KOLD", "KNONE", "KGOOD")]},
            "/stations/KOLD/": self._obs(c=1.0, age_min=300),
            "/stations/KNONE/": self._obs(c=None, age_min=5),
            "/stations/KGOOD/": self._obs(c=10.0, age_min=20, rh=55.4),
            "/forecast": {"properties": {"periods": [{"name": "Tonight", "shortForecast": "Clear"}]}},
            "/alerts/": {"features": [
                {"id": "a1", "properties": {"id": "a1", "event": "Flood Warning", "headline": "Flood",
                                            "severity": "Severe", "geocode": {"SAME": ["012345"]},
                                            "description": "Water rising.", "instruction": "Move up."}},
                {"id": "junk"},
            ]},
        }
        # Raw station reports: none unless a test adds one ("/metar/stations/KXXX.TXT", "aviationweather.gov").
        self.routes["tgftp.nws.noaa.gov"] = FakeResponse(None, status=404, text="")
        self.routes["aviationweather.gov"] = FakeResponse(None, status=404, text="")
        self.asked = []
        # main()'s run-time alarm would go off later, in some other test: record it instead.
        self.limits = []
        patcher = mock.patch.object(self.wf, "limit_run_time", lambda seconds, name: self.limits.append(seconds))
        patcher.start()
        self.addCleanup(patcher.stop)
        for target in (self.wf.session, self.wf.report_session):
            patcher = mock.patch.object(target, "get", self._get)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _obs(self, c, age_min, rh=50.0, raw="KXXX full report"):
        """api.weather.gov's list for a station: one reading (a full report unless raw is empty)."""
        ts = (self.now - datetime.timedelta(minutes=age_min)).isoformat().replace("+00:00", "Z")
        return {"features": [{"properties": {"temperature": {"value": c}, "relativeHumidity": {"value": rh},
                                             "timestamp": ts, "rawMessage": raw}}]}

    def _metar(self, station, age_min, groups):
        t = self.now - datetime.timedelta(minutes=age_min)
        return f"{station} {t:%d%H%M}Z AUTO 21011KT 10SM CLR {groups}"

    def _get(self, url, timeout=None):
        self.asked.append(url)
        for key in sorted(self.routes, key=len, reverse=True):
            if key in url:
                answer = self.routes[key]
                return answer if isinstance(answer, FakeResponse) else FakeResponse(answer)
        raise AssertionError(f"unexpected URL {url}")

    def _read(self, name):
        with open(self.files[name]) as f:
            return json.load(f)

    def test_a_good_run_saves_alerts_the_freshest_reading_and_the_forecast(self):
        self.assertEqual(self.wf.run_cycle(), 0)
        current = self._read("WEATHER_CURRENT_FILE")
        self.assertEqual((current["station_id"], current["temperature_f"], current["humidity"]), ("KGOOD", 50, 55))
        self.assertAlmostEqual(current["observation_age_minutes"], 20, delta=1)
        self.assertEqual(self._read("WEATHER_FORECAST_FILE")["periods"][0]["name"], "Tonight")
        alerts = self._read("WEATHER_ALERTS_FILE")
        self.assertEqual([(a["id"], a["event"], a["locations"]) for a in alerts], [("a1", "Flood Warning", ["012345"])])
        self.assertTrue(os.path.exists(self.wf.settings.WEATHER_FETCHER_LASTRUN_FILE))
        self.assertTrue(self.asked[0].startswith("https://api.weather.gov/alerts/"))  # alerts are fetched first

    def test_alert_failure_keeps_the_old_alerts_and_marks_the_run_unhealthy(self):
        self.wf.save_json(self.files["WEATHER_ALERTS_FILE"], [{"id": "old"}])
        self.routes["/alerts/"] = FakeResponse({"error": "busy"}, status=503)
        self.routes["/points/"] = FakeResponse({}, status=503)
        self.assertEqual(self.wf.run_cycle(), 1)
        self.assertEqual(self._read("WEATHER_ALERTS_FILE"), [{"id": "old"}])
        self.assertFalse(os.path.exists(self.wf.settings.WEATHER_FETCHER_LASTRUN_FILE))

    def test_alerts_still_saved_when_the_rest_of_nws_is_down(self):
        self.routes["/points/"] = FakeResponse({}, status=500)
        self.assertEqual(self.wf.run_cycle(), 0)
        self.assertEqual(len(self._read("WEATHER_ALERTS_FILE")), 1)
        self.assertFalse(os.path.exists(self.files["WEATHER_CURRENT_FILE"]))

    def test_no_fresh_station_keeps_the_last_reading_or_writes_na(self):
        for key in ("/stations/KGOOD/",):
            self.routes[key] = FakeResponse(None, text="")  # empty body: no observation
        self.wf.run_cycle()
        self.assertEqual(self._read("WEATHER_CURRENT_FILE")["temperature_f"], "N/A")
        self.wf.save_json(self.files["WEATHER_CURRENT_FILE"], {"temperature_f": 41})
        self.wf.run_cycle()
        self.assertEqual(self._read("WEATHER_CURRENT_FILE"), {"temperature_f": 41})  # aging, not erased

    def test_a_station_that_answers_with_garbage_is_skipped(self):
        self.routes["/stations/KOLD/"] = FakeResponse(None, text="<html>oops</html>")
        self.assertEqual(self.wf.pick_observation(["KOLD", "KGOOD"])["_station_id"], "KGOOD")

    def test_raw_station_reports(self):
        now = datetime.datetime(2026, 12, 19, 16, 10, tzinfo=datetime.timezone.utc)
        parse = lambda raw, at=now: self.wf.parse_metar(raw, at)
        obs = parse("KAAA 191553Z AUTO 21011G15KT 10SM CLR 05/M04 A3015 RMK AO2 SLP218 T00501039")
        self.assertEqual((obs["temperature"]["value"], obs["timestamp"]), (5.0, "2026-12-19T15:53:00+00:00"))
        self.assertAlmostEqual(obs["relativeHumidity"]["value"], 52.6, delta=0.5)
        self.assertEqual(parse("METAR KAAA 191353Z AUTO CLR M04/M07 A3014 RMK AO2 T10391067")["temperature"]["value"], -3.9)
        self.assertEqual(parse("SPECI KAAA 191612Z 3SM -RA BR OVC008 M02/M03 A3010 RMK AO2")["temperature"]["value"], -2.0)
        self.assertEqual(parse("KAAA 191553Z 1 1/2SM BR 03/02 A3015")["temperature"]["value"], 3.0)  # not the visibility
        self.assertEqual(parse("KAAA 191553Z 05/ A3015")["relativeHumidity"]["value"], None)
        for bad in ("KAAA 191553Z AUTO CLR M/M A3015 RMK AO2", "KAAA AUTO 05/M04", "", None, "garbage"):
            self.assertIsNone(parse(bad))
        new_year = datetime.datetime(2027, 1, 1, 0, 5, tzinfo=datetime.timezone.utc)
        self.assertEqual(parse("KAAA 312353Z 01/M01", new_year)["timestamp"], "2026-12-31T23:53:00+00:00")
        self.assertEqual(parse("KAAA 201000Z 01/M01")["timestamp"][:10], "2026-11-20")   # never in the future

    def test_a_newer_station_report_beats_a_lagging_api(self):
        self.routes["/stations"] = {"features": [{"properties": {"stationIdentifier": "KAAA"}}]}
        self.routes["/stations/KAAA/"] = self._obs(c=1.0, age_min=70, rh=80)
        self.routes["/metar/stations/KAAA.TXT"] = FakeResponse(None, text="2026/12/19 15:53\n" + self._metar("KAAA", 12, "05/M04 A3015 RMK AO2 T00501039"))
        self.assertEqual(self.wf.run_cycle(), 0)
        current = self._read("WEATHER_CURRENT_FILE")
        self.assertEqual((current["station_id"], current["temperature_f"], current["humidity"]), ("KAAA", 41, 53))
        self.assertAlmostEqual(current["observation_age_minutes"], 12, delta=1)
        # NWS file down: aviationweather.gov has the same reports, newest first.
        self.routes["/metar/stations/KAAA.TXT"] = FakeResponse(None, status=503, text="")
        self.routes["aviationweather.gov"] = FakeResponse(None, text="\n".join(
            ["METAR " + self._metar("KAAA", 5, "06/M04 A3015"), "METAR " + self._metar("KAAA", 65, "04/M04 A3015")]))
        self.wf.run_cycle()
        self.assertEqual(self._read("WEATHER_CURRENT_FILE")["temperature_f"], 43)
        # Both down: api.weather.gov as before.
        self.routes["aviationweather.gov"] = FakeResponse(None, status=502, text="")
        self.wf.run_cycle()
        self.assertEqual(self._read("WEATHER_CURRENT_FILE")["temperature_f"], 34)
        # An older station report loses to a newer API reading.
        self.routes["/metar/stations/KAAA.TXT"] = FakeResponse(None, text=self._metar("KAAA", 90, "09/M04 A3015"))
        self.routes["/stations/KAAA/"] = self._obs(c=2.0, age_min=30)
        self.wf.run_cycle()
        self.assertEqual(self._read("WEATHER_CURRENT_FILE")["temperature_f"], 36)

    def test_api_reading_without_numbers_uses_its_raw_report(self):
        self.routes["/stations"] = {"features": [{"properties": {"stationIdentifier": s}} for s in ("KAAA", "KBBB")]}
        listed = self._obs(c=None, age_min=10, rh=None)
        listed["features"][0]["properties"]["rawMessage"] = self._metar("KAAA", 10, "02/M05 A3015 RMK AO2 T00221050")
        self.routes["/stations/KAAA/"] = listed
        self.routes["/stations/KBBB/"] = self._obs(c=1.0, age_min=5)
        with mock.patch.object(self.wf.settings, "WEATHER_STATION_REPORTS", False):
            self.assertEqual(self.wf.run_cycle(), 0)
        current = self._read("WEATHER_CURRENT_FILE")
        self.assertEqual((current["station_id"], current["temperature_f"]), ("KAAA", 36))   # not the next station
        self.assertFalse([u for u in self.asked if "tgftp" in u or "aviationweather" in u])   # setting off: not asked

    def test_whole_degree_readings_between_full_reports_are_skipped(self):
        self.routes["/stations"] = {"features": [{"properties": {"stationIdentifier": "KAAA"}}]}
        between = self._obs(c=9.0, age_min=5, raw="")["features"]          # newer, whole degrees only
        full = self._obs(c=9.4, age_min=22, rh=42)["features"]
        self.routes["/stations/KAAA/"] = {"features": between + full}
        self.wf.run_cycle()
        current = self._read("WEATHER_CURRENT_FILE")
        self.assertEqual((current["temperature_f"], round(current["observation_age_minutes"])), (49, 22))
        # A station that never sends full reports still gives its newest reading.
        self.routes["/stations/KAAA/"] = {"features": between + self._obs(c=7.0, age_min=40, raw="")["features"]}
        self.wf.run_cycle()
        self.assertEqual(self._read("WEATHER_CURRENT_FILE")["temperature_f"], 48)

    def test_failed_forecast_keeps_the_old_forecast(self):
        self.wf.save_json(self.files["WEATHER_FORECAST_FILE"], {"periods": ["old"]})
        self.routes["/forecast"] = FakeResponse({}, status=500)
        self.assertEqual(self.wf.run_cycle(), 0)
        self.assertEqual(self._read("WEATHER_FORECAST_FILE"), {"periods": ["old"]})

    def test_sun_moon_tables_go_to_the_settings_file_and_never_block(self):
        from tests.test_sun_moon import usno_page
        self.assertEqual(self.wf.run_cycle(), 0)                     # USNO down: the rest still runs
        self.assertTrue(self.usno_calls)
        self.assertIsNotNone(self._read("WEATHER_FORECAST_FILE"))
        os.remove(self.files["SUN_MOON_FILE"])                         # forget the failure

        def usno(url):
            year = int(url.split("year=")[1].split("&")[0])
            return usno_page("sun" if "task=0" in url else "moon", year)
        with mock.patch.object(self.wf.sun_moon, "_http_get_text", usno):
            self.assertEqual(self.wf.run_cycle(), 0)
        saved = self._read("SUN_MOON_FILE")
        self.assertEqual((saved["lat"], saved["lon"]), (40.0, -90.0))
        self.assertIn(str(datetime.datetime.now().year), saved["years"])
        with mock.patch.object(self.wf.settings, "SUN_MOON_TIMES", False):
            self.usno_calls.clear()
            os.remove(self.files["SUN_MOON_FILE"])
            self.wf.run_cycle()
            self.assertEqual(self.usno_calls, [])
            self.assertFalse(os.path.exists(self.files["SUN_MOON_FILE"]))

    def test_observation_times(self):
        parse = self.wf._parse_observation_timestamp
        self.assertEqual(parse("2026-12-17T10:00:00Z"), datetime.datetime(2026, 12, 17, 10, tzinfo=datetime.timezone.utc))
        self.assertEqual(parse("2026-12-17T10:00:00").tzinfo, datetime.timezone.utc)  # no zone: taken as UTC
        self.assertEqual(parse("2026-12-17T04:00:00-06:00").hour, 10)
        for bad in (None, "", "not a time", 12):
            self.assertIsNone(parse(bad))
        self.assertEqual(self.wf._observation_is_fresh({}, 90), (False, None))

    def test_a_second_copy_does_not_run(self):
        with mock.patch.object(self.wf, "acquire_instance_lock", lambda path: False), \
             mock.patch.object(self.wf, "run_cycle", side_effect=AssertionError("must not run")):
            self.assertEqual(self.wf.main(), 0)

    def test_alerts_only_check_saves_new_alerts_and_nothing_else(self):
        self.assertEqual(self.wf.main(["--alerts-only"]), 0)
        self.assertEqual([a["id"] for a in self._read("WEATHER_ALERTS_FILE")], ["a1"])
        self.assertTrue(all("/alerts/" in url for url in self.asked))
        for name in ("WEATHER_CURRENT_FILE", "WEATHER_FORECAST_FILE", "SUN_MOON_FILE"):
            self.assertFalse(os.path.exists(self.files[name]), name)
        self.assertFalse(os.path.exists(self.wf.settings.WEATHER_FETCHER_LASTRUN_FILE))  # full runs' health mark

    def test_an_nws_alert_without_a_headline_still_gets_one(self):
        props = {"event": "Flash Flood Warning", "areaDesc": "Demo County, NY", "sent": "2026-12-19T14:05:00-05:00"}
        first = self.wf._fallback_headline(props)
        self.assertEqual(first, "Flash Flood Warning for Demo County, NY (issued 2026-12-19 14:05)")
        self.assertEqual(self.wf._fallback_headline(dict(props)), first)    # stable: sent once, not every check
        self.assertEqual(self.wf._fallback_headline({}), "Weather alert")

    def test_a_slow_full_run_does_not_stop_the_one_minute_alert_check(self):
        """The full fetch holds its lock for its whole run (forecast retries can take minutes);
        the alert check needs only the alerts lock, free again once the full run's alerts are done."""
        full = os.path.join(self.wf.settings.DATA_DIR, "weather_fetcher.lock")
        self.assertTrue(self.wf.acquire_instance_lock(full))
        try:
            self.assertEqual(self.wf.main(["--alerts-only"]), 0)
        finally:
            self.wf.release_instance_lock(full)
        self.assertEqual([a["id"] for a in self._read("WEATHER_ALERTS_FILE")], ["a1"])

    def test_alert_checks_never_overlap(self):
        alerts = self.wf._alerts_lock_path()
        held = lambda path: path != alerts   # another run holds the alerts lock
        with mock.patch.object(self.wf, "acquire_instance_lock", held):
            self.assertEqual(self.wf.main(["--alerts-only"]), 0)   # skipped, quietly
        self.assertFalse(os.path.exists(self.files["WEATHER_ALERTS_FILE"]))
        with mock.patch.object(self.wf, "acquire_instance_lock", held), \
             mock.patch.object(self.wf, "update_alerts_file", side_effect=AssertionError("must not run")):
            self.wf.main()                                     # the full run skips its alerts step too

    def test_alerts_only_check_leaves_unchanged_alerts_alone(self):
        self.wf.main(["--alerts-only"])
        os.utime(self.files["WEATHER_ALERTS_FILE"], (1, 1))
        with self.assertNoLogs(level="INFO"):
            self.assertEqual(self.wf.main(["--alerts-only"]), 0)
        self.assertEqual(os.path.getmtime(self.files["WEATHER_ALERTS_FILE"]), 1)

    def test_alerts_only_check_failure_keeps_the_old_alerts(self):
        self.wf.save_json(self.files["WEATHER_ALERTS_FILE"], [{"id": "old"}])
        self.routes["/alerts/"] = FakeResponse({"error": "busy"}, status=503)
        self.assertEqual(self.wf.main(["--alerts-only"]), 1)
        self.assertEqual(self._read("WEATHER_ALERTS_FILE"), [{"id": "old"}])

    def test_alerts_only_check_logs_an_outage_once_an_hour_not_every_minute(self):
        self.routes["/alerts/"] = FakeResponse({"error": "busy"}, status=503)
        with self.assertLogs(level="ERROR") as logs:
            self.assertEqual(self.wf.main(["--alerts-only"]), 1)
        self.assertEqual(len(logs.output), 1)
        self.assertIn("logged once an hour", logs.output[0])
        with self.assertNoLogs(level="INFO"):
            for _ in range(3):                                   # the next minutes: nothing
                self.assertEqual(self.wf.main(["--alerts-only"]), 1)
        state_file = os.path.join(self.dir, self.wf.ALERTS_CHECK_STATE_FILE)
        with open(state_file) as f:
            state = json.load(f)
        self.wf.save_json(state_file, {"failing_since": state["failing_since"] - 3700, "last_logged": state["last_logged"] - 3700})
        with self.assertLogs(level="ERROR") as logs:            # an hour on: one reminder
            self.wf.main(["--alerts-only"])
        self.assertIn("still failing (62 min)", logs.output[0])
        with self.assertNoLogs(level="INFO"):
            self.wf.main(["--alerts-only"])
        self.routes["/alerts/"] = {"features": []}
        with self.assertLogs(level="INFO") as logs:             # back: one line, state cleared
            self.assertEqual(self.wf.main(["--alerts-only"]), 0)
        self.assertTrue(any("working again after 62 min" in line for line in logs.output))
        self.assertFalse(os.path.exists(state_file))
        with self.assertNoLogs(level="INFO"):
            self.wf.main(["--alerts-only"])

    def test_full_run_still_logs_every_alert_failure(self):
        self.routes["/alerts/"] = FakeResponse({"error": "busy"}, status=503)
        for _ in range(2):
            with self.assertLogs(level="ERROR") as logs:
                self.wf.run_cycle()
            self.assertTrue(any("Failed to fetch alerts" in line for line in logs.output))

    def test_alerts_only_check_steps_aside_quietly_for_a_running_fetch(self):
        with mock.patch.object(self.wf, "acquire_instance_lock", lambda path: False), \
             mock.patch.object(self.wf, "update_alerts_file", side_effect=AssertionError("must not run")), \
             self.assertNoLogs(level="WARNING"):
            self.assertEqual(self.wf.main(["--alerts-only"]), 0)

    def test_alerts_only_check_has_a_short_time_limit(self):
        self.wf.main(["--alerts-only"])
        self.wf.main([])
        self.assertEqual(self.limits, [self.wf.ALERTS_ONLY_SECONDS, 600])
        self.assertLess(self.wf.ALERTS_ONLY_SECONDS, 60)

    def test_cron_runs_the_alert_check_in_the_minutes_between_full_runs(self):
        lines = [l for l in (ROOT / "scripts" / "crontab.meshweather").read_text().splitlines()
                 if "weather_fetcher.py" in l and not l.startswith("#")]
        full, = [l for l in lines if "--alerts-only" not in l]
        quick, = [l for l in lines if "--alerts-only" in l]
        self.assertTrue(full.startswith("*/5 "))
        minutes = set()
        for part in quick.split()[0].split(","):
            lo, hi = map(int, part.split("-"))
            minutes |= set(range(lo, hi + 1))
        self.assertEqual(minutes, {m for m in range(60) if m % 5})
        self.assertEqual(quick.split()[1:5], ["*", "*", "*", "*"])

    def test_save_json_never_leaves_a_half_written_file(self):
        target = os.path.join(self.dir, "sub", "x.json")
        self.wf.save_json(target, {"a": 1})
        with mock.patch.object(self.wf.json, "dump", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.wf.save_json(target, {"a": 2})
        with open(target) as f:
            self.assertEqual(json.load(f), {"a": 1})


class SettingsDocsTests(unittest.TestCase):
    def test_every_setting_is_documented(self):
        import re
        code = (ROOT / "settings.py").read_text()
        keys = set(re.findall(r'(?:getenv|_getenv_\w+|_env_\w+|_env|_forecast_time|_interval)\(\s*["\']([A-Z0-9_]+)', code))
        for php in (ROOT / "www").rglob("*.php"):
            keys |= set(re.findall(r"gb_get_env_value\(\s*'([A-Z0-9_]+)'", php.read_text()))
        example = set(re.findall(r"(?m)^#?([A-Z][A-Z0-9_]+)=", (ROOT / ".env.example").read_text()))
        self.assertGreater(len(keys), 80)
        doc = (ROOT / "Docs" / "SETTINGS.md").read_text()
        missing = sorted(k for k in keys | example if f"`{k}`" not in doc)
        self.assertEqual(missing, [], "add these to Docs/SETTINGS.md")
        self.assertEqual(sorted(example - keys), [], ".env.example names settings nothing reads")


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
        # development only; SHARING.md describes the public source copy, not an installation
        not_shipped = {".gitignore", "go", "SHARING.md"}
        self.assertEqual(top - listed - not_shipped, set(), "tracked but left out of the release package")
        self.assertIn("LICENSE", listed)
        # The bundled Leaflet, Tailwind and Inter licenses must ship with the files they cover.
        self.assertIn("THIRD_PARTY_NOTICES.md", listed)
        self.assertIn("third_party", listed)

    def test_private_collaboration_workflow_is_excluded(self):
        spec = importlib.util.spec_from_file_location("build_release_artifact", ROOT / "scripts" / "build_release_artifact.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        private = (
            "Docs/COLLABORATIVE_REPAIR.md",
            "scripts/guardianbridge_automation.sh",
            "scripts/guardianbridge_collaborate.py",
            "scripts/guardianbridge_review.sh",
            "scripts/guardianbridge_two_hour.sh",
        )
        self.assertTrue(all(mod._should_exclude(Path(path)) for path in private))
        self.assertFalse(mod._should_exclude(Path("scripts/build_release_artifact.py")))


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
