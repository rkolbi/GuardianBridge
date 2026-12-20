"""Sun and moon times: USNO yearly table parsing, the yearly cache, local time, forecast messages."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import sun_moon  # noqa: E402

EASTERN = ZoneInfo("America/New_York")


def usno_page(kind, year, rise_of=None, set_of=None):
    """A page laid out like USNO's yearly table (Universal Time). rise_of/set_of(month, day)
    give "HHMM" or "" (no event that day)."""
    rise_of = rise_of or (lambda m, d: "1220")
    set_of = set_of or (lambda m, d: "2135")
    title = "Rise and Set for the Sun" if kind == "sun" else "Rise and Set for the Moon"
    lines = ["<html><body><pre>", f"Location: W074 00, N40 42       {title} for {year}",
             "                    Universal Time", "Day Rise  Set ..."]
    for day in range(1, 32):
        row = f"{day:02d}"
        for month in range(1, 13):
            try:
                date(year, month, day)
            except ValueError:
                row += " " * 11
                continue
            r, s = rise_of(month, day), set_of(month, day)
            row += f"  {r or '    '} {s or '    '}"
        lines.append(row)
    return "\n".join(lines + ["</pre></body></html>"])


def fake_get(calls, fail=False):
    def get(url):
        calls.append(url)
        if fail:
            raise OSError("offline")
        year = int(url.split("year=")[1].split("&")[0])
        kind = "sun" if "task=0" in url else "moon"
        return usno_page(kind, year)
    return get


class ParseTests(unittest.TestCase):
    def test_parses_every_day(self):
        days = sun_moon.parse_table(usno_page("sun", 2026), "sun")
        self.assertEqual(len(days), 365)
        self.assertEqual(days["12-19"], ["1220", "2135"])
        self.assertNotIn("02-29", days)
        self.assertEqual(len(sun_moon.parse_table(usno_page("sun", 2028), "sun")), 366)

    def test_missing_moon_event_kept_as_none(self):
        page = usno_page("moon", 2026, rise_of=lambda m, d: "" if (m, d) == (12, 20) else "1730")
        days = sun_moon.parse_table(page, "moon")
        self.assertEqual(days["12-20"], [None, "2135"])

    def test_rejects_wrong_or_partial_pages(self):
        with self.assertRaises(ValueError):
            sun_moon.parse_table(usno_page("sun", 2026), "moon")        # wrong table
        with self.assertRaises(ValueError):
            sun_moon.parse_table(usno_page("sun", 2026).replace("Universal Time", "Local"), "sun")
        with self.assertRaises(ValueError):
            sun_moon.parse_table("<html>Rise and Set for the Sun Universal Time</html>", "sun")


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="gb-sunmoon-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.path = os.path.join(self.dir, "sun_moon.json")

    def test_downloads_once_a_year_and_next_year_in_december(self):
        calls = []
        june = datetime(2026, 6, 1, 12, tzinfo=timezone.utc)
        self.assertTrue(sun_moon.update_cache(self.path, 40.7, -74.0, june, fake_get(calls)))
        self.assertEqual(len(calls), 2)                       # sun + moon for 2026
        sun_moon.update_cache(self.path, 40.7, -74.0, june + timedelta(days=30), fake_get(calls))
        self.assertEqual(len(calls), 2)                       # nothing new
        sun_moon.update_cache(self.path, 40.7, -74.0, datetime(2026, 12, 5, 18, tzinfo=timezone.utc),
                              fake_get(calls))
        self.assertEqual(len(calls), 4)                       # 2027 fetched in December
        self.assertEqual(sorted(sun_moon.load_cache(self.path)["years"]), ["2026", "2027"])

    def test_failure_waits_before_retrying_and_keeps_old_data(self):
        calls = []
        now = datetime(2026, 6, 1, 12, tzinfo=timezone.utc)
        self.assertFalse(sun_moon.update_cache(self.path, 40.7, -74.0, now, fake_get(calls, fail=True)))
        self.assertEqual(len(calls), 1)
        sun_moon.update_cache(self.path, 40.7, -74.0, now + timedelta(hours=1), fake_get(calls))
        self.assertEqual(len(calls), 1)                       # still waiting
        self.assertTrue(sun_moon.update_cache(self.path, 40.7, -74.0, now + timedelta(hours=7), fake_get(calls)))

    def test_moving_the_gateway_downloads_again(self):
        calls = []
        now = datetime(2026, 6, 1, 12, tzinfo=timezone.utc)
        sun_moon.update_cache(self.path, 40.7, -74.0, now, fake_get(calls))
        sun_moon.update_cache(self.path, 40.705, -74.0, now, fake_get(calls))
        self.assertEqual(len(calls), 2)                       # small change: same tables
        sun_moon.update_cache(self.path, 45.0, -74.0, now, fake_get(calls))
        self.assertEqual(len(calls), 4)
        self.assertIn("lat=45.0000", calls[-1])

    def test_never_raises_on_a_broken_file(self):
        with open(self.path, "w") as f:
            f.write("{not json")
        self.assertTrue(sun_moon.update_cache(self.path, 40.7, -74.0, datetime(2026, 6, 1, tzinfo=timezone.utc),
                                              fake_get([])))


class LocalTimeTests(unittest.TestCase):
    def cache(self, years=(2026,), moon_rise=None):
        out = {"years": {}}
        for y in years:
            out["years"][str(y)] = {
                "sun": sun_moon.parse_table(usno_page("sun", y), "sun"),
                "moon": sun_moon.parse_table(usno_page("moon", y, rise_of=moon_rise or (lambda m, d: "1730"),
                                                       set_of=lambda m, d: "0650"), "moon")}
        return out

    def test_winter_and_summer_local_times(self):
        c = self.cache()
        t = sun_moon.times_for(date(2026, 12, 19), c, EASTERN)
        self.assertEqual((t["sunrise"].hour, t["sunrise"].minute), (7, 20))    # 12:20 UT - 5 h
        self.assertEqual((t["sunset"].hour, t["sunset"].minute), (16, 35))
        t = sun_moon.times_for(date(2026, 6, 21), c, EASTERN)
        self.assertEqual((t["sunrise"].hour, t["sunrise"].minute), (8, 20))    # daylight time: - 4 h
        self.assertEqual(sun_moon.summary(date(2026, 12, 19), c, short=True, tz=EASTERN),
                         "Sunrise 7:20a, sunset 4:35p. Moonrise 12:30p, moonset 1:50a.")
        self.assertEqual(sun_moon.summary(date(2026, 12, 19), c, tz=EASTERN),
                         "Sunrise 7:20 AM, sunset 4:35 PM. Moonrise 12:30 PM, moonset 1:50 AM.")

    def test_event_after_midnight_ut_belongs_to_the_local_day_before(self):
        # Sunset 21:35 UT on Dec 19 is 4:35 PM on Dec 19; a 00:30 UT event on Dec 20 is Dec 19 local.
        c = self.cache(moon_rise=lambda m, d: "0030")
        t = sun_moon.times_for(date(2026, 12, 19), c, EASTERN)
        self.assertEqual((t["moonrise"].day, t["moonrise"].hour, t["moonrise"].minute), (19, 19, 30))

    def test_no_moon_event_and_uncovered_days(self):
        c = self.cache(moon_rise=lambda m, d: "")
        self.assertIn("Moonset 1:50a.", sun_moon.summary(date(2026, 12, 19), c, short=True, tz=EASTERN))
        self.assertEqual(sun_moon.summary(date(2026, 12, 31), c, tz=EASTERN), "")   # needs Jan 1 2027
        self.assertEqual(sun_moon.summary(date(2026, 12, 19), {}, tz=EASTERN), "")
        self.assertNotEqual(sun_moon.summary(date(2026, 12, 31), self.cache((2026, 2027)), tz=EASTERN), "")


class ForecastMessageTests(unittest.TestCase):
    def setUp(self):
        from tests.test_dispatcher import _import_dispatcher, restore_settings_after
        self.dispatcher = _import_dispatcher()
        restore_settings_after(self, self.dispatcher.settings)
        self.dir = tempfile.mkdtemp(prefix="gb-sunmoon-fc-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        s = self.dispatcher.settings
        s.SUN_MOON_FILE = os.path.join(self.dir, "sun_moon.json")
        s.WEATHER_FORECAST_FILE = os.path.join(self.dir, "weather_forecast.json")
        s.DISPATCHER_STATE_FILE = os.path.join(self.dir, "dispatcher_state.json")
        s.SUN_MOON_TIMES = True
        self.weather = self.dispatcher.weather
        cache = LocalTimeTests.cache(LocalTimeTests(), (2026, 2027))
        with open(s.SUN_MOON_FILE, "w") as f:
            json.dump(cache, f)
        p = mock.patch.object(self.dispatcher.core, "local_tz", EASTERN)
        p.start()
        self.addCleanup(p.stop)

    def test_morning_today_evening_tomorrow(self):
        now = datetime(2026, 12, 19, 7, 0, tzinfo=EASTERN)
        self.assertEqual(self.weather.sun_moon_line(now, evening=False),
                         "Sunrise 7:20a, sunset 4:35p. Moonrise 12:30p, moonset 1:50a.")
        self.assertTrue(self.weather.sun_moon_line(now, evening=True).startswith("Tomorrow: Sunrise"))

    def test_off_or_missing_gives_nothing(self):
        now = datetime(2026, 12, 19, 7, 0, tzinfo=EASTERN)
        self.dispatcher.settings.SUN_MOON_TIMES = False
        self.assertEqual(self.weather.sun_moon_line(now, False), "")
        self.dispatcher.settings.SUN_MOON_TIMES = True
        os.remove(self.dispatcher.settings.SUN_MOON_FILE)
        self.assertEqual(self.weather.sun_moon_line(now, False), "")

    def test_current_weather_broadcast_stays_without_times(self):
        """User choice: the regular current-weather messages stay short (times only in forecasts and wx)."""
        s = self.dispatcher.settings
        s.WEATHER_CURRENT_FILE = os.path.join(self.dir, "weather_current.json")
        now = datetime(2026, 12, 19, 8, 0, tzinfo=EASTERN)
        with open(s.WEATHER_CURRENT_FILE, "w") as f:
            json.dump({"temperature_f": 23, "humidity": 85, "timestamp": now.isoformat()}, f)
        sent = []
        p = mock.patch.object(self.weather, "broadcast_to_subscribers", lambda msg, key, **kw: sent.append(msg))
        p.start()
        self.addCleanup(p.stop)
        with mock.patch.object(self.dispatcher.core, "dispatcher_state", {}):
            self.weather.handle_periodic_weather_broadcasts(now, initial_broadcast=True)
        self.assertEqual(len(sent), 1)
        self.assertTrue(sent[0].endswith("Currently: 23°F, 85%RH"), sent[0])

    def test_scheduled_broadcast_includes_times_and_fits(self):
        self.dispatcher.settings.FORECAST_SEND_TIMES = ["07:00"]
        with open(self.dispatcher.settings.WEATHER_FORECAST_FILE, "w") as f:
            json.dump({"periods": [{"name": "Today", "isDaytime": True, "shortForecast": "Sunny",
                                    "temperature": 52, "temperatureUnit": "F",
                                    "startTime": "2026-12-19T06:00:00-05:00",
                                    "endTime": "2026-12-19T18:00:00-05:00"}]}, f)
        sent = []
        p = mock.patch.object(self.weather, "broadcast_to_subscribers", lambda msg, key, **kw: sent.append(msg))
        p.start()
        self.addCleanup(p.stop)
        with mock.patch.object(self.dispatcher.core, "dispatcher_state", {}):
            self.weather.handle_daily_forecasts(datetime(2026, 12, 19, 7, 1, tzinfo=EASTERN))
        self.assertEqual(len(sent), 1)
        self.assertIn("Today: Sunny, 52°F. Sunrise 7:20a, sunset 4:35p.", sent[0])
        self.assertLessEqual(len(sent[0].encode()), 200)


if __name__ == "__main__":
    unittest.main()
