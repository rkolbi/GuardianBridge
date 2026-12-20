"""MAP's active weather alerts (PHP) must be exactly the alerts the dispatcher sends (Python).

Both read nws_alerts.json and same_alerts.json and decide, each in its own language, which
alerts are still active and when a NOAA Weather Radio alert is the same warning NWS reported.
Here both get the same files, many times over, and must agree.
"""
import json
import random
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_dispatcher_review as tr  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
PHP = shutil.which("php")


class LocalZone:
    """The gateway's zone with the pytz-style localize() the dispatcher calls."""

    def __init__(self, name):
        self.zone = ZoneInfo(name)

    def localize(self, dt):
        return dt.replace(tzinfo=self.zone)

    def utcoffset(self, dt):
        return self.zone.utcoffset(dt)


class AlertParityTests(tr.DispatcherReviewTests):
    def setUp(self):
        super().setUp()
        if not PHP:
            self.skipTest("php not installed")
        self.dir = Path(tempfile.mkdtemp(prefix="gb-parity-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        settings = self.dispatcher.settings
        self._patch(settings, "WEATHER_ALERTS_FILE", str(self.dir / "nws_alerts.json"))
        self._patch(settings, "SAME_ALERTS_FILE", str(self.dir / "same_alerts.json"))
        self._patch(settings, "FEMA_ALERTS_FILE", str(self.dir / "fema_alerts.json"))
        zone = self._php("echo gb_wx_local_tz()->getName();")
        self.zone = ZoneInfo(zone)
        self._patch(self.core, "local_tz", LocalZone(zone))

    def _php(self, body):
        code = f"require {json.dumps(str(REPO / 'www' / 'map-items' / 'weather_alerts.php'))};\n{body}"
        result = subprocess.run([PHP, "-r", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        return result.stdout

    def _write(self, nws, radio):
        (self.dir / "nws_alerts.json").write_text(json.dumps(nws))
        (self.dir / "same_alerts.json").write_text(json.dumps(radio))

    def _both(self, scenarios, now):
        """Headlines each side considers active, for every scenario."""
        php_side, py_side = [], []
        batch = []
        for scenario in scenarios:
            nws, radio = scenario[0], scenario[1]
            sub = self.dir / f"s{len(batch)}"
            sub.mkdir()
            (sub / "nws_alerts.json").write_text(json.dumps(nws))
            (sub / "same_alerts.json").write_text(json.dumps(radio))
            if len(scenario) > 2:
                (sub / "fema_alerts.json").write_text(json.dumps(scenario[2]))
            batch.append(str(sub))
            self._patch(self.dispatcher.settings, "WEATHER_ALERTS_FILE", str(sub / "nws_alerts.json"))
            self._patch(self.dispatcher.settings, "SAME_ALERTS_FILE", str(sub / "same_alerts.json"))
            self._patch(self.dispatcher.settings, "FEMA_ALERTS_FILE", str(sub / "fema_alerts.json"))
            py_side.append(sorted(self.weather.load_active_alert_headlines(now) or []))
        out = self._php(
            f"$now = {int(now.timestamp())};\n"
            f"foreach (json_decode({json.dumps(json.dumps(batch))}, true) as $d) {{\n"
            "  $h = array_map(function ($a) { return $a['headline']; }, gb_active_weather_alerts($d, $now)['alerts']);\n"
            "  sort($h, SORT_STRING); echo json_encode($h), \"\\n\";\n}\n")
        php_side = [json.loads(line) for line in out.splitlines()]
        return php_side, py_side

    def test_known_cases(self):
        now = datetime(2026, 12, 17, 18, 0, tzinfo=timezone.utc)
        iso = lambda dt: dt.isoformat()  # noqa: E731
        future, past = iso(now + timedelta(hours=2)), iso(now - timedelta(minutes=1))
        issued = now - timedelta(minutes=30)

        def nws(h, **kw):
            return dict({"headline": h, "event": "Tornado Warning", "locations": ["029001"], "issued": iso(issued),
                         "expires": future}, **kw)

        def radio(h, **kw):
            return dict(nws(h), source="NOAA Weather Radio", **kw)

        cases = [
            ([nws("N")], [radio("R")]),                                                    # same warning: once
            ([nws("N")], [radio("R", locations=["129001"])]),                              # part of the county: same
            ([nws("N")], [radio("R", issued=iso(issued + timedelta(seconds=59)))]),         # minute rounding
            ([nws("N", issued="2026-12-17T17:29:58Z")], [radio("R", issued="2026-12-17T17:30:00Z")]),  # across a minute
            ([nws("N")], [radio("R", issued=iso(issued + timedelta(seconds=121)))]),        # different issue: both
            ([nws("N")], [radio("R", locations=["029003"])]),                               # different county: both
            ([nws("N")], [radio("R", event="tornado warning")]),                            # case ignored
            ([nws("N")], [radio("R", event="Flood Warning")]),                              # other event: both
            ([nws("N", expires=past)], [radio("R")]),                                       # NWS over: radio stays
            ([nws("N", expires=None, ends=past)], []),                                      # only "ends": over
            ([nws("N", expires="", ends=future)], []),
            ([nws("N", expires="2026-12-17 11:00:00")], []),                                # local time, no zone
            ([nws("N", expires="2026-12-17 13:00:00")], []),
            ([nws("N")], [radio("R", issued=None)]),                                        # no issue time: shown
            ([nws("N")], [radio("R", locations="029001")]),                                 # bad codes: shown
            ([nws("N"), {"headline": ""}, "junk", nws("N")], []),                           # junk and repeats
            ([nws("N", issued="2026-12-17T17:30:00-06:00")], [radio("R", issued="2026-12-17T23:30:30Z")]),
        ]
        fema = lambda h, **kw: dict(nws(h), source="FEMA", event="Civil Emergency Message", **kw)  # noqa: E731
        cases += [
            ([], [], [fema("F")]),                                                        # FEMA alone
            ([nws("N")], [radio("R")], [fema("F"), fema("G", expires=past), "junk"]),      # with the others; expired gone
            ([], [], "not a list"),                                                         # unreadable FEMA file
        ]
        php_side, py_side = self._both(cases, now)
        for i, (p, y) in enumerate(zip(php_side, py_side)):
            self.assertEqual(p, y, f"case {i}: MAP shows {p}, the mesh is sent {y}")
        self.assertEqual(py_side[-3], ["F"])
        self.assertEqual(py_side[-2], ["F", "N"])
        self.assertEqual(py_side[0], ["N"])
        self.assertEqual(py_side[1], ["N"])
        self.assertEqual(py_side[3], ["N"])
        self.assertEqual(py_side[4], ["N", "R"])
        self.assertEqual(py_side[8], ["R"])
        self.assertEqual(py_side[9], [])

    def test_random_alert_sets_agree(self):
        rnd = random.Random(20261217)
        now = datetime(2026, 12, 17, 18, 0, tzinfo=timezone.utc)
        events = ["Tornado Warning", "tornado warning", "Flood Warning", "", "Winter Storm Warning"]
        counties = ["029001", "129001", "029003", "929003", "02900", "x29001"]

        def when(offset_s, style):
            t = now + timedelta(seconds=offset_s)
            if style == 0:
                return t.isoformat()
            if style == 1:
                return t.strftime("%Y-%m-%dT%H:%M:%SZ")
            if style == 2:
                return t.astimezone(self.zone).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")  # local, no zone
            if style == 3:
                return t.astimezone(timezone(timedelta(hours=-6))).isoformat()
            return t.strftime("%Y-%m-%dT%H:%MZ")

        def alert(i, source):
            a = {"headline": f"{source[0]}{i}-{rnd.randrange(3)}", "event": rnd.choice(events),
                 "locations": rnd.sample(counties[:4], rnd.randint(1, 2)) if rnd.random() < 0.9 else [rnd.choice(counties)],
                 "issued": when(-1800 + rnd.choice([0, 30, 59, 61, 119, 121, 3600]), rnd.randrange(5))}
            r = rnd.random()
            if r < 0.6:
                a["expires"] = when(rnd.choice([-3600, -1, 1, 3600]), rnd.choice([0, 1, 3]))
            elif r < 0.8:
                a["ends"] = when(rnd.choice([-60, 7200]), 0)
            if source != "NWS":
                a["source"] = "NOAA Weather Radio"
            return a

        scenarios = [([alert(i, "NWS") for i in range(rnd.randint(0, 3))],
                      [alert(i, "Radio") for i in range(rnd.randint(0, 3))]) for _ in range(150)]
        php_side, py_side = self._both(scenarios, now)
        for i, (p, y) in enumerate(zip(php_side, py_side)):
            self.assertEqual(p, y, f"scenario {i}: MAP shows {p}, the mesh is sent {y}\n{json.dumps(scenarios[i])}")


for _name in dir(tr.DispatcherReviewTests):
    if _name.startswith("test_") and _name not in AlertParityTests.__dict__:
        setattr(AlertParityTests, _name, None)
del _name
