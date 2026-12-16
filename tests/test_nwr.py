"""NOAA Weather Radio: every SAME message decoded, fine-tuned stations, the NWS station list."""
import importlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

# The complete list at https://www.weather.gov/nwr/eventcodes (2026-12-12).
OFFICIAL_EVENT_CODES = {
    "BZW": "Blizzard Warning", "CFA": "Coastal Flood Watch", "CFW": "Coastal Flood Warning", "DSW": "Dust Storm Warning",
    "EWW": "Extreme Wind Warning", "FFA": "Flash Flood Watch", "FFW": "Flash Flood Warning", "FFS": "Flash Flood Statement",
    "FLA": "Flood Watch", "FLW": "Flood Warning", "FLS": "Flood Statement", "HWA": "High Wind Watch",
    "HWW": "High Wind Warning", "HUA": "Hurricane Watch", "HUW": "Hurricane Warning", "HLS": "Hurricane Statement",
    "SVA": "Severe Thunderstorm Watch", "SVR": "Severe Thunderstorm Warning", "SVS": "Severe Weather Statement",
    "SQW": "Snow Squall Warning", "SMW": "Special Marine Warning", "SPS": "Special Weather Statement",
    "SSA": "Storm Surge Watch", "SSW": "Storm Surge Warning", "TOA": "Tornado Watch", "TOR": "Tornado Warning",
    "TRA": "Tropical Storm Watch", "TRW": "Tropical Storm Warning", "TSA": "Tsunami Watch", "TSW": "Tsunami Warning",
    "WSA": "Winter Storm Watch", "WSW": "Winter Storm Warning",
    "AVA": "Avalanche Watch", "AVW": "Avalanche Warning", "BLU": "Blue Alert", "CAE": "Child Abduction Emergency",
    "CDW": "Civil Danger Warning", "CEM": "Civil Emergency Message", "EQW": "Earthquake Warning",
    "EVI": "Evacuation Immediate", "FRW": "Fire Warning", "HMW": "Hazardous Materials Warning",
    "LEW": "Law Enforcement Warning", "LAE": "Local Area Emergency", "TOE": "911 Telephone Outage Emergency",
    "NUW": "Nuclear Power Plant Warning", "RHW": "Radiological Hazard Warning", "SPW": "Shelter in Place Warning",
    "VOW": "Volcano Warning",
    "ADR": "Administrative Message", "DMO": "Practice/Demo Warning", "RMT": "Required Monthly Test",
    "RWT": "Required Weekly Test",
}

STATION_DOC = {
    "stations": [
        {"callsign": "KXI38", "site": "West Plains", "location": "", "state": "MO", "freq": "162.525", "lat": 36.7, "lon": -91.9,
         "power_w": 300, "status": "NORMAL", "wfo": "Springfield, MO",
         "counties": [{"same": "029091", "county": "Howell", "st": "MO", "state": "Missouri", "remarks": ""},
                      {"same": "829091", "county": "Howell", "st": "MO", "state": "Missouri", "remarks": "SOUTH"},
                      {"same": "029149", "county": "Oregon", "st": "MO", "state": "Missouri", "remarks": ""}]},
    ]
}


class SameDecodingTests(unittest.TestCase):
    def setUp(self):
        self.r = importlib.import_module("noaa_same_receiver")
        self.n = importlib.import_module("nwr_stations")
        names = {"loaded_at": 1e18, "index": self.n.same_index(STATION_DOC["stations"]),
                 "states": self.n.state_by_fips(STATION_DOC["stations"])}
        patcher = mock.patch.object(self.r, "_place_names", names)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.now = datetime(2026, 12, 12, 17, 0, tzinfo=timezone.utc)

    def header(self, event="TOR", locations="029091", org="WXR", purge="0045"):
        jjj = self.now.timetuple().tm_yday
        return f"EAS: ZCZC-{org}-{event}-{locations}+{purge}-{jjj:03d}1655-KSGF/NWS-"

    def test_every_official_event_code_has_its_name(self):
        for code, name in OFFICIAL_EVENT_CODES.items():
            h = self.r.parse_same_header(self.header(code), self.now)
            self.assertEqual(h["event"], name, code)
        for code in ("RWT", "RMT", "DMO", "ADR", "NPT"):
            self.assertTrue(self.r.parse_same_header(self.header(code), self.now)["is_test"], code)
        self.assertFalse(self.r.parse_same_header(self.header("TOR"), self.now)["is_test"])

    def test_unknown_codes_are_still_decoded_and_named_by_kind(self):
        self.assertEqual(self.r.event_name("XYW"), "Unknown Warning (XYW)")
        self.assertEqual(self.r.event_name("XYA"), "Unknown Watch (XYA)")
        self.assertEqual(self.r.event_name("XYE"), "Unknown Emergency (XYE)")
        self.assertEqual(self.r.event_name("XYS"), "Unknown Statement (XYS)")
        self.assertEqual(self.r.event_name("XYZ"), "Emergency Alert (XYZ)")
        self.assertIsNotNone(self.r.parse_same_header(self.header("XYW"), self.now))

    def test_header_fields(self):
        h = self.r.parse_same_header(self.header("SVR", "029091-829091-029149-029000", org="CIV", purge="0130"), self.now)
        self.assertEqual(h["originator_name"], "Civil authorities")
        self.assertEqual(h["locations"], ["029091", "829091", "029149", "029000"])
        self.assertEqual(h["sender"], "KSGF/NWS")
        self.assertEqual(datetime.fromisoformat(h["expires"]) - datetime.fromisoformat(h["issued"]),
                         datetime(2000, 1, 1, 1, 30) - datetime(2000, 1, 1))
        for org in ("WXR", "EAS", "PEP"):
            self.assertNotEqual(self.r.parse_same_header(self.header(org=org), self.now)["originator_name"], org)

    def test_alert_names_the_area(self):
        h = self.r.parse_same_header(self.header("TOR", "829091-029149"), self.now)
        alert = self.r.make_alert(h)
        self.assertIn("Tornado Warning for Howell County, MO (south) and Oregon County, MO until", alert["headline"])
        self.assertEqual(alert["originator"], "National Weather Service")
        many = self.r.make_alert(self.r.parse_same_header(self.header("TOR", "029091-029149-029153-029067-029000"), self.now))
        self.assertIn("Howell County, MO, Oregon County, MO, county 153, MO and 2 more areas", many["headline"])
        self.assertEqual(self.r.describe_locations(["000000"]), "the whole United States")

    def test_partial_county_matching(self):
        m = self.r.location_matches
        self.assertTrue(m(["029091"], []))  # blank = everything
        self.assertTrue(m(["829091"], ["029091"]))  # whole county wanted: any part
        self.assertTrue(m(["029091"], ["829091"]))  # south part wanted: whole-county alert
        self.assertTrue(m(["829091"], ["829091"]))
        self.assertFalse(m(["229091"], ["829091"]))  # north part only: not ours
        self.assertTrue(m(["029000"], ["829091"]))  # statewide
        self.assertTrue(m(["000000"], ["029091"]))  # national
        self.assertFalse(m(["029149"], ["029091"]))
        self.assertFalse(m(["017091"], ["029091"]))  # same county number, other state
        self.assertTrue(m(["029091"], ["29091"]))  # 5-digit entry (no partition digit)

    def test_receiver_uses_its_current_area_codes(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.multiple(self.r.settings, SAME_ALERTS_FILE=os.path.join(d, "a.json"),
                                    SAME_RECEIVER_STATUS_FILE=os.path.join(d, "s.json"), SAME_FIPS_CODES=[]):
            rec = self.r.Receiver()
            rec.fips_codes = ["229091"]  # north Howell only
            self.assertIsNone(rec.handle_line(self.header("TOR", "829091")))
            self.assertIsNone(rec.handle_line(self.header("RWT", "029149")))  # another county
            self.assertIsNone(rec.handle_line(self.header("RMT", "029091")))  # other tests stay status-only
            rec.fips_codes = ["829091"]
            self.assertIsNotNone(rec.handle_line(self.header("SVR", "829091")))
            weekly = rec.handle_line(self.header("RWT", "029091"))
            self.assertEqual(weekly["headline"], self.r.WEEKLY_TEST_HEADLINE)
            self.assertIsNone(rec.handle_line(self.header("RWT", "029091")))
            self.assertEqual(rec.status.data["last_test"], "Required Weekly Test")

    def test_live_config_reads_area_codes(self):
        with tempfile.TemporaryDirectory() as d:
            env = Path(d) / ".env"
            env.write_text("SAME_FIPS_CODES=029091, 829149\n")
            with mock.patch.dict(sys.modules):
                if not hasattr(sys.modules.get("dotenv"), "dotenv_values"):
                    sys.modules.pop("dotenv", None)
                self.assertEqual(self.r.live_config(str(env))["fips_codes"], ["029091", "829149"])


class FineTuningTests(unittest.TestCase):
    def setUp(self):
        self.r = importlib.import_module("noaa_same_receiver")

    def test_frequencies(self):
        p = self.r.parse_frequency
        self.assertEqual(p("162.475"), 162.475)
        self.assertEqual(p("162.476"), 162.476)  # bumped +0.001
        self.assertEqual(p("162.465"), 162.465)  # -0.010, the limit
        self.assertEqual(p("162.390"), 162.39)
        self.assertEqual(p("162.560"), 162.56)
        self.assertIsNone(p("162.389"))
        self.assertIsNone(p("162.487"))  # 0.012 from 162.475 and 0.013 from 162.500
        self.assertIsNone(p("162.561"))
        self.assertEqual(p("162.47"), 162.475)  # older shorthand still means the channel
        self.assertEqual(p("162.4"), 162.400)

    def test_labels(self):
        self.assertEqual(self.r.channel_label(162.475), "162.475 MHz (WX3)")
        self.assertEqual(self.r.channel_label(162.477), "162.477 MHz (WX3 +0.002)")
        self.assertEqual(self.r.channel_label(162.549), "162.549 MHz (WX1 -0.001)")

    def test_fine_tuned_frequency_reaches_the_tuner(self):
        cfg = {"enabled": True, "mode": "manual", "frequency": 162.476, "raw_frequency": "162.476", "gain": "", "ppm": 0}
        rtl, _ = self.r.build_pipeline(162.476, cfg)
        self.assertEqual(rtl[rtl.index("-f") + 1], "162.476M")
        self.assertEqual(self.r.configured_frequency(cfg), 162.476)


class StationListTests(unittest.TestCase):
    def setUp(self):
        self.n = importlib.import_module("nwr_stations")
        spec = importlib.util.spec_from_file_location("update_nwr_stations", REPO / "scripts" / "update_nwr_stations.py")
        self.u = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.u)

    def test_shipped_list_covers_every_state_district_and_territory(self):
        doc = json.loads((REPO / "nwr_stations.json").read_text())
        self.assertEqual(self.n.check_document(doc), [])
        states = {s["state"] for s in doc["stations"]}
        listing = set(self.n.US_STATES) | set(self.n.US_DISTRICTS_TERRITORIES)
        # DC has no transmitter of its own; stations in Virginia and Maryland serve it
        self.assertEqual(listing - states, {"DC"})
        self.assertTrue(any(c["st"] == "DC" for s in doc["stations"] for c in s["counties"]))
        for s in doc["stations"]:
            self.assertIn(s["freq"], self.n.CHANNELS, s["callsign"])
            self.assertIsNotNone(s["lat"], s["callsign"])
        self.assertEqual(doc["listing"], "https://www.weather.gov/nwr/station_listing")

    def test_parse_and_refuse_bad_downloads(self):
        raw = [{"freq": "162.425", "lon": "-91.23", "lat": "47.45", "siteloc": "Lake County", "sitename": "Finland", "sitestate": "MN",
                "callsign": "WNG630", "wfo": "Duluth|MN", "power": "300", "status": "NORMAL",
                "counties": [{"remarks": "", "county": "Lake", "state": "Minnesota", "same": "027075", "st": "MN"}]},
               {"sitename": "---No  NWR Coverage---", "callsign": "", "freq": "", "counties": []}]
        stations = self.n.parse_ccl("var cclData = " + json.dumps(raw) + ";")
        self.assertEqual(len(stations), 1)
        s = stations[0]
        self.assertEqual((s["callsign"], s["freq"], s["wfo"], s["power_w"], s["lat"]), ("WNG630", "162.425", "Duluth, MN", 300, 47.45))
        with tempfile.TemporaryDirectory() as d:
            small = Path(d) / "small.js"
            small.write_text("var cclData = " + json.dumps(raw) + ";")
            out = Path(d) / "nwr_stations.json"
            out.write_text('{"keep": true}')
            self.assertEqual(self.u.main(["--from-file", str(small), "--output", str(out)]), 1)
            self.assertEqual(json.loads(out.read_text()), {"keep": True})  # implausible list: current one kept
            self.assertEqual(self.u.main(["--from-file", str(Path(d) / "missing.js"), "--output", str(out)]), 1)
            full = Path(d) / "full.js"
            shipped = json.loads((REPO / "nwr_stations.json").read_text())["stations"]
            back = [{"callsign": s["callsign"], "sitename": s["site"], "siteloc": s["location"], "sitestate": s["state"],
                     "freq": s["freq"], "lat": s["lat"], "lon": s["lon"], "power": s["power_w"], "status": s["status"],
                     "wfo": s["wfo"].replace(", ", "|"), "counties": s["counties"]} for s in shipped]
            full.write_text("var cclData = " + json.dumps(back) + ";")
            self.assertEqual(self.u.main(["--from-file", str(full), "--output", str(out)]), 0)
            self.assertEqual(json.loads(out.read_text())["stations"], shipped)

    def test_place_names_and_nearest(self):
        idx = self.n.same_index(STATION_DOC["stations"])
        self.assertEqual(idx["029091"], "Howell County, MO")
        self.assertEqual(idx["829091"], "Howell County, MO (south)")
        self.assertEqual(self.n.describe_location("329091", idx), "Howell County, MO (northeast)")
        self.assertEqual(self.n.describe_location("072000", idx, {"72": "PR"}), "all of Puerto Rico")
        shipped = json.loads((REPO / "nwr_stations.json").read_text())["stations"]
        near = self.n.nearest(shipped, 40.712800, -74.006000, 3)
        self.assertLess(near[0][0], near[1][0])
        self.assertEqual(len(self.n.nearest(shipped, 40.71, -74.01, 50, freq="162.400")), 50)
        self.assertTrue(all(s["freq"] == "162.400" for _, s in self.n.nearest(shipped, 40.71, -74.01, 50, freq="162.400")))

    def test_weekly_cron_entry(self):
        cron = (REPO / "scripts" / "crontab.meshweather").read_text()
        self.assertIn("/opt/GuardianBridge/scripts/update_nwr_stations.py >> /opt/GuardianBridge/data/cron.log 2>&1", cron)


if __name__ == "__main__":
    unittest.main()
