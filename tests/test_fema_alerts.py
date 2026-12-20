"""FEMA IPAWS alerts (fema_alerts.py, 2026-12-19): local and state alerts NWS does not carry.
All test data is made up for New York County (036061); no network."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import fema_alerts  # noqa: E402

NOW = datetime(2026, 12, 19, 18, 0, tzinfo=timezone.utc)
FEED = "https://apps.fema.gov/IPAWSOPEN_EAS_SERVICE/rest/feed"


def cap(identifier="id-1", status="Actual", msg_type="Alert", scope="Public", sender="oem@example.com",
        event="Civil Emergency Message", code="CEM", same=("036061",), expires=NOW + timedelta(hours=2),
        headline="Water main break: boil water before drinking", description="Boil tap water for one minute.",
        references="", org="CIV", language="en-US", info=True):
    infos = ""
    if info:
        geos = "".join(f"<geocode><valueName>SAME</valueName><value>{c}</value></geocode>" for c in same)
        infos = (f"<info><language>{language}</language><event>{event}</event>"
                 f"<eventCode><valueName>SAME</valueName><value>{code}</value></eventCode>"
                 f"<severity>Severe</severity><urgency>Immediate</urgency><certainty>Observed</certainty>"
                 f"<expires>{expires.isoformat()}</expires><senderName>Demo County OEM</senderName>"
                 f"<headline>{headline}</headline><description>{description}</description>"
                 f"<instruction>Listen to local officials.</instruction>"
                 f"<parameter><valueName>EAS-ORG</valueName><value>{org}</value></parameter>"
                 f"<area><areaDesc>Demo County</areaDesc>{geos}</area></info>")
    return (f'<?xml version="1.0" encoding="UTF-8"?><alert xmlns="urn:oasis:names:tc:emergency:cap:1.2">'
            f"<identifier>{identifier}</identifier><sender>{sender}</sender><sent>{(NOW - timedelta(minutes=5)).isoformat()}</sent>"
            f"<status>{status}</status><msgType>{msg_type}</msgType><scope>{scope}</scope>"
            + (f"<references>{references}</references>" if references else "") + f"{infos}</alert>")


def feed(*entries):
    """Entries newest first, as FEMA lists them (entry n was updated n minutes after 10:00)."""
    body = "".join(
        f'<entry><title>{ev}</title><link href="https://apps.fema.gov/IPAWSOPEN_EAS_SERVICE/rest/eas/{n}"/>'
        f'<id>https://apps.fema.gov/IPAWSOPEN_EAS_SERVICE/rest/eas/{n}</id><updated>2026-12-19T10:{n:02d}:00.000Z</updated>'
        f'<category term="{st}" label="statefips"/><category term="{ev}" label="event"/></entry>'
        for n, st, ev in sorted(entries, key=lambda e: -e[0]))
    return f'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">{body}</feed>'


class Resp:
    def __init__(self, text, status=200):
        self.text, self.status_code = text, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise OSError(f"HTTP {self.status_code}")


class Session:
    def __init__(self, routes):
        self.routes, self.asked = routes, []

    def get(self, url, timeout=None):
        self.asked.append(url)
        answer = self.routes[url]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, Resp) else Resp(answer)


def detail(n):
    return f"https://apps.fema.gov/IPAWSOPEN_EAS_SERVICE/rest/eas/{n}"


class ParseTests(unittest.TestCase):
    codes = ["036061"]

    def parse(self, **kw):
        return fema_alerts.parse_cap(cap(**kw), self.codes, NOW)

    def test_a_local_alert_for_us(self):
        action, a, refs = self.parse()
        self.assertEqual(action, "alert")
        self.assertEqual((a["event"], a["source"], a["locations"], a["id"]), ("Civil Emergency Message", "FEMA", ["036061"], "id-1"))
        self.assertIn("(Demo County OEM): Water main break: boil water before drinking", a["headline"])
        self.assertTrue(a["headline"].startswith("Civil Emergency Message until "))
        self.assertEqual((a["description"], a["instruction"], a["area"]), ("Boil tap water for one minute.", "Listen to local officials.", "Demo County"))

    def test_skipped(self):
        for kw in (dict(status="Test"), dict(status="Exercise"), dict(scope="Restricted"),
                   dict(same=("036047",)), dict(same=("006037",)), dict(same=()),
                   dict(sender="weather-service@noaa.gov"), dict(org="WXR"),
                   dict(code="RWT", event="Required Weekly Test"), dict(expires=NOW - timedelta(minutes=1)), dict(info=False)):
            self.assertEqual(self.parse(**kw)[0], "skip", kw)

    def test_area_rules_match_the_radio(self):
        self.assertEqual(self.parse(same=("036000",))[0], "alert")     # whole state
        self.assertEqual(self.parse(same=("536061",))[0], "alert")     # part of our county
        self.assertEqual(self.parse(same=("036047", "036061"))[0], "alert")

    def test_description_used_when_the_headline_is_just_the_event(self):
        a = self.parse(headline="Civil Emergency Message", description="Gas leak near Main St.  Avoid   the area.")[1]
        self.assertTrue(a["headline"].endswith("(Demo County OEM): Gas leak near Main St. Avoid the area."))
        a = self.parse(headline="", description="x" * 500)[1]
        self.assertEqual(len(a["headline"].split("): ", 1)[1]), fema_alerts.HEADLINE_TEXT_MAX)

    def test_cancel_and_references(self):
        action, a, refs = self.parse(msg_type="Cancel", info=False, references="oem@example.com,id-0,2026-12-19T12:00:00-05:00")
        self.assertEqual((action, a, refs), ("cancel", None, {"id-0"}))
        action, a, refs = self.parse(identifier="id-2", msg_type="Update", references="oem@example.com,id-1,2026-12-19T12:00:00-05:00")
        self.assertEqual((action, refs), ("alert", {"id-1"}))
        action, a, refs = self.parse(identifier="id-3", msg_type="Update", same=("036047",), references="oem@example.com,id-1,x")
        self.assertEqual((action, a, refs), ("skip", None, {"id-1"}))   # moved away: still removes ours

    def test_english_info_preferred(self):
        x = cap().replace("<info>", "<info><language>es-US</language><event>Mensaje</event></info><info>", 1)
        self.assertEqual(fema_alerts.parse_cap(x, self.codes, NOW)[1]["event"], "Civil Emergency Message")


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="gb-fema-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        p = mock.patch.multiple(fema_alerts.settings, DATA_DIR=self.dir, SAME_FIPS_CODES=["036061"], FEMA_ALERTS_ENABLED=True,
                                FEMA_ALERTS_FILE=os.path.join(self.dir, "fema_alerts.json"), create=True)
        p.start()
        self.addCleanup(p.stop)

    def saved(self):
        with open(os.path.join(self.dir, "fema_alerts.json")) as f:
            return json.load(f)

    def test_reads_only_our_states_once_and_keeps_alerts_after_they_leave_the_feed(self):
        s = Session({FEED: feed((1, "36", "CEM"), (2, "06", "EVI"), (3, "36", "RWT")), detail(1): cap()})
        self.assertTrue(fema_alerts.update(s, now=NOW))
        self.assertEqual(s.asked, [FEED, detail(1)])                 # other states and tests: never fetched
        self.assertEqual([a["id"] for a in self.saved()], ["id-1"])
        s = Session({FEED: feed((1, "36", "CEM"))})
        fema_alerts.update(s, now=NOW + timedelta(minutes=1))
        self.assertEqual(s.asked, [FEED])                              # already read
        s = Session({FEED: feed()})
        fema_alerts.update(s, now=NOW + timedelta(minutes=40))         # gone from the feed: still active
        self.assertEqual(len(self.saved()), 1)
        fema_alerts.update(s, now=NOW + timedelta(hours=3))            # expired
        self.assertEqual(self.saved(), [])

    def test_cancel_removes_the_alert(self):
        fema_alerts.update(Session({FEED: feed((1, "36", "CEM")), detail(1): cap()}), now=NOW)
        cancel = cap(identifier="id-9", msg_type="Cancel", info=False, references="oem@example.com,id-1,x")
        fema_alerts.update(Session({FEED: feed((1, "36", "CEM"), (9, "36", "CEM")), detail(9): cancel}), now=NOW)
        self.assertEqual(self.saved(), [])

    def test_an_alert_and_its_cancellation_new_in_the_same_run(self):
        """The feed lists the cancellation first (newest first): it must still win."""
        cancel = cap(identifier="id-9", msg_type="Cancel", info=False, references="oem@example.com,id-1,x")
        s = Session({FEED: feed((1, "36", "CEM"), (9, "36", "CEM")), detail(1): cap(), detail(9): cancel})
        fema_alerts.update(s, now=NOW)
        self.assertEqual(s.asked, [FEED, detail(1), detail(9)])
        self.assertEqual(self.saved(), [])

    def test_expired_detail_and_failures(self):
        gone = Resp('{"status":403,"message":"already expired"}', status=403)
        s = Session({FEED: feed((1, "36", "CEM"), (2, "36", "EVI")), detail(1): gone, detail(2): OSError("timeout")})
        self.assertTrue(fema_alerts.update(s, now=NOW, quiet=True))
        s = Session({FEED: feed((1, "36", "CEM"), (2, "36", "EVI")), detail(2): cap(identifier="id-2", event="Evacuation Immediate", code="EVI")})
        fema_alerts.update(s, now=NOW)
        self.assertEqual(s.asked, [FEED, detail(2)])                   # the expired one is not asked again; the failed one is
        self.assertEqual([a["event"] for a in self.saved()], ["Evacuation Immediate"])
        with self.assertLogs(level="ERROR"):
            self.assertFalse(fema_alerts.update(Session({FEED: OSError("down")}), now=NOW))
        self.assertEqual(len(self.saved()), 1)                         # kept

    def test_bad_xml_and_a_limit_per_run(self):
        entries = [(n, "36", "CEM") for n in range(1, 10)]
        routes = {FEED: feed(*entries), **{detail(n): cap(identifier=f"id-{n}") for n in range(1, 10)}}
        routes[detail(1)] = "<not xml"
        s = Session(routes)
        with self.assertLogs(level="WARNING"):
            fema_alerts.update(s, now=NOW)
        self.assertEqual(len(s.asked), 1 + fema_alerts.MAX_DETAILS_PER_RUN)
        fema_alerts.update(s, now=NOW)
        self.assertEqual(len(self.saved()), 8)

    def test_time_budget_leaves_the_rest_for_next_minute(self):
        routes = {FEED: feed((1, "36", "CEM"), (2, "36", "CEM")), detail(1): cap(), detail(2): cap(identifier="id-2")}
        clock = iter([0.0, 10.0, 30.0, 30.0, 30.0])   # start; before alert 1; before alert 2
        with mock.patch.object(fema_alerts.time, "monotonic", lambda: next(clock)):
            s = Session(routes)
            fema_alerts.update(s, now=NOW)
        self.assertEqual(s.asked, [FEED, detail(1)])
        s = Session(routes)
        fema_alerts.update(s, now=NOW)
        self.assertEqual(s.asked, [FEED, detail(2)])

    def test_off_without_county_codes_or_when_disabled(self):
        for kw in (dict(SAME_FIPS_CODES=[]), dict(FEMA_ALERTS_ENABLED=False)):
            with mock.patch.multiple(fema_alerts.settings, **kw):
                s = Session({})
                self.assertTrue(fema_alerts.update(s, now=NOW))
                self.assertEqual(s.asked, [])

    def test_a_failed_save_does_not_lose_the_alert(self):
        routes = {FEED: feed((1, "36", "CEM")), detail(1): cap()}
        real = fema_alerts._save

        def failing(path, data):
            if path.endswith("fema_alerts.json"):
                raise OSError("No space left on device")
            real(path, data)
        with mock.patch.object(fema_alerts, "_save", failing), self.assertLogs(level="ERROR"):
            self.assertFalse(fema_alerts.update(Session(routes), now=NOW))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "fema_feed_seen.json")))   # not marked seen
        fema_alerts.update(Session(routes), now=NOW)
        self.assertEqual([a["id"] for a in self.saved()], ["id-1"])

    def test_adding_a_county_reads_entries_passed_over_before(self):
        routes = {FEED: feed((1, "36", "CEM")), detail(1): cap(same=("036047",))}
        fema_alerts.update(Session(routes), now=NOW)
        self.assertEqual(self.saved(), [])                   # not our county (yet)
        with mock.patch.multiple(fema_alerts.settings, SAME_FIPS_CODES=["036061", "036047"]):
            s = Session(routes)
            fema_alerts.update(s, now=NOW)
        self.assertEqual(s.asked, [FEED, detail(1)])          # read again with the new codes
        self.assertEqual([a["id"] for a in self.saved()], ["id-1"])

    def test_an_update_that_moves_the_alert_elsewhere_removes_ours(self):
        fema_alerts.update(Session({FEED: feed((1, "36", "CEM")), detail(1): cap()}), now=NOW)
        self.assertEqual(len(self.saved()), 1)
        moved = cap(identifier="id-2", msg_type="Update", same=("036047",), references="oem@example.com,id-1,x")
        with self.assertLogs(level="INFO") as logs:
            fema_alerts.update(Session({FEED: feed((1, "36", "CEM"), (2, "36", "CEM")), detail(2): moved}), now=NOW)
        self.assertEqual(self.saved(), [])
        self.assertIn("no longer for this area", "\n".join(logs.output))

    def test_turning_off_or_changing_the_county_drops_saved_alerts(self):
        fema_alerts.update(Session({FEED: feed((1, "36", "CEM")), detail(1): cap()}), now=NOW)
        self.assertEqual(len(self.saved()), 1)
        with mock.patch.multiple(fema_alerts.settings, SAME_FIPS_CODES=["036047"]):
            fema_alerts.update(Session({FEED: feed((1, "36", "CEM"))}), now=NOW)
        self.assertEqual(self.saved(), [])
        fema_alerts.update(Session({FEED: feed((2, "36", "CEM")), detail(2): cap(identifier="id-2")}), now=NOW)
        self.assertEqual(len(self.saved()), 1)
        with mock.patch.multiple(fema_alerts.settings, FEMA_ALERTS_ENABLED=False), self.assertLogs(level="INFO"):
            fema_alerts.update(Session({}), now=NOW)
        self.assertEqual(self.saved(), [])

    def test_seen_file_written_only_on_change(self):
        s = Session({FEED: feed((1, "06", "CEM"))})
        fema_alerts.update(s, now=NOW)
        seen = os.path.join(self.dir, "fema_feed_seen.json")
        os.utime(seen, (1, 1))
        fema_alerts.update(s, now=NOW + timedelta(minutes=1))
        self.assertEqual(os.path.getmtime(seen), 1)


if __name__ == "__main__":
    unittest.main()
