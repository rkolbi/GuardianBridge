"""Render the web panels (MAP, MOP, Join Kit) with PHP against a scratch database.

Catches PHP warnings, fatal errors and broken pages before they reach the live panel.
The panels hardcode /opt/GuardianBridge; the test renders private copies with every such
path pointed at a temporary directory, and refuses to run if any live path remains.
Skipped when the php command is not installed.
"""
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import datetime
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from map_source import map_source  # noqa: E402
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LIVE_BASE = "/opt/GuardianBridge"
LIVE_SESSIONS = "/var/lib/guardianbridge"
PHP = shutil.which("php")
NODE = shutil.which("node")
# PHP's own error format: "Warning: <message> in <file> on line <n>" (with <b> tags in HTML output).
PHP_PROBLEM = re.compile(r"(?:Warning|Notice|Deprecated|Fatal error|Parse error)(?:</b>)?:\s.{0,800}? on line (?:<b>)?\d+", re.S)

SEED = r"""
import json, sys, time
sys.path.insert(0, sys.argv[1])
import settings
settings.DB_PATH = sys.argv[2]
import gb_db
gb_db.ensure_db()
gb_db.upsert_subscriber("!adm", {"name": "Ada", "tags": ["ADMIN"]})
gb_db.upsert_subscriber("!a", {"name": "Ann <b>bold</b>"})
gb_db.upsert_subscriber("!b", {"name": "Bob"})
gb_db.upsert_subscriber("!full", {"name": "Full", "phone_1": "1", "address": {"street": "1 Main"}})
gb_db.upsert_node_status("!full", {"latitude": 40.7, "longitude": -74.0})
gb_db.upsert_subscriber("!gate", {})
gb_db.upsert_node_status("!b", {"latitude": 40.71280, "longitude": -74.00600, "lastHeard": time.time() - 120})
cid = gb_db.create_welfare_check("!adm", "Are you OK?", ["!a", "!b", "!full"])
gb_db.set_welfare_response(cid, "!a", "ok")
gb_db.set_welfare_response(cid, "!b", "help")
gb_db.set_welfare_response(cid, "!full", "help")
with gb_db._conn() as conn:
    conn.execute("UPDATE welfare_responses SET status = 'resolved' WHERE node_id = '!full'")
import datetime
now = datetime.datetime.now(datetime.timezone.utc)
iso = lambda minutes: (now - datetime.timedelta(minutes=minutes)).isoformat()
gb_db.insert_sos_log({"timestamp": iso(10), "sos_type": "SOSM", "node_id": "!a", "user_info": {"name": "Ann <b>bold</b>"},
    "active": True, "message_payload": "TEST", "latitude": 40.71, "longitude": -74.01, "acknowledged_by": [],
    "responding_list": [], "drill": True, "escalated_no_ack": True})
gb_db.insert_sos_log({"timestamp": iso(50), "sos_type": "SOS", "node_id": "!b", "user_info": {"name": "Bob"},
    "active": False, "message_payload": "fell, leg hurt", "acknowledged_by": ["!adm"], "responding_list": ["!adm"],
    "cleared_at": iso(20), "cleared_by": "!b", "checkin_attempts": 2})
gb_db.append_chat_log({"from": "!b", "timestamp": "t", "text": "SOS fell, leg hurt", "is_dm": True})
gb_db.append_chat_log({"from": "!zzz", "timestamp": "t", "text": "unrelated chatter", "is_dm": False})
"""


@unittest.skipUnless(PHP, "php is not installed")
class PanelRenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.base = root / "base"
        cls.www = root / "www"
        (cls.base / "data").mkdir(parents=True)
        (cls.base / "AutoBackUp").mkdir()
        (cls.base / "Docs").mkdir()
        cls.www.mkdir()
        shutil.copy(REPO / "Docs" / "help_about.html", cls.base / "Docs" / "help_about.html")
        shutil.copy(REPO / "nwr_stations.json", cls.base / "nwr_stations.json")  # the shipped NWS station list
        gates = [
            r"if (!isset($_SESSION['map_loggedin']) || $_SESSION['map_loggedin'] !== true) {",
            r"if (!isset($_SESSION['mop_loggedin']) || $_SESSION['mop_loggedin'] !== true) {",
        ]
        cls.gb_sessions = root / "gbsessions"
        (cls.gb_sessions / "sessions").mkdir(parents=True)
        # The panels use strict session mode: the fixed test session id must already exist.
        (cls.gb_sessions / "sessions" / "sess_gbpaneltest").write_text("")
        (cls.www / "map-items").mkdir()
        gates.append("if (!$is_map_admin && !$is_mop_operator) {")
        names = ["map.php", "mop.php", "db.php", "gb_session.php", "gb_login_guard.php",
                 "map-items/api_get_nodes.php", "map-items/api_get_dashboard.php",
                 "map-items/api_get_stock.php", "map-items/api_stock_action.php",
                 "map-items/api_get_admin_tables.php", "map-items/radio_fw_card.php", "map-items/radio_tab.php", "map-items/dispatcher_service_card.php", "map-items/api_dispatcher_service.php",
                 "map-items/api_radio_tab.php", "map-items/map_script.php", "map-items/gateway_maintenance.php",
                 "map-items/nwr_stations.php", "map-items/health_leds.php", "map-items/upload_limits.php",
                 "map-items/weather_alerts.php", "map-items/api_noaa_audio.php", "map-items/api_weather_alert.php",
                 "map-items/sun_moon.php",
                 "map-items/gb_live.php", "map-items/api_get_chat.php"]
        names += ["map-items/mop_script.php", "map-items/mop_style.php", "map-items/map_app.js", "map-items/mop_app.js"]
        names += sorted(f"map-items/{d}/{f.name}" for d in ("map_tabs", "map_actions", "mop_panels", "mop_actions")
                        for f in (REPO / "www" / "map-items" / d).glob("*.php"))
        for name in names:
            text = (REPO / "www" / name).read_text().replace(LIVE_BASE, str(cls.base))
            text = text.replace(LIVE_SESSIONS, str(cls.gb_sessions))
            assert LIVE_BASE not in text and LIVE_SESSIONS not in text, f"live path left in {name}"
            if name in ("map.php", "mop.php"):
                (cls.www / f"loggedout_{name}").write_text(text)
            if name in ("map-items/api_radio_tab.php", "map-items/api_weather_alert.php"):
                (cls.www / "map-items" / f"loggedout_{Path(name).name}").write_text(text)
            for gate in gates:
                text = text.replace(gate, "if (false) {")
            (cls.www / name).parent.mkdir(parents=True, exist_ok=True)
            (cls.www / name).write_text(text)
        db_path = cls.base / "data" / "guardianbridge.db"
        subprocess.run([sys.executable, "-c", SEED, str(REPO), str(db_path)], check=True, capture_output=True)
        now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        status = {
            "radio_connected": True,
            "last_update": now,
            "metrics": {"dm_delivery": {"delivered": 3, "implicit": 1, "failed": 0}},
            "health": {
                "internet": "down",
                "internet_since": now,
                "responder_coverage": {"SOS": {"responders": 1, "reachable": 1}, "SOSM": {"responders": 2, "reachable": 0}},
                "responder_stale_hours": 6,
                "welfare_open": True,
                "last_backup": {"local": now},
                "noaa_receiver": {"state": "absent"},
                "radio_last_rx": now,
                "radio_rx_alert": False,
                "unsent_messages": 2,
                "gateway_node_id": "!gate",
                "email": {"configured": True, "send_last_ok": now, "send_failures": 3, "send_error": "SMTP <auth> failed",
                          "receive_last_ok": now, "receive_failures": 0, "receive_error": None, "waiting": 4,
                          "oldest_waiting_mins": 40, "processor_last_run_mins": 1, "admin_recipients": 0},
            },
        }
        (cls.base / "data" / "dispatcher_status.json").write_text(json.dumps(status))
        (cls.base / "data" / "join_kit.json").write_text(json.dumps({
            "gateway_node_id": "!f00d0001", "gateway_long_name": "GB <Gateway>", "gateway_short_name": "GB",
            "channel_name": "(default, Long Slow)", "channel_url": "https://meshtastic.org/e/#abc",
            "region": "US", "modem_preset": "LONG_SLOW", "generated_at": now,
        }))
        (cls.base / "data" / "join_qr.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>')
        cls.prepend = root / "prepend.php"
        cls.prepend.write_text(
            '<?php $_SERVER["REQUEST_METHOD"]="GET"; $_SERVER["REMOTE_ADDR"]="127.0.0.1"; '
            '$_SERVER["HTTP_HOST"]="localhost"; $_SERVER["REQUEST_URI"]="/x.php";'
            ' if (getenv("GB_TEST_QUERY")) { parse_str(getenv("GB_TEST_QUERY"), $_GET); }'
            ' if (getenv("GB_TEST_POST")) { parse_str(getenv("GB_TEST_POST"), $_POST); $_SERVER["REQUEST_METHOD"]="POST"; }'
            ' if (getenv("GB_TEST_IF_NONE_MATCH")) { $_SERVER["HTTP_IF_NONE_MATCH"] = getenv("GB_TEST_IF_NONE_MATCH"); }'
            ' session_id("gbpaneltest");'
            ' register_shutdown_function(function () { if (getenv("GB_TEST_CODE_FILE")) {'
            ' file_put_contents(getenv("GB_TEST_CODE_FILE"), (string)http_response_code()); } });\n'
        )
        cls.sessions = root / "sessions"
        cls.sessions.mkdir()
        # Panels use session.use_strict_mode, which only accepts ids the server already knows.
        (cls.sessions / "sess_gbpaneltest").write_text("")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def render(self, script, query="", post="", follow=True):
        """Run a panel. A form POST answers with a redirect (Post/Redirect/Get); like a browser,
        follow it with a GET so the test sees the page the admin sees, result message included."""
        html = self._render_once(script, query, post)
        self.last_status = self._last_code
        if post and follow and script in ("map.php", "mop.php") and self._last_code == 303:
            self.assertEqual(html.strip(), "", "a redirected POST must not also render a page")
            html = self._render_once(script, query, "")
        return html

    def _render_once(self, script, query="", post=""):
        code_file = Path(self.tmp.name) / "http_code.txt"
        if code_file.exists():
            code_file.unlink()
        env = dict(os.environ, GB_TEST_QUERY=query, GB_TEST_POST=post, GB_TEST_CODE_FILE=str(code_file),
                   **getattr(self, "extra_env", {}))
        result = subprocess.run(
            [PHP, "-d", "display_errors=1", "-d", "error_reporting=E_ALL", "-d", f"auto_prepend_file={self.prepend}",
             "-d", f"session.save_path={self.sessions}", script],
            cwd=self.www, capture_output=True, text=True, env=env, timeout=60,
        )
        problems = PHP_PROBLEM.findall(result.stdout + result.stderr)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertEqual(problems, [], (result.stderr + result.stdout)[:3000])
        self._last_code = int(code_file.read_text() or 0) if code_file.exists() else 0
        return result.stdout

    def _php_eval(self, body):
        code = f"require {json.dumps(str(self.www / 'db.php'))};\n{body}"
        result = subprocess.run([PHP, "-r", code], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        return result.stdout.strip()

    def page(self, script, query="", post="", follow=True):
        """The page as the browser gets it: its HTML plus the page script file it loads
        (map_app.js / mop_app.js), for checks on what the page's JavaScript does."""
        html = self.render(script, query, post, follow)
        for name in ("map_app.js", "mop_app.js"):
            if f'src="/map-items/{name}?v=' in html:
                html += "\n<!-- " + name + " -->\n" + (REPO / "www" / "map-items" / name).read_text()
        return html

    @staticmethod
    def page_cfg(html):
        """The server values a page hands its script (window.GB_MAP_CFG / GB_MOP_CFG)."""
        m = re.search(r"window\.GB_M[AO]P_CFG = (\{.*?\});\n", html, re.S)
        return json.loads(m.group(1))

    def assert_scripts_parse(self, html):
        """Every inline <script> must be valid JavaScript (a syntax error disables the whole panel)."""
        if not NODE:
            return
        scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S | re.I)
        self.assertTrue(scripts)
        for i, src in enumerate(scripts):
            path = Path(self.tmp.name) / f"inline_{i}.js"
            path.write_text(src)
            result = subprocess.run([NODE, "--check", str(path)], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, f"script {i}: {result.stderr[-1500:]}")

    def test_map_renders_with_new_sections(self):
        html = self.render("map.php")
        for marker in ('id="readiness-card"', 'id="welfare-content"', 'data-tab="welfare"', "?view=joinkit",
                       "Messages waiting to be sent", "GuardianBridge Help"):
            self.assertIn(marker, html)
        self.assertIn("NEEDS HELP", html)
        self.assertIn("HELP RESOLVED", html)
        self.assertIn("HELP RESOLVED", self.render("map.php"))
        self.assertIn("40.71280, -74.00600", html)
        self.assertIn("Ann &lt;b&gt;bold&lt;/b&gt;", html)  # names are escaped
        self.assertNotIn("Ann <b>bold</b>", html)

    def test_map_email_and_missing_details(self):
        html = self.render("map.php")
        self.assertIn("Email sending:", html)
        self.assertIn("FAILING", html)
        self.assertIn("SMTP &lt;auth&gt; failed", html)
        self.assertIn("No admin email address", html)
        self.assertIn('value="email_test"', html)
        card = html[html.index('id="profile-gaps-card"'):]
        card = card[: card.index("Manage Subscribers")]
        self.assertIn("Missing Contact Details (3)", card)  # Ada, Ann, Bob; not Full, not the gateway
        self.assertIn("phone, address, location", card)
        self.assertNotIn(">!full<", card)
        self.assertNotIn(">!gate<", card)
        self.assertIn('value="request_profiles"', card)

    def test_join_kit_view(self):
        html = self.render("map.php", "view=joinkit")
        self.assertIn("Join the GuardianBridge Emergency Mesh", html)
        self.assertIn("data:image/svg+xml;base64,", html)
        self.assertIn("GB &lt;Gateway&gt;", html)
        self.assertIn("LONG SLOW", html)
        self.assertNotIn('id="readiness-card"', html)  # standalone page

    def test_join_kit_requires_login(self):
        html = self.render("loggedout_map.php", "view=joinkit")
        self.assertNotIn("meshtastic.org/e/#abc", html)

    def _json(self, script):
        return json.loads(self.render(script))

    def test_first_chat_request_gets_subscribers_even_when_they_never_changed(self):
        # Live state on 2026-12-17: the subscriber counter was still 0, and a fresh browser also sends 0,
        # so the chat never received the subscriber list and showed only "Channel" (no @tag buttons).
        self._php_eval("gb_db()->exec(\"UPDATE gb_meta SET value = 0 WHERE key IN ('subscribers_rev', 'node_status_rev', 'dispatcher_jobs_rev')\");")
        first = json.loads(self.render("map-items/api_get_chat.php", "after=0&with_subscribers=1&subscribers_mtime=0"))
        self.assertTrue(first["subscribers_included"])
        tags = {t for user in first["subscribers"].values() if isinstance(user, dict) for t in (user.get("tags") or [])}
        self.assertTrue(tags, "the chat builds its @tag buttons from subscriber tags")
        self.assertNotEqual(first["subscribers_mtime"], 0)
        again = json.loads(self.render("map-items/api_get_chat.php", f"after=0&with_subscribers=1&subscribers_mtime={first['subscribers_mtime']}"))
        self.assertFalse(again["subscribers_included"])  # unchanged: not sent again

    def test_nodes_feed_has_drill_and_responders(self):
        nodes = self._json("map-items/api_get_nodes.php")["nodes"]
        ann = [n for n in nodes if n["node_id"] == "!a"][0]
        self.assertTrue(ann["sos_drill"])
        self.assertGreater(ann["incident_id"], 0)
        dashboard = self._json("map-items/api_get_dashboard.php")
        self.assertEqual(ann["incident_id"], dashboard["active_sos_list"][0]["incident_id"])
        details = dashboard["readiness"]["details"]
        self.assertIn("Internet offline", details["issues"])
        self.assertIn("3 confirmed", " ".join(details["lines"]))
        self.assertTrue(ann["sos_escalated_no_ack"])
        self.assertEqual(ann["sos_acknowledged_names"], [])

    def test_health_lights_and_nodes_tab(self):
        html = self.page("map.php")
        bar = html[html.index('id="gb-health-leds"'):html.index('role="tablist"')]
        keys = re.findall(r'data-led="([a-z]+)"', bar)
        self.assertEqual(keys, ["dispatcher", "radio", "mesh", "internet", "noaa", "email", "weather", "backups"])
        # the seeded gateway: internet down, no NOAA dongle, email failing
        self.assertRegex(bar, r'class="gb-led gb-led-bad" data-led="internet"[^>]*>.*?<span class="gb-led-long">Internet</span>.*?<span class="gb-led-value">DOWN<')
        self.assertRegex(bar, r'class="gb-led gb-led-warn" data-led="noaa"[^>]*>.*?<span class="gb-led-long">NOAA Weather Radio</span><span class="gb-led-short" aria-hidden="true">NOAA</span>.*?<span class="gb-led-value">No receiver<')
        self.assertRegex(bar, r'data-led="email"[^>]*>.*?Failing<')
        self.assertLess(html.index('class="gb-header'), html.index('id="gb-health-leds"'))  # under the title, above the tabs
        # Tab order: incident, then people, then admin (Nodes holds the map and the node list)
        tabs = re.findall(r'<a data-tab="([a-z]+)"', html)
        self.assertEqual(tabs, ["status", "sos", "nodes", "chat", "welfare", "users", "stock", "broadcasts",
                                "actions", "radio", "settings", "help"])
        status = html[html.index('id="status-content"'):html.index('id="nodes-content"')]
        nodes = html[html.index('id="nodes-content"'):html.index('id="sos-content"')]
        for marker in ('id="map"', 'id="node-list-body"', 'id="node-scope-toggle"', 'id="node-list-count"'):
            self.assertIn(marker, nodes)
            self.assertNotIn(marker, status)
        for marker in ('id="system-health-card"', 'id="readiness-card"', 'id="weather-card"', 'id="metrics-card"'):
            self.assertIn(marker, status)
        self.assertIn('id="nodes-tab-count"', html)
        # System Metrics and Waiting Queues are always open: no Expand button, never hidden
        for card in ("metrics-card", "queue-status-card"):
            part = status[status.index(f'id="{card}"'):]
            part = part[:part.index(f'id="{card}-body"') + 200]
            self.assertNotIn("collapse-toggle", part, card)
            self.assertNotRegex(part, rf'id="{card}-body"[^>]*display: none', card)
        self.assert_scripts_parse(html)
        # live updates: the dashboard feed carries the same lights
        leds = self._json("map-items/api_get_dashboard.php")["leds"]
        self.assertEqual([l["key"] for l in leds], keys)
        self.assertEqual({l["key"]: l["value"] for l in leds}["internet"], "DOWN")
        script = (REPO / "www" / "map-items" / "map_app.js").read_text()
        self.assertIn("if (Array.isArray(data.leds)) gbRenderLeds(data.leds);", script)
        self.assertIn("if (tab.dataset.tab === 'nodes') gbEnsureMap();", script)
        # "Map It" (also on the SOS tab) must open the Nodes tab, where the map lives
        map_it = script[script.index("event.target.matches('.location-btn')"):][:1500]
        self.assertIn('.tab-button[data-tab="nodes"]', map_it)
        self.assertIn("gbMapFocus = [lat, lon]", map_it)
        self.assertIn("map.setView(gbMapFocus, 15)", script)

    def test_dashboard_feed_has_readiness_and_welfare(self):
        data = self._json("map-items/api_get_dashboard.php")
        r = data["readiness"]
        self.assertEqual(r["internet"], "down")
        self.assertTrue(r["email_failing"])
        self.assertEqual(r["sos_ack_timeout_mins"], 5)
        w = data["welfare"]
        self.assertEqual(w["counts"], {"ok": 1, "help": 1, "pending": 0, "resolved": 1})
        self.assertEqual([p["node_id"] for p in w["people"]], ["!b"])  # people who said OK are left out
        self.assertTrue(any(s.get("drill") for s in data["sos_log"]))

    def test_sos_report(self):
        log = self._json("map-items/api_get_dashboard.php")["sos_log"]
        closed = [s for s in log if s["node_id"] == "!b"][0]
        html = self.render("map.php", f"view=report&sos={closed['id']}")
        self.assertIn("SOS Incident Report", html)
        self.assertIn("fell, leg hurt", html)
        self.assertIn("Ada (!adm)", html)  # acknowledged / responding by name
        self.assertIn("SOS cleared", html)
        self.assertIn("30 min", html)  # duration: started 50 min ago, cleared 20 min ago
        self.assertNotIn("unrelated chatter", html)
        drill = [s for s in log if s["node_id"] == "!a"][0]
        html = self.render("map.php", f"view=report&sos={drill['id']}")
        self.assertIn("TEST DRILL", html)
        self.assertIn("STILL ACTIVE", html)
        self.assertIn("Ann &lt;b&gt;bold&lt;/b&gt;", html)
        self.assertNotIn("<b>bold</b>", html)
        self.assertNotIn('id="readiness-card"', html)

    def test_welfare_report_and_login_required(self):
        html = self.render("map.php", "view=report&welfare=1")
        self.assertIn("Welfare Check Report #1", html)
        self.assertIn("NEEDS HELP", html)
        self.assertIn("HELP RESOLVED", html)
        self.assertIn("HELP RESOLVED", self.render("map.php"))
        self.assertIn("40.71280, -74.00600", html)
        html = self.render("loggedout_map.php", "view=report&welfare=1")
        self.assertNotIn("Welfare Check Report", html)
        self.assertIn("Print report", self.render("map.php"))

    def test_welfare_and_reports_use_gateway_local_time(self):
        """PHP often runs in UTC; times people read must match the gateway's clock (as the dispatcher's)."""
        import time
        ts = 1781280000  # a fixed moment; the expected text comes from the system zone, as the dispatcher sees it
        code = (f"date_default_timezone_set('UTC'); require {json.dumps(str(self.www / 'map-items' / 'weather_alerts.php'))};"
                f" echo gb_local_date('Y-m-d H:i', {ts});")
        result = subprocess.run([PHP, "-r", code], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertEqual(result.stdout.strip(), time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)))
        src = (self.www / "map-items" / "map_tabs" / "welfare.php").read_text()
        self.assertNotRegex(src, r"(?<![_a-z])date\(", "welfare times must use gb_local_date()")

    def test_weather_alert_popup_shows_full_details(self):
        """Clicking an active alert (MAP strip, Status card, MOP) opens its full text from api_weather_alert.php."""
        data = self.base / "data"
        files = {n: data / n for n in ("nws_alerts.json", "same_alerts.json")}
        for path in files.values():
            old = path.read_text() if path.exists() else None
            self.addCleanup(lambda p=path, o=old: p.write_text(o) if o is not None else p.unlink(missing_ok=True))
        self.addCleanup(lambda: (data / "api_dashboard_cache.json").unlink(missing_ok=True))
        iso = lambda h: time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + h * 3600))  # noqa: E731
        files["nws_alerts.json"].write_text(json.dumps([
            {"id": "urn:oid:nws.1", "headline": "Winter Storm Warning issued by NWS Demo", "event": "Winter Storm Warning",
             "severity": "Severe", "urgency": "Expected", "certainty": "Likely", "expires": iso(3), "ends": iso(30),
             "sent": iso(-1), "area": "Demo County; Other County", "sender": "NWS Demo Town",
             "description": "* WHAT...Heavy snow.\n\n* WHERE...Demo County.", "instruction": "Stay off the roads <script>x</script>",
             "nws_headline": "WINTER STORM WARNING IN EFFECT"},
            {"id": "urn:oid:nws.old", "headline": "Old", "event": "Frost Advisory", "expires": iso(-1)},
        ]))
        files["same_alerts.json"].write_text(json.dumps([
            {"id": "same:FLW:x", "headline": "Flood Warning for Demo County until 5 PM (NOAA Weather Radio)", "event": "Flood Warning",
             "areas": "Demo County", "originator": "National Weather Service", "sender": "KXYZ/NWS", "issued": iso(-1),
             "expires": iso(2), "locations": ["022051"], "source": "NOAA Weather Radio"},
        ]))
        (data / "api_dashboard_cache.json").unlink(missing_ok=True)
        alerts = self._json("map-items/api_get_dashboard.php")["weather_alerts_active"]["alerts"]
        keys = {a["event"]: a["key"] for a in alerts}
        self.assertRegex(keys["Winter Storm Warning"], r"^[0-9a-f]{16}$")
        html = self.render("map.php")
        self.assertIn(f'data-wx-alert="{keys["Winter Storm Warning"]}"', html[html.index('id="gb-active-alerts"'):])
        self.assertIn('class="gb-wx-link" data-wx-alert=', html)  # Status card
        self.assertIn("wx_alert_popup.js", html)
        self.assertIn("wx_alert_popup.js", self.render("mop.php"))

        nws = json.loads(self.render("map-items/api_weather_alert.php", "key=" + keys["Winter Storm Warning"]))
        self.assertTrue(nws["ok"])
        a = nws["alert"]
        self.assertEqual((a["source"], a["urgency"], a["certainty"], a["area"]), ("NWS", "Expected", "Likely", "Demo County; Other County"))
        self.assertIn("* WHERE...Demo County.", a["description"])
        self.assertEqual(a["instruction"], "Stay off the roads <script>x</script>")  # raw text; the popup inserts it as text
        self.assertTrue(a["full_text"])
        self.assertIsInstance(a["ends"], int)

        radio = json.loads(self.render("map-items/api_weather_alert.php", "key=" + keys["Flood Warning"]))["alert"]
        self.assertEqual((radio["source"], radio["station"], radio["county_codes"]), ("NOAA Weather Radio", "KXYZ/NWS", ["022051"]))
        self.assertFalse(radio["full_text"])
        self.assertEqual(radio["description"], "")

        for bad in ("key=" + "0" * 16, "key=../../etc", ""):
            out = json.loads(self.render("map-items/api_weather_alert.php", bad))
            self.assertFalse(out["ok"])
            self.assertEqual(self.last_status, 404)
        out = json.loads(self.render("map-items/loggedout_api_weather_alert.php", "key=" + keys["Winter Storm Warning"]))
        self.assertEqual((out["ok"], self.last_status), (False, 403))

    def test_panel_sessions_use_own_folder(self):
        self.render("map.php")
        self.assertIn("csrf_token", (self.gb_sessions / "sessions" / "sess_gbpaneltest").read_text())

    def _csrf(self):
        html = self.render("map.php")
        return re.search(r'name="csrf_token" value="([0-9a-f]{64})"', html).group(1)

    def _snapshot_db(self):
        """Destructive tests restore the shared scratch database afterwards."""
        import sqlite3
        db = self.base / "data" / "guardianbridge.db"
        snap = Path(self.tmp.name) / "db_snapshot.db"
        if snap.exists():
            snap.unlink()  # left by an earlier destructive test (already restored)
        with sqlite3.connect(db) as conn:
            conn.execute(f"VACUUM INTO '{snap}'")

        def restore():
            with sqlite3.connect(snap) as src, sqlite3.connect(db) as dst:
                src.backup(dst)

        self.addCleanup(restore)

    def test_clear_forms_submit_incident_id(self):
        import sqlite3
        self._snapshot_db()
        for panel in ("map.php", "mop.php"):
            html = self.render(panel)
            token = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', html).group(1)
            self.assertIn('name="incident_id"', html)
            self.render(panel, post=f"action=admin_clear_sos&node_id=!a&incident_id=1&csrf_token={token}")
            with sqlite3.connect(self.base / "data" / "guardianbridge.db") as conn:
                source, payload = conn.execute("SELECT source_file, payload_json FROM command_jobs ORDER BY id DESC LIMIT 1").fetchone()
            self.assertIn(panel, source)
            self.assertEqual(json.loads(payload)["incident_id"], 1)

    def test_stopped_dispatcher_readings_are_not_shown_as_current(self):
        """Old readings from a stopped dispatcher are 'not known' (grey), never green."""
        data = self.base / "data"
        status_file = data / "dispatcher_status.json"
        original = status_file.read_text()
        self.addCleanup(lambda: status_file.write_text(original))
        self.addCleanup(lambda: (data / "api_dashboard_cache.json").unlink(missing_ok=True))
        status = json.loads(original)
        status["radio_connected"] = True
        status["last_update"] = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - 3 * 3600))
        status_file.write_text(json.dumps(status))
        (data / "api_dashboard_cache.json").unlink(missing_ok=True)
        api = self._json("map-items/api_get_dashboard.php")
        self.assertIsNone(api["system_health"]["radio_connected"])
        self.assertFalse(api["readiness"]["available"])
        self.assertTrue(api["readiness"]["stale"])
        self.assertTrue(api["metrics_stale"])
        html = self.render("map.php")
        self.assertIn("Radio: not known (dispatcher not running)", html)
        self.assertIn("last known values (grey), not current", html)
        ready = html[html.index('id="readiness-card"'):]
        internet_row = ready[:ready.index("Internet:")]
        self.assertTrue(internet_row.rstrip().endswith('<span class="font-bold status-unknown mr-3 text-lg">&#9679;</span>'))
        # running again: the same readings are current
        status["last_update"] = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        status_file.write_text(json.dumps(status))
        (data / "api_dashboard_cache.json").unlink(missing_ok=True)
        self.assertTrue(self._json("map-items/api_get_dashboard.php")["system_health"]["radio_connected"])
        self.assertIn("Radio: connected", self.render("map.php"))

    def test_weather_light_respects_max_age(self):
        env = self.base / ".env"
        old = env.read_bytes() if env.exists() else None
        self.addCleanup(lambda: env.write_bytes(old) if old is not None else env.unlink(missing_ok=True))
        env.write_text("WEATHER_DATA_MAX_AGE_MINUTES=10\n")
        data = self.base / "data"
        wx = data / "weather_current.json"
        previous = wx.read_bytes() if wx.exists() else None
        self.addCleanup(lambda: wx.write_bytes(previous) if previous is not None else wx.unlink(missing_ok=True))
        wx.write_text("{}")
        now = time.time()
        os.utime(wx, (now - 900, now - 900))
        result = self._php_eval(
            f"require {json.dumps(str(self.www / 'map-items/health_leds.php'))};"
            f"$leds = gb_health_leds({json.dumps(str(data))}, []);"
            "foreach ($leds as $l) if ($l['key'] === 'weather') echo $l['state'];")
        self.assertEqual(result, "warn")

    def test_active_weather_alerts_shown_under_the_lights(self):
        """Every active alert (NWS and NOAA radio) under the health lights; expired ones never."""
        data = self.base / "data"
        files = {n: data / n for n in ("nws_alerts.json", "same_alerts.json")}
        for path in files.values():
            old = path.read_text() if path.exists() else None
            self.addCleanup(lambda p=path, o=old: p.write_text(o) if o is not None else p.unlink(missing_ok=True))
        self.addCleanup(lambda: (data / "api_dashboard_cache.json").unlink(missing_ok=True))
        iso = lambda h: time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + h * 3600))  # noqa: E731
        files["nws_alerts.json"].write_text(json.dumps([
            {"headline": "Wind Advisory until noon <b>x</b>", "event": "Wind Advisory", "severity": "Moderate", "expires": iso(3)},
            {"headline": "Tornado Warning for Scott County", "locations": ["019163"], "sent": "2026-12-11T10:30:42Z", "event": "Tornado Warning", "severity": "Extreme", "expires": iso(1)},
            {"headline": "Old Frost Advisory", "event": "Frost Advisory", "severity": "Minor", "expires": iso(-1)},
        ]))
        files["same_alerts.json"].write_text(json.dumps([
            {"headline": "Tornado Warning (NOAA Weather Radio)", "locations": ["019163"], "issued": "2026-12-11T10:30:00Z", "event": "Tornado Warning", "expires": iso(1), "source": "NOAA Weather Radio"},
            {"headline": "Flood Warning (NOAA Weather Radio)", "event": "Flood Warning", "expires": iso(2), "source": "NOAA Weather Radio"},
        ]))
        html = self.render("map.php")
        box = html[html.index('id="gb-active-alerts"'):]
        box = box[:box.index("</section>")]
        self.assertIn("Active weather alerts (3)", box)
        self.assertNotIn("hidden", box[:box.index(">")])
        self.assertLess(box.index("Tornado Warning"), box.index("Wind Advisory"))  # most severe first
        self.assertIn('gb-wx gb-wx-bad', box)
        self.assertIn("Flood Warning", box)
        self.assertIn('<span class="gb-wx-src">NOAA Weather Radio</span>', box)
        self.assertIn(" · expires ", box)
        self.assertIn("issued ", box)
        self.assertNotIn("Tornado Warning (NOAA Weather Radio)", box)  # NWS already reports it
        self.assertNotIn("Frost", box)  # expired
        self.assertNotIn("<b>x</b>", box)
        self.assertLess(html.index('id="gb-health-leds"'), html.index('id="gb-active-alerts"'))
        (data / "api_dashboard_cache.json").unlink(missing_ok=True)
        api = self._json("map-items/api_get_dashboard.php")
        self.assertEqual([a["event"] for a in api["weather_alerts_active"]["alerts"]],
                         ["Tornado Warning", "Wind Advisory", "Flood Warning"])
        self.assertEqual(len(api["weather_info"]["active_alerts"]), 3)
        self.assertTrue(api["weather_info"]["active_alert"].endswith("(+2 more)"))
        radio = json.loads(files["same_alerts.json"].read_text())
        radio[0]["locations"] = ["019139"]
        files["same_alerts.json"].write_text(json.dumps(radio))
        self.assertIn("Active weather alerts (4)", self.render("map.php"))
        # none active: the block is there but hidden, and the cards say so
        files["nws_alerts.json"].write_text(json.dumps([{"headline": "Old", "event": "X", "expires": iso(-2)}]))
        files["same_alerts.json"].write_text("[]")
        html = self.render("map.php")
        self.assertRegex(html, r'id="gb-active-alerts"[^>]* hidden>')
        (data / "api_dashboard_cache.json").unlink(missing_ok=True)
        self.assertEqual(self._json("map-items/api_get_dashboard.php")["weather_info"]["active_alert"], "No active alerts.")

    def test_sun_and_moon_times_in_status_weather_card(self):
        """Status > Weather & Alerts shows today's sun and moon times from data/sun_moon.json, on
        the first load and from the live API; nothing when the tables are missing or turned off."""
        data = self.base / "data"
        sm = data / "sun_moon.json"
        self.addCleanup(sm.unlink, missing_ok=True)
        html = self.render("map.php")
        self.assertNotIn('id="weather-sun-moon"', html)        # not downloaded yet: no block
        months = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        days = [f"{mo:02d}-{d:02d}" for mo in range(1, 13) for d in range(1, months[mo - 1] + 1)]
        year = int(time.strftime("%Y"))
        today = time.strftime("%m-%d")                              # no moonset today, one on other days
        sm.write_text(json.dumps({"lat": 1, "lon": 1, "years": {str(y): {
            "sun": {k: ["1220", "2135"] for k in days}, "moon": {k: ["1730", None if k == today else "0650"] for k in days}}
            for y in (year - 1, year, year + 1)}}))
        html = self.render("map.php")
        card = html[html.index('id="weather-sun-moon"'):]
        card = card[:card.index("</div>")]
        self.assertIn("Sun &amp; Moon Today", card)
        self.assertRegex(card, r"Sunrise \d{1,2}:\d\d [AP]M · Sunset \d{1,2}:\d\d [AP]M")
        self.assertRegex(card, r"Moonrise \d{1,2}:\d\d [AP]M")
        self.assertNotIn("Moonset", card)                      # no moonset in the table that day
        (data / "api_dashboard_cache.json").unlink(missing_ok=True)
        api = self._json("map-items/api_get_dashboard.php")
        self.assertEqual([i[0] for i in api["weather_info"]["sun_moon"]], ["Sunrise", "Sunset", "Moonrise"])
        # The conversion itself: 12:20 UT on Dec 19 and June 21 in this computer's time zone.
        out = self._php_eval(
            "require " + json.dumps(str(self.www / "map-items" / "sun_moon.php")) + ";"
            "$i = gb_sun_moon_items(" + json.dumps(str(data)) + ", '" + str(year) + "-12-19');"
            "$j = gb_sun_moon_items(" + json.dumps(str(data)) + ", '" + str(year) + "-06-21');"
            "echo json_encode([$i, $j, gb_sun_moon_items('/nonexistent')]);")
        winter, summer, missing = json.loads(out)
        local = (datetime.datetime(year, 12, 19, 12, 20, tzinfo=datetime.timezone.utc).astimezone(),
                 datetime.datetime(year, 6, 21, 12, 20, tzinfo=datetime.timezone.utc).astimezone())
        self.assertEqual(winter[0], ["Sunrise", local[0].strftime("%-I:%M %p")])
        self.assertEqual(summer[0], ["Sunrise", local[1].strftime("%-I:%M %p")])
        self.assertEqual(missing, [])
        # Moon: always rise first, then set, even when the set is earlier in the day.
        if today != "06-21":
            self.assertEqual([i[0] for i in summer], ["Sunrise", "Sunset", "Moonrise", "Moonset"])
            self.assertLess(datetime.datetime.strptime(summer[3][1], "%I:%M %p"), datetime.datetime.strptime(summer[2][1], "%I:%M %p"))
        # Turned off in Settings: no block
        env = self.base / ".env"
        before = env.read_text() if env.exists() else None
        self.addCleanup(lambda: env.write_text(before) if before is not None else env.unlink(missing_ok=True))
        env.write_text((before or "") + "\nSUN_MOON_TIMES=False\n")
        self.assertNotIn('id="weather-sun-moon"', self.render("map.php"))
        (data / "api_dashboard_cache.json").unlink(missing_ok=True)
        self.assertEqual(self._json("map-items/api_get_dashboard.php")["weather_info"]["sun_moon"], [])
        js = (REPO / "www" / "map-items" / "map_app.js").read_text()
        self.assertIn("weather.sun_moon", js)                   # the live refresh draws it too

    def test_weather_radio_button_and_audio_endpoint(self):
        """Both panels offer the button; the endpoint needs a sign-in and streams the receiver's audio."""
        for page in ("map.php", "mop.php"):
            html = self.render(page)
            self.assertIn("data-gb-radio", html, page)
            # loaded before the header exists: it must wait for the page (defer), or clicks do nothing
            self.assertIn('<script defer src="/map-items/noaa_audio.js?v=', html, page)
        data = self.base / "data"
        status_file = data / "same_receiver_status.json"
        sock_path = data / "noaa_audio.sock"
        old = status_file.read_text() if status_file.exists() else None
        self.addCleanup(lambda: status_file.write_text(old) if old is not None else status_file.unlink(missing_ok=True))
        now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        status_file.write_text(json.dumps({"state": "listening", "frequency_mhz": 162.4, "updated_at": now}))
        st = json.loads(self.render("map-items/api_noaa_audio.php", "status=1"))
        self.assertFalse(st["playable"])  # no audio socket: live audio off
        self.assertIn("NOAA_AUDIO_ENABLED", st["reason"])
        self.assertIn("not available", self.render("map-items/api_noaa_audio.php"))
        self.assertEqual(self.last_status, 503)
        # a receiver offering audio: the endpoint passes its bytes through
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(1)
        self.addCleanup(lambda: (server.close(), sock_path.unlink(missing_ok=True)))

        def serve():
            conn, _ = server.accept()
            conn.sendall(b"ID3 fake mp3 frames")
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        st = json.loads(self.render("map-items/api_noaa_audio.php", "status=1"))
        self.assertEqual((st["playable"], st["frequency"]), (True, "162.400"))
        self.assertEqual(self.render("map-items/api_noaa_audio.php"), "ID3 fake mp3 frames")
        status_file.write_text(json.dumps({"state": "absent", "updated_at": now}))
        self.assertEqual(json.loads(self.render("map-items/api_noaa_audio.php", "status=1"))["reason"], "no RTL-SDR dongle attached")
        status_file.write_text(json.dumps({"state": "listening", "updated_at": "2026-01-01T00:00:00+00:00"}))
        self.assertEqual(json.loads(self.render("map-items/api_noaa_audio.php", "status=1"))["reason"], "receiver not running")

    def test_settings_grouped_once_each_with_save_bar(self):
        html = self.render("map.php")
        form = html[html.index('id="save-settings-form"'):html.index("</form>", html.index('id="save-settings-form"'))]
        for group in ("Gateway location and radio", "Email account", "Weather broadcasts", "Panels and chat groups"):
            self.assertIn(group, form)
        self.assertNotIn('name="settings[AUTO_BACKUP_INTERVAL_HOURS]"', form)  # set once, in Database Maintenance
        self.assertEqual(html.count('name="auto_backup_interval_hours"'), 1)
        self.assertEqual(form.count('name="settings[TEMP_GROUP_TTL_DAYS]"'), 1)
        self.assertIn('id="settings-savebar"', form)
        self.assertIn("Outgoing mail server (SMTP)", form)
        self.assertNotIn("Smtp Server", form)

    def test_opening_on_a_tab_waits_for_page_setup(self):
        script = (REPO / "www" / "map-items" / "map_app.js").read_text()
        start = script[script.index("const hashTab = "):][:900]
        self.assertIn("setTimeout(() => {", start)  # Chat opened before its setup never loaded (live bug)
        mop = (REPO / "www" / "map-items" / "mop_app.js").read_text()
        self.assertIn("gbKeepPanelsClear", mop)
        self.assertIn("body.gb-modal-open .sos-popup .sos-popup-body { display: none; }", (REPO / "www" / "map-items" / "mop_style.php").read_text())

    def test_result_messages_are_escaped_exactly_once(self):
        """A name with & or ' reads correctly in the green result message; HTML in it stays inert."""
        from urllib.parse import quote
        self._snapshot_db()
        name = quote("Tom & Jerry's")
        html = self.render("map.php", post=f"action=add_broadcast_job&new_broadcast_name={name}&csrf_token={self._csrf()}")
        self.assertIn("Broadcast job &#039;Tom &amp; Jerry&#039;s&#039; added.", html)
        self.assertNotIn("&amp;amp;", html)
        self.assertNotIn("&amp;#039;", html)

    def test_upload_limit_is_shown_on_restore_form(self):
        html = self.render("map.php")
        self.assertRegex(html, r"Or Upload Local Backup \(\.db, up to [0-9.]+ (MB|KB)\)")

    def test_clear_sos_log_keeps_active_and_backs_up_first(self):
        self._snapshot_db()
        db = self.base / "data" / "guardianbridge.db"
        backups = self.base / "AutoBackUp"
        token = self._csrf()
        before = {p.name for p in backups.iterdir()}
        html = self.render("map.php", post=f"action=clear_sos_log&csrf_token={token}")
        self.assertIn("1 active SOS kept", html)
        new = {p.name for p in backups.iterdir()} - before
        self.assertEqual(len(new), 1)
        self.assertTrue(next(iter(new)).startswith("guardianbridge_db_pre_clear_sos_log_"))
        import sqlite3
        with sqlite3.connect(db) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(1), SUM(active) FROM sos_log").fetchone(), (1, 1))
            with sqlite3.connect(backups / next(iter(new))) as b:  # the backup still has both records
                self.assertEqual(b.execute("SELECT COUNT(1) FROM sos_log").fetchone()[0], 2)
            audit = conn.execute("SELECT details_json FROM audit_log WHERE action='clear_sos_log'").fetchone()[0]
        self.assertIn('"rows_before":1', audit)

    def test_nothing_deleted_when_backup_impossible(self):
        import sqlite3
        db = self.base / "data" / "guardianbridge.db"
        backups = self.base / "AutoBackUp"
        hidden = self.base / "AutoBackUp.hidden"
        token = self._csrf()
        with sqlite3.connect(db) as conn:
            conn.execute(
                "INSERT INTO outgoing_emails (data_json, created_at) VALUES (?, 0)",
                ('{"recipient": "a@example.org", "subject": "s", "body": "b"}',),
            )
            before = conn.execute("SELECT COUNT(1) FROM outgoing_emails").fetchone()[0]
        backups.rename(hidden)  # no backup folder: the clear must be refused
        self.addCleanup(self._delete_test_emails, db)
        try:
            html = self.render("map.php", post=f"action=clear_email_queue&csrf_token={token}")
        finally:
            hidden.rename(backups)
        self.assertIn("nothing was deleted", html)
        with sqlite3.connect(db) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(1) FROM outgoing_emails").fetchone()[0], before)

    @staticmethod
    def _delete_test_emails(db):
        import sqlite3
        with sqlite3.connect(db) as conn:
            conn.execute("DELETE FROM outgoing_emails WHERE created_at = 0")

    def test_mop_renders(self):
        html = self.page("mop.php")
        self.assertIn("</html>", html)
        for marker in ('id="gb-banner-stale"', 'id="gb-banner-sound"', 'id="gb-readiness-body"', 'id="gb-welfare-section"',
                       'id="gb-test-alarm"', "gbInitOps();", "gbNoteApiResponse(response);", "TEST DRILL"):
            self.assertIn(marker, html)
        self.assert_scripts_parse(html)

    def test_roster_view(self):
        html = self.render("map.php", "view=roster")
        self.assertIn("GuardianBridge Roster", html)
        self.assertIn("Ann &lt;b&gt;bold&lt;/b&gt;", html)  # escaped
        self.assertNotIn("<b>bold</b>", html)
        self.assertIn("1 Main", html)
        self.assertIn("radio 40.71280, -74.00600", html)  # last radio position
        self.assertIn("Ada", html[html.index("Responders"):html.index("Everyone")])  # admin listed
        self.assertIn("these SOS calls go to all SOS responders and admins", html)  # nobody tagged SOSM
        self.assertIn("LONG SLOW", html)
        self.assertNotIn("meshtastic.org/e/#abc", html)  # the channel key stays on the Join Kit
        self.assertNotIn('id="readiness-card"', html)
        self.assertIn("?view=roster", self.render("map.php"))

    def test_roster_requires_login(self):
        html = self.render("loggedout_map.php", "view=roster")
        self.assertNotIn("GuardianBridge Roster", html)
        self.assertNotIn("1 Main", html)

    def test_noaa_station_settings_show_mode_and_scan(self):
        status = self.base / "data" / "same_receiver_status.json"
        status.write_text(json.dumps({
            "state": "listening", "frequency_mhz": 162.475, "mode": "manual",
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
            "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
            "scan": [{"frequency_mhz": 162.55, "channel": "WX1", "power_db": -8.2},
                     {"frequency_mhz": 162.475, "channel": "WX3", "power_db": -15.0}],
        }))
        self.addCleanup(status.unlink)
        html = self.render("map.php")
        section = html[html.index('id="noaa-station"'):]
        section = section[: section.index("Remember to Save NOAA Settings")]
        options = re.findall(r'<option value="([^"]+)"', section[section.index('id="noaa-channel"'):section.index("</select>")])
        self.assertEqual(options, ["auto", "162.400", "162.425", "162.450", "162.475", "162.500", "162.525", "162.550"])
        self.assertIn("listening on 162.475 MHz (WX3) (manual)", section)
        self.assertLess(section.index("162.550 MHz"), section.index("162.475 MHz</td>"))
        self.assertIn("-8.2 dB", section)
        self.assertIn('form="noaa-scan-form"', section)
        self.assertIn('id="noaa-scan-form"', html)
        self.assertIn("(manual)", html[html.index('id="readiness-card"'):])  # readiness shows the mode

    def _with_env(self, text):
        env = self.base / ".env"
        env.write_text(text)
        self.addCleanup(lambda: env.unlink() if env.exists() else None)
        return env

    def test_noaa_manual_needs_a_real_channel(self):
        env = self._with_env("NOAA_FREQUENCY_MODE=auto\nNOAA_FREQUENCY_MHZ=\n")
        token = self._csrf()
        html = self.render("map.php", post=f"action=update_noaa_settings&csrf_token={token}"
                           "&settings[NOAA_FREQUENCY_MODE]=manual&settings[NOAA_FREQUENCY_MHZ]=163.1")
        self.assertIn("must be one of the 7 NOAA Weather Radio channels", html)  # 163.1 is far from every channel
        self.assertEqual(env.read_text(), "NOAA_FREQUENCY_MODE=auto\nNOAA_FREQUENCY_MHZ=\n")  # not saved
        token = self._csrf()
        html = self.render("map.php", post=f"action=update_noaa_settings&csrf_token={token}"
                           "&settings[NOAA_FREQUENCY_MODE]=manual&settings[NOAA_FREQUENCY_MHZ]=162.47")
        self.assertIn("NOAA settings saved", html)
        saved = env.read_text()
        self.assertRegex(saved, r"NOAA_FREQUENCY_MODE=\"?manual")
        self.assertRegex(saved, r"NOAA_FREQUENCY_MHZ=\"?162\.475")  # snapped to the channel

    def test_noaa_station_dropdown_fine_tuning_and_nearby_stations(self):
        env = self._with_env("LATITUDE=40.712800\nLONGITUDE=-74.006000\nNOAA_FREQUENCY_MODE=manual\nNOAA_FREQUENCY_MHZ=162.476\n")
        html = self.render("map.php")
        self.assert_scripts_parse(html)
        section = html[html.index('id="noaa-station"'):html.index('id="setting_SAME_FIPS_CODES"')]
        self.assertIn('<option value="162.475" selected>162.475 MHz (WX3)</option>', section)
        self.assertRegex(section, r'type="number" step="0\.001" min="162\.390" max="162\.560" id="setting_NOAA_FREQUENCY_MHZ" name="settings\[NOAA_FREQUENCY_MHZ\]" value="162\.476"')
        self.assertIn('data-noaa-bump="-1"', section)
        self.assertIn('data-noaa-bump="1"', section)
        self.assertIn('href="https://www.weather.gov/nwr/station_listing" target="_blank" rel="noopener noreferrer"', section)
        self.assertIn('href="map.php?view=nwr_stations"', section)
        nearby = section[section.index('id="noaa-nearby"'):]
        rows = re.findall(r"<tr class=\"align-top[^>]*>\s*<td[^>]*>([A-Z0-9]+)</td>", nearby)
        self.assertEqual(len(rows), 8)
        self.assertEqual(rows[0], "KWO35")  # public New York City test location
        self.assertIn("162.550 MHz (WX1)", nearby)
        self.assertRegex(nearby, r'<input type="checkbox" data-same-code="036061"[^>]*> New York NY <code[^>]*>036061</code>')
        self.assertNotRegex(nearby, r'<input type="checkbox" name=[^>]*data-same-code')  # not sent: they only fill the SAME field
        self.assertIn("gbNoaaUse('162.550')", nearby)
        self.assertNotIn("(all)", nearby)  # the NWS remark ALL adds nothing
        # saving: a channel, fine-tuned within 0.010 MHz; Auto; too far off is refused
        for post, mode, freq in (("noaa_channel=162.475&settings[NOAA_FREQUENCY_MHZ]=162.477", "manual", "162.477"),
                                 ("noaa_channel=162.525&settings[NOAA_FREQUENCY_MHZ]=", "manual", "162.525"),
                                 ("noaa_channel=162.400&settings[NOAA_FREQUENCY_MHZ]=162.390", "manual", "162.390"),
                                 ("noaa_channel=auto&settings[NOAA_FREQUENCY_MHZ]=162.477", "auto", "162.477")):
            env.write_text("NOAA_FREQUENCY_MODE=auto\nNOAA_FREQUENCY_MHZ=\n")
            html = self.render("map.php", post=f"action=update_noaa_settings&csrf_token={self._csrf()}&settings[NOAA_SDR_ENABLED]=True&{post}")
            self.assertIn("NOAA settings saved", html, post)
            saved = env.read_text()
            self.assertRegex(saved, rf"NOAA_FREQUENCY_MODE=\"?{mode}", post)
            self.assertRegex(saved, rf"NOAA_FREQUENCY_MHZ=\"?{re.escape(freq)}\b", post)
        for bad in ("162.486", "162.389", "abc"):
            env.write_text("NOAA_FREQUENCY_MODE=auto\nNOAA_FREQUENCY_MHZ=\n")
            html = self.render("map.php", post=f"action=update_noaa_settings&csrf_token={self._csrf()}&noaa_channel=162.475&settings[NOAA_FREQUENCY_MHZ]={bad}")
            self.assertIn("fine-tuned by at most 0.010 MHz", html, bad)
            self.assertEqual(env.read_text(), "NOAA_FREQUENCY_MODE=auto\nNOAA_FREQUENCY_MHZ=\n")
        env.write_text("NOAA_FREQUENCY_MODE=manual\nNOAA_FREQUENCY_MHZ=162.548\n")
        status = self.base / "data" / "same_receiver_status.json"
        status.write_text(json.dumps({"state": "listening", "frequency_mhz": 162.548, "mode": "manual", "last_test": "Required Weekly Test",
                                      "last_test_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())}))
        self.addCleanup(status.unlink)
        html = self.render("map.php")
        self.assertIn("listening on 162.548 MHz (WX1 -0.002) (manual)", html)
        self.assertIn("Last test message heard: Required Weekly Test", html)

    def test_no_station_heard_shows_amber_everywhere(self):
        disp = self.base / "data" / "dispatcher_status.json"
        original = disp.read_text()
        self.addCleanup(disp.write_text, original)
        data = json.loads(original)
        cache = self.base / "data" / "api_dashboard_cache.json"   # the dashboard caches for 2 s
        cache.unlink(missing_ok=True)
        self.addCleanup(lambda: cache.unlink(missing_ok=True))
        data["health"]["noaa_receiver"] = {"state": "listening", "frequency_mhz": 162.525, "mode": "manual", "signal": "none"}
        disp.write_text(json.dumps(data))
        rx = self.base / "data" / "same_receiver_status.json"
        rx.write_text(json.dumps({"state": "listening", "frequency_mhz": 162.525, "mode": "manual", "signal": "none",
                                  "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
                                  "damaged_headers": 2, "damaged_header": {"at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
                                                                           "copies": ["ZCZC-WXR-TO<x>"], "recovered": None}}))
        self.addCleanup(rx.unlink)
        html = self.render("map.php")
        bar = html[html.index('id="gb-health-leds"'):html.index('role="tablist"')]
        self.assertRegex(bar, r'class="gb-led gb-led-warn" data-led="noaa"[^>]*>.*?<span class="gb-led-value">No station<')
        self.assertIn("only static for 5+ minutes", bar)
        status = html[html.index('id="status-content"'):html.index('id="nodes-content"')]
        self.assertIn("NO STATION HEARD", status)
        self.assertIn("162.525 MHz (manual)", status)   # the mode now reaches the readiness card
        radio = html[html.index('id="radio-content"'):html.index('id="settings-content"')]
        self.assertIn("Alert headers damaged by static: 2;", radio)
        self.assertIn("could not be read (check weather.gov)", radio)
        self.assertNotIn("<x>", radio)
        self.assertIn("No station heard: only static", radio)
        self.assertTrue(self._json("map-items/api_get_dashboard.php")["readiness"]["noaa_no_station"])
        self.assertTrue(json.loads(self.render("map-items/api_noaa_audio.php", "status=1"))["no_station"])
        # a station heard: green as before
        data["health"]["noaa_receiver"]["signal"] = "heard"
        disp.write_text(json.dumps(data))
        cache.unlink(missing_ok=True)
        bar = self.render("map.php")
        bar = bar[bar.index('id="gb-health-leds"'):bar.index('role="tablist"')]
        self.assertRegex(bar, r'class="gb-led gb-led-ok" data-led="noaa"')
        self.assertFalse(self._json("map-items/api_get_dashboard.php")["readiness"]["noaa_no_station"])

    def test_noaa_receiver_settings_live_at_the_bottom_of_the_radio_tab(self):
        env = self._with_env("NOAA_SDR_ENABLED=True\nNOAA_FREQUENCY_MODE=manual\nNOAA_FREQUENCY_MHZ=162.525\nSAME_FIPS_CODES=036047\nADMIN_ALERT_EMAILS=\n")
        html = self.render("map.php")
        radio = html[html.index('id="radio-content"'):html.index('id="settings-content"')]
        settings = html[html.index('id="settings-content"'):html.index('id="help-content"')]
        self.assertLess(radio.index('id="radio-settings-card"'), radio.index('id="radio-noaa-card"'))  # last card of the tab
        for marker in ('id="noaa-settings-form"', 'id="noaa-station"', 'id="setting_NOAA_SDR_ENABLED"', 'id="setting_SAME_FIPS_CODES"',
                       'id="noaa-nearby"', 'id="noaa-scan-form"', 'value="update_noaa_settings"'):
            self.assertIn(marker, radio)
            self.assertNotIn(marker, settings)
        # The tab's live refresh never replaces the NOAA settings: only the status lines part, which has no fields.
        noaa_card = radio[radio.index('id="radio-noaa-card"'):]
        self.assertEqual(re.findall(r'data-radio-part="([a-z]+)"', noaa_card), ["noaa"])
        status_part = noaa_card[noaa_card.index('data-radio-part="noaa"'):noaa_card.index('id="noaa-nearby"')]
        self.assertNotRegex(status_part, r"<(input|select|textarea)\b")
        self.assertIn('id="setting_ADMIN_ALERT_EMAILS"', settings)  # admin notices stay in Settings
        self.assertIn("bottom of the <a href=\"#radio\"", settings)
        self.assertNotIn("(above)", radio)  # the gateway position is set in the Settings tab, not above
        # Saving Settings never touches the receiver: not even an unticked-looking NOAA_SDR_ENABLED
        before = {k: v for k, v in (l.split("=", 1) for l in env.read_text().splitlines()) if k.startswith(("NOAA", "SAME"))}
        self.render("map.php", post=f"action=update_settings&csrf_token={self._csrf()}&settings[ADMIN_ALERT_EMAILS]=ops@example.org"
                                    "&settings[NOAA_FREQUENCY_MODE]=auto&settings[SAME_FIPS_CODES]=999999")
        after = {k: v for k, v in (l.split("=", 1) for l in env.read_text().splitlines()) if k.startswith(("NOAA", "SAME"))}
        self.assertEqual(after, before)
        self.assertIn("ADMIN_ALERT_EMAILS=ops@example.org", env.read_text())
        # the receiver's own form: unticked = off; SAME codes checked and tidied
        html = self.render("map.php", post=f"action=update_noaa_settings&csrf_token={self._csrf()}&noaa_channel=auto"
                                           "&settings[SAME_FIPS_CODES]= 036047, 836085 ,036047")
        self.assertIn("NOAA settings saved: receiver off, station Auto (strongest), SAME codes 036047, 836085", html)
        text = env.read_text()
        self.assertRegex(text, r"NOAA_SDR_ENABLED=\"?False")
        self.assertRegex(text, r"SAME_FIPS_CODES=\"?036047,836085\"?\n")
        self.assertIn("ADMIN_ALERT_EMAILS=ops@example.org", text)  # other settings untouched
        html = self.render("map.php", post=f"action=update_noaa_settings&csrf_token={self._csrf()}&settings[NOAA_SDR_ENABLED]=True"
                                           "&noaa_channel=auto&settings[SAME_FIPS_CODES]=02909")
        self.assertIn("SAME Location Codes must be 6-digit codes", html)
        self.assertRegex(env.read_text(), r"NOAA_SDR_ENABLED=\"?False")  # not saved

    def test_noaa_card_without_gateway_position_points_to_settings(self):
        self._with_env("NOAA_SDR_ENABLED=True\n")
        html = self.render("map.php")
        radio = html[html.index('id="radio-noaa-card"'):html.index('id="settings-content"')]
        self.assertIn("Latitude and Longitude in the <a href=\"#settings\"", radio)
        status = (REPO / "www" / "map-items" / "map_actions" / "status.php").read_text()
        self.assertIn("reload the Radio tab to see the result", status)
        self.assertNotIn("Settings &gt; NOAA", (REPO / "Docs" / "help_about.html").read_text())

    def test_nwr_station_listing_page(self):
        self._with_env("LATITUDE=40.712800\nLONGITUDE=-74.006000\n")
        html = self.render("map.php", "view=nwr_stations")
        self.assertIn("NOAA Weather Radio stations: New York", html)  # test location's state first
        self.assertIn('<optgroup label="U.S. States">', html)
        self.assertIn('<optgroup label="U.S. Districts and Territories">', html)
        self.assertEqual(len(re.findall(r"<option value=\"[A-Z]{2}\"", html)), 56)
        self.assertIn("<b>KWO35</b>", html)
        self.assertRegex(html, r'<input type="checkbox" name="codes\[\]" value="036061" data-same-code="036061"> New York NY <code>036061</code>')
        self.assertIn('href="https://www.weather.gov/nwr/station_listing"', html)
        self.assertRegex(html, r"Number of stations in New York: \d+")
        dc = self.render("map.php", "view=nwr_stations&state=DC")
        self.assertIn("Number of stations in District of Columbia: 0", dc)
        self.assertIn("District of Columbia is served from neighbouring areas", dc)
        self.assertIn("<code>011001</code>", dc)
        pr = self.render("map.php", "view=nwr_stations&state=PR")
        self.assertIn("NOAA Weather Radio stations: Puerto Rico", pr)
        self.assertNotIn("alert(9)", self.render("map.php", "view=nwr_stations&state=%3Cscript%3Ealert(9)%3C/script%3E"))
        self.assertNotIn("NOAA Weather Radio stations", self.render("loggedout_map.php", "view=nwr_stations"))  # admins only

    def test_same_codes_selectable_on_the_station_listing(self):
        env = self._with_env("LATITUDE=40.712800\nLONGITUDE=-74.006000\nSAME_FIPS_CODES=036047,006001\n")
        html = self.render("map.php", "view=nwr_stations&state=NY")
        self.assertIn('<input type="checkbox" name="codes[]" value="036047" data-same-code="036047" checked>', html)
        self.assertIn('<input type="checkbox" name="codes[]" value="036081" data-same-code="036081">', html)
        self.assertIn('<span id="nwr-mine">036047, 006001</span>', html)
        self.assertIn('<input type="hidden" name="shown[]" value="036081">', html)
        self.assertNotIn('<input type="hidden" name="shown[]" value="006001">', html)  # California is not on the New York page
        self.assertIn('name="return_state" value="NY"', html)
        self.assert_scripts_parse(html)
        # Apply: on this page Queens ticked, Kings unticked; California's 006001 (another page) is kept
        post = (f"action=nwr_same_codes&csrf_token={self._csrf()}&return_view=nwr_stations&return_state=NY"
                "&shown[]=036047&shown[]=036081&shown[]=836085&codes[]=036081&codes[]=036081&codes[]=12345x&codes[]=055555")
        self.render("map.php", post=post, follow=False)
        self.assertEqual(self.last_status, 303)
        self.assertRegex(env.read_text(), r"SAME_FIPS_CODES=\"?006001,036081\"?\n")
        page = self.render("map.php", "view=nwr_stations&state=NY")
        self.assertIn("SAME Location Codes saved: 006001, 036081; added 036081; removed 036047.", page)
        self.assertNotIn("SAME Location Codes saved", self.render("map.php", "view=nwr_stations&state=NY"))  # shown once
        self.assertIn('value="036081" data-same-code="036081" checked', page)
        self.render("map.php", post=post, follow=False)
        self.assertIn("SAME Location Codes unchanged: 006001, 036081.", self.render("map.php", "view=nwr_stations&state=NY"))
        # unticking everything shown leaves only the other pages' codes; a bad token changes nothing
        self.render("map.php", post=f"action=nwr_same_codes&csrf_token={self._csrf()}&shown[]=036081", follow=False)
        self.assertRegex(env.read_text(), r"SAME_FIPS_CODES=\"?006001\"?\n")
        self.render("map.php", post="action=nwr_same_codes&csrf_token=bad&shown[]=006001", follow=False)
        self.assertRegex(env.read_text(), r"SAME_FIPS_CODES=\"?006001\"?\n")
        # the redirect goes back to the same page of the listing
        main = (REPO / "www" / "map.php").read_text()
        self.assertIn("$gb_target .= '?view=nwr_stations&state=' . $gb_return_state;", main)

    def test_map_post_redirects_so_refresh_cannot_repeat_it(self):
        request = self.base / "data" / "noaa_scan_request"
        self.addCleanup(lambda: request.unlink() if request.exists() else None)
        token = self._csrf()
        raw = self.render("map.php", post=f"action=noaa_scan&csrf_token={token}&return_tab=settings", follow=False)
        self.assertEqual(self.last_status, 303)
        self.assertEqual(raw.strip(), "")
        first = self.page("map.php")
        self.assertIn("NOAA channel scan requested", first)   # result shown once, after the redirect
        self.assertNotIn("NOAA channel scan requested", self.render("map.php"))  # a reload shows (and does) nothing again
        # a bad token is also answered with a redirect, and the error survives it
        self.render("map.php", post="action=noaa_scan&csrf_token=bad", follow=False)
        self.assertEqual(self.last_status, 303)
        self.assertIn("Invalid security token", self.render("map.php"))
        # every tab can be opened from the address (#users etc.); forms report their tab
        html = self.page("map.php")
        self.assertEqual(self.page_cfg(html)["tabs"], ["status", "nodes", "sos", "chat", "actions", "welfare", "stock", "broadcasts", "users", "radio", "settings", "help"])
        self.assertIn("if (window.GB_MAP_CFG.tabs.includes(hashTab))", (REPO / "www" / "map-items" / "map_app.js").read_text())
        self.assertIn("name = 'return_tab'", html)

    def test_map_return_tab_is_whitelisted(self):
        src = (self.www / "map.php").read_text()
        self.assertIn("in_array($gb_return_tab, GB_MAP_TABS, true)", src)

    def test_map_users_filters_and_feed(self):
        html = self.render("map.php")
        for marker in ('id="users-search"', 'id="users-filter"', 'value="missing"', 'value="silent7"', 'data-sort="last_heard"'):
            self.assertIn(marker, html)
        feed = json.loads(self.render("map-items/api_get_admin_tables.php", query="scope=users"))
        rows = {r["node_id"]: r for r in feed["users"]["rows"]}
        self.assertEqual(rows["!full"]["missing"], [])
        self.assertIn("phone", rows["!b"]["missing"])
        self.assertNotIn("location", rows["!b"]["missing"])
        self.assertIsInstance(rows["!b"]["last_heard"], int)
        self.assertIsNone(rows["!a"]["last_heard"])
        self.assertFalse(rows["!a"]["blocked"])
        self.assertNotIn("password_hash", json.dumps(feed))

    def test_map_settings_diagnostics_moved_and_unsaved_warning(self):
        html = self.page("map.php")
        status = html[html.index('id="status-content"'):html.index('id="chat-content"')]
        settings = html[html.index('id="settings-content"'):]
        self.assertIn('id="metrics-card"', status)
        self.assertIn('id="queue-status-card"', status)
        self.assertNotIn('id="metrics-card"', settings)
        self.assertNotIn("DB `", html)
        self.assertIn("<dt>Emails waiting to be sent</dt>", status)
        self.assertIn("You have unsaved settings changes", html)
        self.assertIn("#readiness-card p.flex", html)

    def test_ui_polish_layouts(self):
        html = self.page("map.php")
        status = html[html.index('id="status-content"'):html.index('id="nodes-content"')]
        # Metrics and queues share one card
        card = status[status.index('id="metrics-card"'):]
        self.assertLess(card.index('id="metrics-body"'), card.index('id="queue-status-card"'))
        actions = html[html.index('id="actions-content"'):]
        actions = actions[:actions.index('id="radio-content"')] if 'id="radio-content"' in actions else actions
        # one Queues card: four queues, each a <details> that is open only when something waits
        queues = actions[actions.index('id="queues-card"'):actions.index("Blocked Email Senders")]
        self.assertEqual(queues.count('<details class="gb-queue"'), 4)
        for key in ("email-queue", "email-quarantine", "failed-dms", "dead-letters"):
            self.assertIn(f'data-gb-live="{key}"', queues)
        # audit export: one set of fields, two buttons
        audit = actions[actions.index('id="audit-export-form"'):]
        audit = audit[:audit.index("</form>")]
        self.assertEqual(audit.count('name="audit_panel"'), 1)
        self.assertIn('value="export_audit_log_csv"', audit)
        self.assertIn('value="export_audit_log_json"', audit)
        # "Add new" headings sit inside their cards
        for card_id, heading in (("add-user-card", "Add New Subscriber"), ("add-broadcast-card", "Add New Broadcast")):
            part = html[html.index(f'id="{card_id}"'):]
            self.assertLess(part.index(heading), part.index("<form"))
        # clearing an SOS is a danger action, never green
        script = (REPO / "www" / "map-items" / "map_app.js").read_text()
        self.assertIn("clearButton.classList.add('btn-red')", script)
        self.assertNotIn("clearButton.classList.add('btn-green')", script)
        self.assertNotIn("clearButton.classList.add('btn-green')", (REPO / "www" / "map-items" / "mop_app.js").read_text())

    def test_map_sos_tab(self):
        html = self.page("map.php")
        self.assertIn('data-tab="sos"', html)
        sos = html[html.index('id="sos-content"'):html.index('id="chat-content"')]
        actions = html[html.index('id="actions-content"'):html.index('id="stock-content"')]
        # the live incident list moved from Actions to the SOS tab
        for marker in ('id="sos-node-list-body"', 'id="admin-clear-sos-form"', "api_download_sos_log.php",
                       'id="sos-log-list"', 'id="clear-sos-log-form"', 'id="sos-coverage-card"'):
            self.assertIn(marker, sos)
            self.assertNotIn(marker, actions)
        # active-SOS count on the tab (the seed has one active SOS drill)
        badge = re.search(r'<span id="sos-tab-badge"[^>]*>(\d+)</span>', html)
        self.assertEqual(badge.group(1), "1")
        self.assertNotIn('id="sos-tab-badge" class="ml-2 inline-block bg-red-600 text-white text-xs font-bold rounded-full px-2 py-0.5 align-middle animate-pulse" style="display: none;"', html)
        # history is rendered on the server (newest first), names escaped, report links
        self.assertIn("[TEST DRILL] SOS: SOSM", sos)
        self.assertIn('"fell, leg hurt"', sos)
        self.assertLess(sos.index("SOSM"), sos.index("fell, leg hurt"))
        self.assertIn("Ann &lt;b&gt;bold&lt;/b&gt;", sos)
        self.assertNotIn("Ann <b>bold</b>", sos)
        self.assertIn("?view=report&amp;sos=", sos)
        # the history and badge are found by id (no position-based lookups)
        self.assertNotIn(".card:nth-child(", html)
        self.assertIn("getElementById('sos-log-list')", html)
        self.assert_scripts_parse(html)

    RADIO_STATUS = {
        "generated_at": "2099-01-01T00:00:00+00:00", "connected": True, "node_id": "!f00d0001",
        "long_name": "Server <0001>", "short_name": "0001", "hw_model": "HELTEC_V2_1",
        "firmware_version": "2.5.20.4c97351", "firmware_update_available": True,
        "firmware_latest": {"version": "2.7.15", "url": "https://github.com/meshtastic/firmware/releases/tag/v2.7.15"},
        "position": {"latitude": 40.7, "longitude": -74.0, "altitude": 280},
        "config": {"lora": {"region": "US", "modem_preset": "LONG_SLOW", "use_preset": True, "hop_limit": 5, "tx_power": 30, "tx_enabled": True},
                   "security": {"public_key": "ISIi", "serial_enabled": True, "is_managed": False}},
        "module_config": {"telemetry": {"device_update_interval": 900}},
        "channels": [{"index": 0, "role": "PRIMARY", "settings": {"name": "", "psk": "AQ=="}}],
        "schema": {
            "config": {
                "lora": [{"name": "region", "type": "enum", "options": ["UNSET", "US", "EU_868"]},
                         {"name": "modem_preset", "type": "enum", "options": ["LONG_FAST", "LONG_SLOW"]},
                         {"name": "use_preset", "type": "bool"}, {"name": "hop_limit", "type": "int"},
                         {"name": "tx_power", "type": "int"}, {"name": "tx_enabled", "type": "bool"},
                         {"name": "frequency_offset", "type": "float"}, {"name": "ignore_incoming", "type": "json"}],
                "security": [{"name": "public_key", "type": "bytes"}, {"name": "private_key", "type": "bytes"},
                             {"name": "serial_enabled", "type": "bool"}, {"name": "is_managed", "type": "bool"}],
            },
            "module": {"telemetry": [{"name": "device_update_interval", "type": "int"}]},
            "channel_settings": [{"name": "name", "type": "string"}, {"name": "psk", "type": "bytes"}],
            "channel_roles": ["DISABLED", "PRIMARY", "SECONDARY"],
        },
        "mesh_sections": ["config/lora", "config/security"],
        "locked_fields": ["config/lora/tx_enabled", "config/security/serial_enabled", "config/security/is_managed", "config/security/public_key"],
        "undo": {"applied_at": 4070908800, "deadline": 4070909400, "backup": "radio_config_before_x.json", "description": "lora settings"},
        "undo_window_seconds": 600,
        "last_change": {"at": "2099-01-01T00:00:00+00:00", "actor": "admin", "ok": False, "message": "Power saving <refused>"},
        "backups": ["radio_config_before_20991231_000000.json", "radio_config_backup.json"],
    }

    def _last_job(self):
        import sqlite3
        with sqlite3.connect(self.base / "data" / "guardianbridge.db") as conn:
            row = conn.execute("SELECT payload_json, max_attempts FROM command_jobs ORDER BY id DESC LIMIT 1").fetchone()
        return (json.loads(row[0]), row[1]) if row else (None, None)

    def test_map_radio_tab(self):
        status_file = self.base / "data" / "radio_status.json"
        status_file.write_text(json.dumps(self.RADIO_STATUS))
        self.addCleanup(status_file.unlink)
        html = self.render("map.php")
        self.assertIn('data-tab="radio"', html)
        radio = html[html.index('id="radio-content"'):html.index('id="settings-content"')]
        for marker in ('id="radio-undo-banner"', 'value="radio_keep"', 'value="radio_undo"', "2.7.15", "update available",
                       'id="radio-firmware-card"', "flasher.meshtastic.org", 'value="radio_reboot"', 'value="radio_restore"',
                       "radio_config_backup.json", 'value="radio_channel"', 'value="radio_section_json"', "auto-undo",
                       "set at the server only", "Server &lt;0001&gt;", "Power saving &lt;refused&gt;"):
            self.assertIn(marker, radio)
        self.assertNotIn("Server <0001>", radio)
        self.assertNotIn("private_key", radio)  # never offered as a field
        # locked fields are rendered disabled
        self.assertRegex(radio, r'name="radio_values\[tx_enabled\]" value="true"[^>]* disabled')
        self.assert_scripts_parse(html)

        # a form post becomes one typed, single-attempt job; locked fields are dropped
        token = self._csrf()
        post = (f"action=radio_section&csrf_token={token}&radio_kind=config&radio_section=lora"
                "&radio_values[region]=US&radio_values[modem_preset]=LONG_FAST&radio_values[use_preset]=false"
                "&radio_values[use_preset]=true&radio_values[hop_limit]=3&radio_values[tx_power]=27"
                "&radio_values[tx_enabled]=false&radio_values[frequency_offset]=0.5&radio_values[ignore_incoming]=%5B%5D")
        self.render("map.php", post=post)
        job, attempts = self._last_job()
        self.assertEqual(job["command"], "radio")
        self.assertEqual(attempts, 1)
        self.assertEqual(job["values"], {"region": "US", "modem_preset": "LONG_FAST", "use_preset": True, "hop_limit": 3,
                                         "tx_power": 27, "frequency_offset": 0.5, "ignore_incoming": []})
        # bad values never reach the dispatcher
        for bad, err in (("radio_values[hop_limit]=three", "hop_limit: whole number expected"),
                         ("radio_values[modem_preset]=WARP", "modem_preset: unknown option"),
                         ("radio_values[ignore_incoming]=%5B", "ignore_incoming: invalid JSON")):
            before = self._last_job()
            token = self._csrf()
            out = self.render("map.php", post=f"action=radio_section&csrf_token={token}&radio_kind=config&radio_section=lora&{bad}")
            self.assertEqual(self._last_job(), before, bad)
            self.assertIn(err, out)
        before = self._last_job()
        token = self._csrf()
        self.render("map.php", post=f"action=radio_restore&csrf_token={token}&radio_backup=..%2F..%2Fdata%2Fguardianbridge.db")
        self.assertEqual(self._last_job(), before)
        token = self._csrf()
        self.render("map.php", post=f"action=radio_section_json&csrf_token={token}&radio_kind=module&radio_section=telemetry"
                                    "&radio_json=%7B%22device_update_interval%22%3A1800%7D")
        self.assertEqual(self._last_job()[0]["values"], {"device_update_interval": 1800})
        token = self._csrf()
        self.render("map.php", post=f"action=radio_keep&csrf_token={token}")
        self.assertEqual(self._last_job()[0]["op"], "keep")

    def test_map_radio_firmware_install(self):
        import sqlite3
        data = self.base / "data"
        (data / "firmware").mkdir(exist_ok=True)
        status_file = data / "radio_status.json"
        status_file.write_text(json.dumps(dict(self.RADIO_STATUS, undo=None)))
        staged = data / "firmware" / "staged.json"
        request = data / "radio_update_request.json"
        state = data / "radio_update_state.json"
        for f in (status_file, staged, request, state):
            self.addCleanup(lambda f=f: f.unlink() if f.exists() else None)

        html = self.render("map.php")
        card = html[html.index('id="radio-firmware-card"'):html.index('id="radio-identity-card"')]
        self.assertIn('value="radio_fw_download"', card)  # update available, nothing downloaded
        self.assertNotIn('value="radio_fw_install"', card)
        token = self._csrf()
        out = self.render("map.php", post=f"action=radio_fw_install&csrf_token={token}")
        self.assertIn("Download the firmware first", out)
        self.assertFalse(request.exists())

        staged.write_text(json.dumps({"state": "ready", "version": "2.7.15.567b8ea", "target": "heltec-v2.1"}))
        html = self.render("map.php")
        self.assertIn('value="radio_fw_install"', html)
        # an active SOS blocks it (the seed has one)
        token = self._csrf()
        out = self.render("map.php", post=f"action=radio_fw_install&csrf_token={token}")
        self.assertIn("An SOS is active", out)
        self.assertFalse(request.exists())
        db = data / "guardianbridge.db"
        with sqlite3.connect(db) as conn:
            active = [r[0] for r in conn.execute("SELECT id FROM sos_log WHERE active = 1")]
            conn.execute("UPDATE sos_log SET active = 0")
        def reactivate():
            with sqlite3.connect(db) as conn:
                conn.executemany("UPDATE sos_log SET active = 1 WHERE id = ?", [(i,) for i in active])
        self.addCleanup(reactivate)
        token = self._csrf()
        out = self.render("map.php", post=f"action=radio_fw_install&csrf_token={token}")
        self.assertIn("is being installed", out)
        req = json.loads(request.read_text())
        self.assertEqual((req["kind"], req["version"], req["from_version"]), ("update", "2.7.15.567b8ea", "2.5.20.4c97351"))
        # while it waits/runs: progress shown, no second install
        html = self.render("map.php")
        self.assertIn('id="radio-fw-live"', html)
        self.assertNotIn('value="radio_fw_install"', html)
        token = self._csrf()
        out = self.render("map.php", post=f"action=radio_fw_install&csrf_token={token}")
        self.assertIn("already running", out)
        request.unlink()
        # finished: result and rollback offered
        state.write_text(json.dumps({"stage": "done", "result": "updated", "kind": "update", "message": "Radio is running firmware 2.7.15.",
                                     "rollback_image": "/x/app0.bin", "rollback_version": "2.5.20.4c97351",
                                     "finished_at": "2099-01-01T00:00:00+00:00", "settings_check": "pending", "notified": True}))
        html = self.render("map.php")
        self.assertIn('id="radio-fw-result"', html)
        self.assertIn("Radio is running firmware 2.7.15.", html)
        self.assertIn('value="radio_fw_rollback"', html)
        token = self._csrf()
        self.render("map.php", post=f"action=radio_fw_rollback&csrf_token={token}")
        self.assertEqual(json.loads(request.read_text())["kind"], "rollback")
        # download goes to the dispatcher as a job
        request.unlink()
        token = self._csrf()
        out = self.render("map.php", post=f"action=radio_fw_download&csrf_token={token}")
        self.assertEqual(self._last_job()[0]["op"], "firmware_download")
        # feedback right away, before the dispatcher has picked the job up, and a self-refreshing card
        self.assertIn("Firmware download started", out)
        self.assertIn("Download starting...", out)
        self.assertIn('id="radio-fw-live"', out)
        state.unlink()
        staged.write_text(json.dumps({"state": "downloading", "percent": 40, "started_at": "2099-01-01T00:00:00+00:00"}))
        html = self.render("map.php")
        self.assertIn("Downloading and checking the firmware: 40%", html)
        self.assertNotIn("Download starting...", html)
        self.assertNotIn('value="radio_fw_download"', html)
        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE command_jobs SET status = 'done'")
        self.assert_scripts_parse(html)

    def _radio_tab(self):
        out = self.render("map-items/api_radio_tab.php")
        return json.loads(out[out.index("{"):])

    def _fw_card(self):
        data = self._radio_tab()
        return {"html": data["parts"]["firmware"], "live": data["live"], "firmware_version": data["firmware_version"]}

    def _finish_queued_jobs(self):
        import sqlite3
        with sqlite3.connect(self.base / "data" / "guardianbridge.db") as conn:
            conn.execute("UPDATE command_jobs SET status = 'done' WHERE status IN ('queued', 'running')")

    def test_radio_firmware_card_updates_in_place(self):
        self._finish_queued_jobs()  # no dispatcher here: jobs from other tests would stay "pending"
        data = self.base / "data"
        (data / "firmware").mkdir(exist_ok=True)
        status_file = data / "radio_status.json"
        staged = data / "firmware" / "staged.json"
        state = data / "radio_update_state.json"
        request = data / "radio_update_request.json"
        for f in (status_file, staged, state, request):
            self.addCleanup(lambda f=f: f.unlink() if f.exists() else None)
        before = dict(self.RADIO_STATUS, undo=None, generated_at="2026-01-01T00:00:00+00:00")
        status_file.write_text(json.dumps(before))
        staged.write_text(json.dumps({"state": "ready", "version": "2.7.15.567b8ea", "target": "heltec-v2.1"}))

        # nothing running: settled, the page does not poll
        card = self._fw_card()
        self.assertFalse(card["live"])
        self.assertIn('value="radio_fw_install"', card["html"])
        html = self.page("map.php")
        self.assertIn('id="radio-firmware-card" data-radio-part="firmware" data-live="0"', html)

        # writing: live, progress in the card, no page reloads anywhere on the Radio tab
        state.write_text(json.dumps({"stage": "writing", "percent": 63, "kind": "update", "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())}))
        card = self._fw_card()
        self.assertTrue(card["live"])
        self.assertIn("Writing the new firmware: 63%", card["html"])
        html = self.page("map.php")
        self.assertIn('id="radio-firmware-card" data-radio-part="firmware" data-live="1"', html)
        self.assertIn("/map-items/api_radio_tab.php", html)
        self.assertNotIn("location.reload()", html[html.index("Radio tab: fetch the tab's parts"):html.index("Radio tab: fetch the tab's parts") + 5000])
        self.assert_scripts_parse(html)

        # updater finished, dispatcher not back yet: keep polling, show the new version, no Install again
        finished = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        state.write_text(json.dumps({"stage": "done", "result": "updated", "kind": "update", "running_version": "2.7.15.567b8ea",
                                     "message": "Radio is running firmware 2.7.15.567b8ea.", "finished_at": finished,
                                     "updated_at": finished, "settings_check": "pending"}))
        card = self._fw_card()
        self.assertTrue(card["live"])
        self.assertEqual(card["firmware_version"], "2.7.15.567b8ea")
        self.assertIn('id="radio-fw-settling"', card["html"])
        self.assertNotIn('value="radio_fw_install"', card["html"])
        self.assertNotIn("update available", card["html"])

        # settings checked, but the dispatcher's radio details are older than the update: still waiting
        state.write_text(json.dumps(dict(json.loads(state.read_text()), notified=True, settings_check="ok", settings_message="Settings kept.")))
        self.assertTrue(self._fw_card()["live"])

        # dispatcher reports the new firmware: settled, result shown, polling stops
        status_file.write_text(json.dumps(dict(before, firmware_version="2.7.15.567b8ea", firmware_update_available=False,
                                               generated_at=time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 5)))))
        card = self._fw_card()
        self.assertFalse(card["live"])
        self.assertIn("Settings kept.", card["html"])
        self.assertNotIn('value="radio_fw_install"', card["html"])

        # not logged in: nothing
        out = self.render("map-items/loggedout_api_radio_tab.php")
        self.assertIn("Authentication required", out)
        self.assertNotIn("Firmware", out)

    def test_map_warns_when_not_updating(self):
        html = self.page("map.php")
        self.assertIn('<div id="gb-stale-banner" role="alert" hidden></div>', html)
        js = html[html.index("const gbConn"):]
        # a lost login and a silent stop are both detected, on every tab (heartbeat), and shown
        self.assertIn("response.status === 401 || response.status === 403", js)
        self.assertIn("gbConn.lastOk = Date.now()", js)
        self.assertIn("Session expired: this page is NOT updating", js)
        self.assertIn("NOT UPDATING since", js)
        self.assertIn("Gateway service is not running", js)
        self.assertIn("if (document.hidden || isStatusPolling) return;", js)
        self.assertIn("setInterval(gbCheckStale, 5000)", js)
        self.assert_scripts_parse(html)

    def test_radio_tab_updates_in_place(self):
        self._finish_queued_jobs()
        status_file = self.base / "data" / "radio_status.json"
        self.addCleanup(lambda: status_file.unlink() if status_file.exists() else None)
        status_file.write_text(json.dumps(dict(self.RADIO_STATUS, undo=None, last_change=None)))
        data = self._radio_tab()
        self.assertEqual(set(data["parts"]), {"top", "summary", "firmware", "identity", "backups", "channels", "settings", "noaa"})
        self.assertFalse(data["live"])
        html = self.page("map.php")
        for name in data["parts"]:
            self.assertIn(f'data-radio-part="{name}"', html)

        # an admin applies a change: the tab checks every few seconds until the result is in
        token = self._csrf()
        out = self.render("map.php", post=f"action=radio_owner&csrf_token={token}&radio_long_name=GB&radio_short_name=GB")
        self.assertIn("no need to refresh", out)
        self.assertIn('data-radio-part="firmware" data-live="1"', out)
        self.assertTrue(self._radio_tab()["live"])

        # the dispatcher applied a mesh change: result shown, auto-undo with a live countdown, still checking
        deadline = int(time.time()) + 540
        self._finish_queued_jobs()
        status_file.write_text(json.dumps(dict(self.RADIO_STATUS, last_change={"at": "2026-12-11T15:00:00+00:00", "actor": "admin", "ok": True, "message": "Applied lora settings."},
                                               undo={"applied_at": deadline - 600, "deadline": deadline, "backup": "b.json", "description": "lora settings"})))
        data = self._radio_tab()
        self.assertTrue(data["live"])
        self.assertIn("Applied lora settings.", data["parts"]["top"])
        self.assertIn(f'class="gb-countdown font-semibold" data-deadline="{deadline}"', data["parts"]["top"])
        self.assertIn('value="radio_keep"', data["parts"]["top"])

        # kept: settled, the tab goes back to checking every 20 s
        status_file.write_text(json.dumps(dict(self.RADIO_STATUS, undo=None, last_change={"at": "2026-12-11T15:01:00+00:00", "actor": "admin", "ok": True, "message": "Kept: lora settings."})))
        data = self._radio_tab()
        self.assertFalse(data["live"])
        self.assertNotIn('id="radio-undo-banner"', data["parts"]["top"])
        self.assertIn("Kept: lora settings.", data["parts"]["top"])
        js = html[html.index("Radio tab: fetch the tab's parts"):]
        self.assertIn("timer = setTimeout(poll, live ? 3000 : 20000)", js)
        self.assertIn("busy(part)", js)  # parts being edited are never replaced
        self.assert_scripts_parse(html)

    def test_readiness_shows_radio_health(self):
        data = self.base / "data"
        (data / "firmware").mkdir(exist_ok=True)
        status_file, state = data / "radio_status.json", data / "radio_update_state.json"
        backup = self.base / "AutoBackUp" / "radio_config_backup.json"
        for f in (status_file, state, backup):
            self.addCleanup(lambda f=f: f.unlink() if f.exists() else None)
        card = lambda html: html[html.index('id="readiness-card"'):html.index('id="readiness-card"') + 20000]

        status_file.write_text(json.dumps(self.RADIO_STATUS))  # undo pending, update available, no backup file
        html = card(self.render("map.php"))
        self.assertIn('id="readiness-radio-undo"', html)
        self.assertIn("Radio change waiting for Keep: lora settings.", html)
        self.assertIn("update available (2.7.15)", html)
        self.assertIn('data-tab-link="radio"', html)
        self.assertRegex(html, r'status-fail[^>]*>&#9679;</span> Radio settings backup: none found')

        backup.write_text("{}")
        state.write_text(json.dumps({"stage": "done", "result": "failed", "message": "esptool failed: no answer",
                                     "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())}))
        status_file.write_text(json.dumps(dict(self.RADIO_STATUS, undo=None, firmware_update_available=False)))
        html = card(self.render("map.php"))
        self.assertNotIn('id="readiness-radio-undo"', html)
        self.assertIn("Last radio firmware update failed: esptool failed: no answer", html)
        self.assertRegex(html, r'status-ok[^>]*>&#9679;</span> Radio settings backup: ')

        state.write_text(json.dumps({"stage": "done", "result": "updated", "finished_at": "2026-01-01T00:00:00+00:00"}))
        html = card(self.render("map.php"))
        self.assertRegex(html, r'status-ok[^>]*>&#9679;</span> Radio firmware: <span class="font-mono ml-1">2.5.20.4c97351')
        self.assertNotIn("update available", html)

    def test_panels_refuse_to_be_framed_by_other_sites(self):
        import socket
        import urllib.request
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = subprocess.Popen([PHP, "-d", f"auto_prepend_file={self.prepend}", "-d", f"session.save_path={self.sessions}",
                                   "-S", f"127.0.0.1:{port}", "-t", str(self.www)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait, 10)
        self.addCleanup(server.terminate)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        for path in ("map.php", "mop.php", "map-items/api_get_chat.php"):
            try:
                resp = urllib.request.urlopen(f"http://127.0.0.1:{port}/{path}", timeout=10)
                headers = resp.headers
            except urllib.error.HTTPError as e:  # the API answers 403 without a login: still protected
                headers = e.headers
            self.assertEqual(headers.get("X-Frame-Options"), "DENY", path)
            self.assertEqual(headers.get("Content-Security-Policy"), "frame-ancestors 'none'", path)

    def test_clock_warning_shows_only_when_the_dispatcher_suspects_the_clock(self):
        status_file = self.base / "data" / "dispatcher_status.json"
        original_status = status_file.read_text()
        self.addCleanup(lambda: status_file.write_text(original_status))
        cache = self.base / "data" / "api_dashboard_cache.json"  # 2-second cache: start fresh each time
        dash = lambda: (cache.unlink() if cache.exists() else None, json.loads(
            (lambda o: o[o.index("{"):])(self.render("map-items/api_get_dashboard.php"))))[1]
        html = self.render("map.php")
        self.assertRegex(html, r'id="gb-clock-warning" role="alert" hidden>')
        self.assertEqual(dash()["clock_warning"], "")

        status = json.loads(original_status)
        status["clock"] = {"suspect": True, "message": "The system clock may be wrong: it is 3.0 h behind <the radio>."}
        status_file.write_text(json.dumps(status))
        html = self.render("map.php")
        self.assertIn('id="gb-clock-warning" role="alert">The system clock may be wrong: it is 3.0 h behind &lt;the radio&gt;.</div>', html)
        self.assertIn("3.0 h behind <the radio>", dash()["clock_warning"])

    def test_restart_dispatcher_from_settings(self):
        import sqlite3
        data = self.base / "data"
        request, state = data / "dispatcher_restart_request.json", data / "dispatcher_restart_state.json"
        status_file = data / "dispatcher_status.json"
        original_status = status_file.read_text()
        for f in (request, state):
            self.addCleanup(lambda f=f: f.unlink() if f.exists() else None)
        self.addCleanup(lambda: status_file.write_text(original_status))
        status = json.loads(original_status)
        status["runtime"] = {"process_start_ts": int(time.time()) - 3600}
        status_file.write_text(json.dumps(status))
        api = lambda: json.loads((lambda o: o[o.index("{"):])(self.render("map-items/api_dispatcher_service.php")))

        html = self.render("map.php")
        card = html[html.index('id="dispatcher-service-card"'):html.index('id="db-maintenance-card"')]
        self.assertIn('data-live="0"', card)
        self.assertIn("Running</span> since", card)
        self.assertIn("An SOS is active", card)  # the seed has an active SOS: button disabled with the reason
        self.assertRegex(card, r'<button type="submit" class="btn btn-secondary" disabled title="An SOS is active')
        token = self._csrf()
        out = self.render("map.php", post=f"action=restart_dispatcher&csrf_token={token}")
        self.assertIn("An SOS is active", out)
        self.assertFalse(request.exists())

        db = data / "guardianbridge.db"
        with sqlite3.connect(db) as conn:
            active = [r[0] for r in conn.execute("SELECT id FROM sos_log WHERE active = 1")]
            conn.execute("UPDATE sos_log SET active = 0")
        def reactivate():
            with sqlite3.connect(db) as conn:
                conn.executemany("UPDATE sos_log SET active = 1 WHERE id = ?", [(i,) for i in active])
        self.addCleanup(reactivate)
        token = self._csrf()
        out = self.render("map.php", post=f"action=restart_dispatcher&csrf_token={token}")
        self.assertIn("Dispatcher restart requested", out)
        self.assertEqual(json.loads(request.read_text())["requested_by"], "admin")
        self.assertIn("Restart requested:", out)
        self.assertTrue(api()["live"])
        token = self._csrf()
        out = self.render("map.php", post=f"action=restart_dispatcher&csrf_token={token}")
        self.assertIn("already under way", out)

        # the server took it and restarted: waiting for the dispatcher, then back
        request.unlink()
        state.write_text(json.dumps({"result": "restarting", "restarted_at": time.time() - 5, "requested_by": "admin",
                                     "handled_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())}))
        data_now = api()
        self.assertTrue(data_now["live"])
        self.assertIn("Restarting:", data_now["html"])
        status["runtime"] = {"process_start_ts": int(time.time())}
        status["last_update"] = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        status_file.write_text(json.dumps(status))
        data_now = api()
        self.assertFalse(data_now["live"])
        self.assertIn("Running</span> since", data_now["html"])
        self.assertIn("Last restart from MAP (admin", data_now["html"])
        self.assertIn("restarted less than 3 minutes ago", data_now["html"])  # too soon for another

        # refused by the server: shown
        state.write_text(json.dumps({"result": "refused", "message": "A radio firmware update is running.", "restarted_at": 0,
                                     "requested_by": "admin", "handled_at": "2026-12-11T00:00:00+00:00"}))
        self.assertIn("refused: A radio firmware update is running.", api()["html"])
        self.assertIn("Restart dispatcher, top of this tab", map_source(REPO))  # settings-saved message
        self.assert_scripts_parse(html)

    def test_map_phone_layout(self):
        html = self.page("map.php")
        self.assertIn('<div class="gb-tabs border-b border-slate-700/50 mb-6" role="tablist">', html)
        self.assertIn(".gb-tabs { display: flex; flex-wrap: nowrap; overflow-x: auto;", html)
        self.assertIn('<header class="gb-header', html)
        self.assertIn("#sos-banner-text { min-width: 0; overflow-wrap: anywhere; }", html)
        self.assertIn("row.scrollTo({ left:", html)  # opened tab scrolls into view in the tab row
        # wide tables sit in sideways-scrolling wrappers
        for marker in ('min-w-[600px]', 'min-w-[1000px]'):
            start = 0
            while (i := html.find(f'<table class="w-full text-left {marker}">', start)) >= 0:
                self.assertIn("overflow-x-auto", html[html.rfind("<div", 0, html.rfind("<div", 0, i) ) - 200:i], marker)
                start = i + 1

    def test_map_uses_prebuilt_css_that_is_current(self):
        import hashlib
        import re
        html = self.render("map.php")
        self.assertNotIn("tailwindcss.js", html)
        self.assertRegex(html, r'<link rel="stylesheet" href="/map-items/map.css\?v=\d+">')
        self.assertLess(html.index("/map-items/map.css"), html.index("</head>"))
        self.assertGreater(html.index("/map-items/map.css"), html.rindex("</style>", 0, html.index("</head>")))  # after page styles
        mop_login = self.render("loggedout_mop.php")
        self.assertIn('value="login"', mop_login)
        self.assertNotIn("tailwindcss.js", mop_login)
        self.assertRegex(mop_login, r'<link rel="stylesheet" href="/map-items/map.css\?v=\d+">')
        self.assertNotIn("tailwindcss.js", (REPO / "www" / "mop.php").read_text())  # only the CSS build uses the runtime now
        css = (REPO / "www" / "map-items" / "map.css").read_text()
        self.assertIn("box-sizing:border-box", css)  # Tailwind's base styles are included
        www = REPO / "www"
        words = set()
        for f in sorted(list(www.glob("*")) + list((www / "map-items").glob("*")) + list((www / "map-items").glob("*/*"))):
            if f.suffix in (".php", ".js", ".html") and f.name not in ("tailwindcss.js", "leaflet.js"):
                for m in re.finditer(r"""class=(?:"([^"]*)"|'([^']*)')""", f.read_text(encoding="utf-8", errors="replace")):
                    words.update(t for t in (m.group(1) if m.group(1) is not None else m.group(2)).split()
                                 if re.fullmatch(r"[A-Za-z0-9:\-\[\]/.%#_(),!&>+*@]+", t))
        fingerprint = hashlib.sha256("\n".join(sorted(words)).encode()).hexdigest()
        self.assertIn(f"class-set: {fingerprint}", css.splitlines()[0],
                      "Panel classes changed: rebuild the CSS with `node scripts/build_map_css.mjs`")

    def test_page_scripts_are_built_from_their_parts(self):
        # map_app.js / mop_app.js are joined from panel_src/; an edit to only one side is caught here.
        result = subprocess.run([sys.executable, str(REPO / "scripts" / "build_panel_js.py"), "--check"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("map_app", "mop_app"):
            parts = sorted((REPO / "panel_src" / name).glob("*.js"))
            self.assertGreaterEqual(len(parts), 10, name)
            self.assertTrue(all(len(p.read_text().splitlines()) < 600 for p in parts), name)

    def test_map_parts_refuse_direct_requests(self):
        parts = ["map-items/map_script.php", "map-items/mop_script.php", "map-items/mop_style.php"]
        parts += [f"map-items/{d}/{f.name}" for d in ("map_tabs", "map_actions", "mop_panels", "mop_actions")
                  for f in sorted((REPO / "www" / "map-items" / d).glob("*.php"))]
        self.assertGreaterEqual(len(parts), 37)
        for part in parts:
            text = (REPO / "www" / part).read_text()
            const = "GB_MOP" if "/mop_" in part else "GB_MAP"
            self.assertTrue(text.startswith(f"<?php if (!defined('{const}')) {{ http_response_code(404); exit; }}")
                            or text.startswith(f"<?php\nif (!defined('{const}')) {{ http_response_code(404); exit; }}"), part)
            out = self.render(part)
            self.assertEqual(out.strip(), "", f"{part} produced output when requested directly")
        main = (REPO / "www" / "map.php").read_text()
        self.assertLess(main.index("define('GB_MAP', true);"), main.index("require __DIR__ . '/map-items/map_actions/"))
        for tab in ("status", "sos", "chat", "actions", "welfare", "stock", "broadcasts", "users", "radio", "settings", "help"):
            self.assertIn(f"<?php require __DIR__ . '/map-items/map_tabs/{tab}.php'; ?>", main)
        mop = (REPO / "www" / "mop.php").read_text()
        self.assertLess(mop.index("define('GB_MOP', true);"), mop.index("require __DIR__ . '/map-items/mop_actions/"))

    def test_mop_form_action_redirects_and_reopens_its_panel(self):
        token = self._csrf()
        out = self.render("mop.php", post=f"action=run_weather_fetcher&csrf_token={token}&return_panel=modal-actions", follow=False)
        self.assertEqual(self.last_status, 303)  # refresh can never repeat the action
        self.assertEqual(out.strip(), "")
        html = self.render("mop.php")
        actions = html[html.index('id="modal-actions"'):html.index('id="modal-broadcasts"')]
        self.assertIn('<div class="alert success">', actions)
        self.assertEqual(self.page_cfg(html)["reopenPanel"], "modal-actions")
        self.assertNotIn('id="mop-flash"', html)  # the result is in the panel
        again = self.render("mop.php")
        self.assertNotIn('<div class="alert success">', again)  # shown once
        self.assertEqual(self.page_cfg(again)["reopenPanel"], "")

        # from outside a panel (e.g. STAND DOWN on an SOS card), or a made-up panel: notice at the top
        out = self.render("mop.php", post="action=run_weather_fetcher&csrf_token=wrong&return_panel=javascript:alert(1)")
        self.assertIn('id="mop-flash" role="status" class="mop-flash mop-flash-error"', out)
        self.assertIn("Invalid security token", out)
        self.assertEqual(self.page_cfg(out)["reopenPanel"], "")
        self.assertIn("gbEnsureReturnPanel(formToSubmit);", (REPO / "www" / "map-items" / "mop_app.js").read_text())  # confirmed forms carry the panel too
        self.assert_scripts_parse(out)

    def test_mop_explains_planned_gateway_downtime(self):
        data = self.base / "data"
        files = {n: data / n for n in ("radio_update_state.json", "radio_update_request.json",
                                       "dispatcher_restart_request.json", "dispatcher_restart_state.json")}
        for f in files.values():
            self.addCleanup(lambda f=f: f.unlink() if f.exists() else None)
        status_file = data / "dispatcher_status.json"
        original = status_file.read_text()
        self.addCleanup(lambda: status_file.write_text(original))

        def maintenance():
            (data / "api_dashboard_cache.json").unlink(missing_ok=True)  # the API caches its answer for 2 s
            out = self.render("map-items/api_get_dashboard.php")
            return json.loads(out[out.index("{"):])["system_health"]["gateway_maintenance"]

        self.assertIsNone(maintenance())
        now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        files["radio_update_state.json"].write_text(json.dumps({"stage": "writing", "percent": 45, "updated_at": now, "requested_by": "admin"}))
        m = maintenance()
        self.assertEqual(m["kind"], "firmware")
        self.assertEqual(m["text"], "Radio firmware update in progress (writing the new firmware, 45%)")
        self.assertEqual(m["by"], "admin")
        files["radio_update_state.json"].write_text(json.dumps({"stage": "done", "result": "updated", "updated_at": now}))
        self.assertIsNone(maintenance())  # finished

        files["dispatcher_restart_request.json"].write_text(json.dumps({"requested_by": "admin"}))
        self.assertEqual(maintenance()["kind"], "restart")
        files["dispatcher_restart_request.json"].unlink()
        status = json.loads(original)
        status["runtime"] = {"process_start_ts": int(time.time()) - 60}
        status_file.write_text(json.dumps(status))
        files["dispatcher_restart_state.json"].write_text(json.dumps({"result": "restarting", "restarted_at": time.time() - 10, "requested_by": "admin"}))
        self.assertEqual(maintenance()["kind"], "restart")  # not back yet
        status["runtime"] = {"process_start_ts": int(time.time())}
        status_file.write_text(json.dumps(status))
        self.assertIsNone(maintenance())  # back

        mop = self.page("mop.php")
        js = mop[mop.index("function gbCheckStale()"):]
        self.assertLess(js.index("gateway_maintenance"), js.index("dispatcher_active === false"))  # explained first
        self.assertIn("This is planned; no need to report it.", js)
        self.assertIn("staleBanner.classList.toggle('gb-banner-amber', planned);", js)
        self.assert_scripts_parse(mop)

    def test_sign_in_lockout_shared_by_map_and_mop(self):
        import sqlite3
        db = self.base / "data" / "guardianbridge.db"
        def clear():
            with sqlite3.connect(db) as conn:
                try:
                    conn.execute("DELETE FROM login_failures")
                except sqlite3.OperationalError:
                    pass  # db.php creates the table on first use
        clear()
        self.addCleanup(clear)
        bad = "action=login&operator_user=nobody&password=x"
        for _ in range(5):
            out = self.render("loggedout_mop.php", post=bad, follow=False)
            self.assertIn("Selected operator is not available.", out)
        out = self.render("loggedout_mop.php", post=bad, follow=False)
        self.assertIn("Too many failed attempts. Try again in 5 minute(s).", out)
        # the whole address is locked for MOP, even for another operator name
        out = self.render("loggedout_mop.php", post="action=login&operator_user=other&password=x", follow=False)
        self.assertIn("Too many failed attempts", out)
        with sqlite3.connect(db) as conn:
            panels = {r[0]: r[1] for r in conn.execute("SELECT panel, COUNT(*) FROM login_failures GROUP BY panel")}
        self.assertEqual(panels, {"mop": 10})  # 5 for the name, 5 for the address; locked attempts not counted
        # MAP counts separately
        out = self.render("loggedout_map.php", post="action=login&username=admin&password=wrong", follow=False)
        self.assertNotIn("Too many failed attempts", out)
        guard = (REPO / "www" / "gb_login_guard.php").read_text()
        for page in ("map.php", "mop.php"):
            text = (REPO / "www" / page).read_text()
            self.assertIn("require_once __DIR__ . '/gb_login_guard.php';", text)
            self.assertNotRegex(text, r"function m[ao]p_(safe_|get_client_ip)")  # one shared copy
        self.assertIn('error_log("GuardianBridge Warning [{$panel} login {$what}]: "', guard)

    def test_readiness_shows_restore_drill(self):
        f = self.base / "data" / "restore_drill.json"
        self.addCleanup(lambda: f.unlink() if f.exists() else None)
        row = lambda: (lambda h: h[h.index('id="readiness-restore-drill"'):h.index("</p>", h.index('id="readiness-restore-drill"'))])(self.render("map.php"))
        self.assertIn("not run yet (runs daily at 04:15)", row())
        now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        f.write_text(json.dumps({"at": now, "ok": True, "problems": [], "warnings": []}))
        self.assertIn("status-ok", row())
        self.assertIn('<span class="ml-1">OK</span>', row())
        f.write_text(json.dumps({"at": now, "ok": True, "problems": [], "warnings": ["backup drive: made before the last upgrade, so it lacks: stock_items"]}))
        self.assertIn("status-warn", row())
        self.assertIn("made before the last upgrade", row())
        f.write_text(json.dumps({"at": now, "ok": False, "problems": ["AutoBackUp: integrity_check: <bad>"], "warnings": []}))
        r = row()
        self.assertIn("status-fail", r)
        self.assertIn("FAILED", r)
        self.assertIn("integrity_check: &lt;bad&gt;", r)
        f.write_text(json.dumps({"at": "2026-01-01T00:00:00+00:00", "ok": True, "problems": [], "warnings": []}))
        r = row()
        self.assertIn("status-fail", r)
        self.assertIn("check the daily job", r)

    def test_noaa_scan_now_writes_request(self):
        request = self.base / "data" / "noaa_scan_request"
        self.addCleanup(lambda: request.unlink() if request.exists() else None)
        token = self._csrf()
        html = self.render("map.php", post=f"action=noaa_scan&csrf_token={token}")
        self.assertIn("NOAA channel scan requested", html)
        self.assertTrue(request.exists())

    def _seed_stock(self):
        import sqlite3
        self._snapshot_db()
        db = self.base / "data" / "guardianbridge.db"
        now = int(time.time())
        ids = {}
        with sqlite3.connect(db) as conn:
            ins = ("INSERT INTO stock_items (owner_node_id, kind, description, offer_type, location_label, notes, status, "
                   "available_until, return_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
            ids["gen"] = conn.execute(ins, ("!a", "offer", "Generator <b>big</b>", "borrow", "North shelter", "bring fuel", "reserved", now + 3600, None, now, now)).lastrowid
            conn.execute("INSERT INTO stock_reservations (stock_item_id, reserver_node_id, status, reserved_at, expires_at) VALUES (?,?,?,?,?)",
                         (ids["gen"], "!b", "active", now - 3 * 3600, now + 600))
            ids["ladder"] = conn.execute(ins, ("!b", "offer", "Ladder", "borrow", "", "", "claimed", None, now - 3600, now, now)).lastrowid
            conn.execute("INSERT INTO stock_reservations (stock_item_id, reserver_node_id, status, reserved_at, expires_at, claimed_at) VALUES (?,?,?,?,?,?)",
                         (ids["ladder"], "!a", "claimed", now, now, now - 86400))
            ids["need"] = conn.execute(ins, ("!full", "need", "infant formula", "", "East", "", "open", now + 86400, None, now, now)).lastrowid
            conn.execute("INSERT INTO stock_events (stock_item_id, actor, action, details, created_at) VALUES (?,?,?,?,?)",
                         (ids["gen"], "!b", "reserved", "", now))
        return ids

    def test_stock_feed_for_map_and_mop(self):
        ids = self._seed_stock()
        data = self._json("map-items/api_get_stock.php")
        self.assertTrue(data["ready"])
        self.assertEqual(data["counts"]["reserved"], 1)
        self.assertEqual(data["counts"]["overdue"], 1)
        self.assertEqual(data["counts"]["needs"], 1)
        gen = [o for o in data["offers"] if o["id"] == ids["gen"]][0]
        self.assertEqual(gen["description"], "Generator <b>big</b>")  # raw text: the view escapes it
        self.assertEqual(gen["holder"], "Bob (!b)")
        self.assertTrue(gen["hold_ending"])  # 10 minutes left
        self.assertEqual(gen["notes"], "bring fuel")
        ladder = data["borrowed"][0]
        self.assertTrue(ladder["overdue"])
        self.assertEqual(ladder["holder"], "Ann <b>bold</b> (!a)")
        self.assertEqual(data["history"][0]["action"], "reserved")
        html = self.render("map.php")
        self.assertIn('id="gb-stock-view"', html)
        self.assertIn("/map-items/stock_view.js", html)
        mop = self.render("mop.php")
        self.assertIn('data-admin-tab="stock"', mop)
        self.assertIn('id="gb-stock-summary"', mop)
        self.assertIn("/map-items/stock_view.js", mop)

    def test_stock_feed_requires_login(self):
        text = (REPO / "www" / "map-items" / "api_get_stock.php").read_text()
        self.assertIn("if (!$is_map_admin && !$is_mop_operator) {", text)
        self.assertIn("403 Forbidden", text)
        action = (REPO / "www" / "map-items" / "api_stock_action.php").read_text()
        self.assertIn("if (!$is_map_admin && !$is_mop_operator) {", action)
        self.assertIn("hash_equals($_SESSION['csrf_token'], $token)", action)

    def test_stock_action_queues_job_and_checks_token(self):
        import sqlite3
        ids = self._seed_stock()
        db = self.base / "data" / "guardianbridge.db"
        bad = self._json_post("map-items/api_stock_action.php", f"csrf_token=wrong&op=release&item_id={ids['gen']}")
        self.assertFalse(bad["success"])
        token = self._csrf()
        ok = self._json_post("map-items/api_stock_action.php", f"csrf_token={token}&op=release&item_id={ids['gen']}&panel=mop")
        self.assertTrue(ok["success"], ok)
        with sqlite3.connect(db) as conn:
            payload = json.loads(conn.execute("SELECT payload_json FROM command_jobs ORDER BY id DESC LIMIT 1").fetchone()[0])
            audit = conn.execute("SELECT action, target FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual({k: payload[k] for k in ("command", "op", "item_id")}, {"command": "stock_admin", "op": "release", "item_id": ids["gen"]})
        self.assertEqual(audit, ("stock_admin", f"#{ids['gen']}"))
        token = self._csrf()
        invalid = self._json_post("map-items/api_stock_action.php", f"csrf_token={token}&op=drop_table&item_id=1")
        self.assertFalse(invalid["success"])

    def test_stock_action_reports_what_the_dispatcher_did(self):
        """The panel waits for the dispatcher's answer: a refused action is not reported as done."""
        import sqlite3
        import threading
        ids = self._seed_stock()
        db = self.base / "data" / "guardianbridge.db"
        stop = threading.Event()

        def dispatcher(answer):
            while not stop.is_set():
                with sqlite3.connect(db) as conn:
                    row = conn.execute("SELECT command_id FROM command_jobs WHERE status = 'queued' ORDER BY id DESC LIMIT 1").fetchone()
                    if row:
                        conn.execute("UPDATE command_jobs SET status = 'succeeded' WHERE command_id = ?", (row[0],))
                        conn.execute("INSERT OR REPLACE INTO command_receipts (command_id, source_file, status, details_json, processed_at) "
                                     "VALUES (?, 'test', 'processed', ?, 0)", (row[0], json.dumps(answer)))
                        return
                stop.wait(0.1)

        for answer, expect_ok, text in (({"ok": False, "result": "#%d is not reserved." % ids["gen"]}, False, "not reserved"),
                                        ({"ok": True, "result": "done"}, True, "reservation cancelled")):
            stop.clear()
            worker = threading.Thread(target=dispatcher, args=(answer,))
            worker.start()
            try:
                result = self._json_post("map-items/api_stock_action.php",
                                         f"csrf_token={self._csrf()}&op=release&item_id={ids['gen']}&panel=mop")
            finally:
                stop.set()
                worker.join()
            self.assertEqual(result["success"], expect_ok, result)
            self.assertIn(text, result["message"])
            self.assertNotIn("pending", result)

    def _json_post(self, script, post):
        out = self.render(script, post=post)
        return json.loads(out[out.index("{"):])

    def test_stock_turned_off_does_not_exist_in_the_panels(self):
        token = self._csrf()
        on_markers = {
            "map.php": ['data-tab="stock"', 'id="stock-content"', "stock_view.js", "Stock tab (community stock)"],
            "mop.php": ['data-admin-tab="stock"', 'id="gb-stock-summary"', 'id="modal-stock"', "stock_view.js"],
        }
        for value in ("False", '"False"', "no"):
            self._with_env(f"STOCK_ENABLED={value}\n")
            for script, markers in on_markers.items():
                html = self.render(script)
                for marker in markers:
                    self.assertNotIn(marker, html, f"{script} with STOCK_ENABLED={value}")
                self.assert_scripts_parse(html)
            self.assertNotIn("<td>stock</td>", self.render("map.php", "view=joinkit"))
            self.assertEqual(self.render("map-items/api_get_stock.php"), "")
            self.assertEqual(self.last_status, 404)
            self.assertEqual(self.render("map-items/api_stock_action.php", post=f"csrf_token={token}&op=remove&item_id=1"), "")
            self.assertEqual(self.last_status, 404)
            # the switch itself stays, so it can be turned on again; the details fold away
            html = self.render("map.php")
            box = html[html.index('id="setting_STOCK_ENABLED"'):]
            self.assertNotRegex(box[:box.index(">") + 1], r"\schecked\s*>")
            self.assertIn('id="stock-settings-details" style="display: none;"', html)
            # a link or redirect to #stock while it is off falls back to a tab that exists
            html = self.render("map.php")
            tabs = self.page_cfg(html)["tabs"]
            self.assertNotIn("stock", tabs)
            self.assertIn("status", tabs)
        for value in ("True", "", "yes"):
            self._with_env(f"STOCK_ENABLED={value}\n")
            for script, markers in on_markers.items():
                html = self.render(script)
                for marker in markers:
                    self.assertIn(marker, html, f"{script} with STOCK_ENABLED={value!r}")
            self.assertIn("<td>stock</td>", self.render("map.php", "view=joinkit"))
            self.assertTrue(self._json("map-items/api_get_stock.php")["ready"])
            html = self.render("map.php")
            box = html[html.index('id="setting_STOCK_ENABLED"'):]
            self.assertRegex(box[:box.index(">") + 1], r"\schecked\s*>")
        (self.base / ".env").unlink()  # no setting at all: on, the default
        self.assertIn('data-tab="stock"', self.render("map.php"))

    def test_stock_view_script_parses(self):
        if not NODE:
            self.skipTest("node is not installed")
        result = subprocess.run([NODE, "--check", str(REPO / "www" / "map-items" / "stock_view.js")], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        js = (REPO / "www" / "map-items" / "stock_view.js").read_text()
        self.assertNotIn("innerHTML", js)  # member text is only ever set as text

    def test_stock_settings_validated(self):
        env = self._with_env("STOCK_RESERVE_HOURS=4\n")
        token = self._csrf()
        html = self.render("map.php", post=f"action=update_settings&csrf_token={token}&settings[STOCK_RESERVE_HOURS]=0")
        self.assertIn("must be a whole number from 1 to 720", html)
        self.assertEqual(env.read_text(), "STOCK_RESERVE_HOURS=4\n")
        token = self._csrf()
        html = self.render("map.php", post=f"action=update_settings&csrf_token={token}&settings[STOCK_RESERVE_HOURS]=8")
        self.assertIn("Settings updated successfully", html)
        self.assertRegex(env.read_text(), r"STOCK_RESERVE_HOURS=\"?8")
        self.assertRegex(env.read_text(), r"STOCK_ENABLED=\"?False")  # unchecked box

    def test_settings_save_is_atomic_and_line_safe(self):
        env = self._with_env("STOCK_RESTRICTED_WORDS=\nEMAIL_PASS=secret\n")
        os.chmod(env, 0o640)
        token = self._csrf()
        html = self.render("map.php", post=f"action=update_settings&csrf_token={token}"
                           "&settings[STOCK_RESTRICTED_WORDS]=firearm%0AEMAIL_USER=evil%0D%0A")
        self.assertIn("Settings updated successfully", html)
        lines = env.read_text().splitlines()
        self.assertFalse(any(l.startswith("EMAIL_USER") for l in lines), lines)  # no injected line
        self.assertTrue(any(l.startswith("STOCK_RESTRICTED_WORDS=") and "firearm" in l for l in lines), lines)
        self.assertIn("EMAIL_PASS=secret", lines)  # untouched keys kept
        self.assertEqual(os.stat(env).st_mode & 0o777, 0o640)  # permissions kept
        self.assertEqual([p.name for p in self.base.glob(".*.tmp*")], [])  # no temp files left

    def test_atomic_write_failure_keeps_original(self):
        env = self._with_env("A=1\n")
        out = self._php_eval(f"""
            $f = {json.dumps(str(env))};
            echo gb_atomic_write($f . '.missing-dir/x', 'B=2', $d) ? 'ok' : 'fail:' . $d;
        """)
        self.assertTrue(out.startswith("fail:"), out)
        self.assertEqual(env.read_text(), "A=1\n")

    def test_session_cookie_is_hardened(self):
        session_php = self.www / "gb_session.php"
        code = (f"require {json.dumps(str(session_php))}; @gb_session_start(); $p = session_get_cookie_params();"
                "echo json_encode([$p['httponly'], $p['samesite'], ini_get('session.use_strict_mode')]);")
        out = subprocess.run([PHP, "-d", f"session.save_path={self.sessions}", "-r", code],
                             capture_output=True, text=True, timeout=30).stdout
        self.assertEqual(json.loads(out[out.index("["):]), [True, "Lax", "1"])

    def test_map_scripts_parse(self):
        self.assert_scripts_parse(self.render("map.php"))

    def test_page_script_files_parse_and_are_loaded_after_their_settings(self):
        for page, name, cfg in (("map.php", "map_app.js", "GB_MAP_CFG"), ("mop.php", "mop_app.js", "GB_MOP_CFG")):
            html = self.render(page)
            self.assertLess(html.index(f"window.{cfg} = "), html.index(f'src="/map-items/{name}?v='))
            self.assertNotIn("<?", (REPO / "www" / "map-items" / name).read_text())  # served as is, never run by PHP
            if NODE:
                result = subprocess.run([NODE, "--check", str(REPO / "www" / "map-items" / name)], capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertNotIn("csrfToken", self.page_cfg(self.render("mop.php")))  # MOP forms carry their own token

    # --- live cards (gb_live.js) ------------------------------------------------------------
    MAP_LIVE_TABS = ("status", "sos", "welfare", "users", "actions", "broadcasts")

    def _live(self, script, tab, if_none_match=""):
        self.extra_env = {"GB_TEST_IF_NONE_MATCH": if_none_match} if if_none_match else {}
        try:
            return self.render(script, "gb_live=" + tab)
        finally:
            self.extra_env = {}

    @staticmethod
    def _live_cards(html):
        """{key: inner HTML} of every data-gb-live wrapper (wrappers hold balanced divs)."""
        cards = {}
        for m in re.finditer(r'<div data-gb-live="([a-z-]+)" style="display: contents">', html):
            depth, pos = 1, m.end()
            for tag in re.finditer(r"<div\b|</div>", html[pos:]):
                depth += 1 if tag.group(0) == "<div" else -1
                if depth == 0:
                    cards[m.group(1)] = html[pos:pos + tag.start()]
                    break
        return cards

    def test_live_tabs_send_only_their_current_cards(self):
        full = self.render("map.php")
        page_keys = set(self._live_cards(full))
        self.assertGreaterEqual(page_keys, {"readiness", "queues", "sos-coverage", "profile-gaps", "welfare-check",
                                            "welfare-history", "email-queue", "dead-letters", "broadcasts-list"})
        seen = set()
        for tab in self.MAP_LIVE_TABS:
            out = self._live("map.php", tab)
            self.assertEqual(self.last_status, 0, tab)  # 200
            self.assertNotIn("<html", out)
            self.assertNotIn("<!DOCTYPE", out)
            self.assertIn(f'id="{tab}-content"', out)
            cards = self._live_cards(out)
            self.assertTrue(cards, tab)
            seen |= set(cards)
        self.assertEqual(seen, page_keys, "every live card on the page can be refreshed")

    def test_live_tab_unchanged_is_a_304_and_changes_show(self):
        out = self._live("map.php", "actions")
        etag = '"' + hashlib.sha1(out.encode()).hexdigest() + '"'
        self.assertEqual(self._live("map.php", "actions", etag), "")
        self.assertEqual(self.last_status, 304)
        row = json.dumps({"recipient": "ops@example.org", "subject": "Live update check", "body": "x", "sender": "test"})
        self._php_eval("gb_db()->prepare('INSERT INTO outgoing_emails (data_json, created_at) VALUES (?, ?)')"
                       f"->execute([{json.dumps(row)}, time()]);")
        try:
            changed = self._live("map.php", "actions", etag)
            self.assertEqual(self.last_status, 0)
            self.assertIn("Live update check", self._live_cards(changed)["email-queue"])
        finally:
            self._php_eval("gb_db()->exec(\"DELETE FROM outgoing_emails WHERE data_json LIKE '%Live update check%'\");")

    def test_live_requests_are_refused_without_sign_in_or_for_other_tabs(self):
        for script in ("loggedout_map.php", "loggedout_mop.php"):
            out = self.render(script, "gb_live=status" if "map" in script else "gb_live=actions")
            self.assertEqual(self.last_status, 403, script)
            self.assertEqual(out.strip(), "Authentication required.")  # never the sign-in page
        for tab in ("chat", "settings", "nodes", "radio", "../db", "STATUS", ""):
            self.render("map.php", "gb_live=" + tab)
            self.assertEqual(self.last_status, 404, tab)
        self.render("mop.php", "gb_live=chat")
        self.assertEqual(self.last_status, 404)

    def test_live_request_leaves_the_result_message_for_the_page(self):
        request = self.base / "data" / "noaa_scan_request"
        self.addCleanup(lambda: request.unlink() if request.exists() else None)
        self.render("map.php", post=f"action=noaa_scan&csrf_token={self._csrf()}&return_tab=radio", follow=False)
        self._live("map.php", "status")
        self.assertIn("NOAA channel scan requested", self.render("map.php"))
        self.render("mop.php", post=f"action=run_weather_fetcher&csrf_token={self._csrf()}&return_panel=modal-actions", follow=False)
        self._live("mop.php", "actions")
        html = self.render("mop.php")
        self.assertIn('<div class="alert success">', html[html.index('id="modal-actions"'):html.index('id="modal-broadcasts"')])

    def test_noaa_status_updates_with_the_radio_tab(self):
        status = self.base / "data" / "same_receiver_status.json"
        before = status.read_text() if status.exists() else None
        self.addCleanup(lambda: status.write_text(before) if before is not None else status.unlink(missing_ok=True))
        status.write_text(json.dumps({"state": "listening", "frequency_mhz": 162.525, "mode": "manual",
                                      "last_test": "Required Weekly Test", "last_test_at": "2026-12-16T17:00:00+00:00"}))
        part = self._radio_tab()["parts"]["noaa"]
        self.assertIn("listening on 162.525", part)
        self.assertIn("Last test message heard: Required Weekly Test", part)
        self.assertIn('form="noaa-scan-form"', part)  # the Scan now button still belongs to its form
        html = self.render("map.php")
        self.assertIn('<div data-radio-part="noaa">', html)
        page_part = html[html.index('<div data-radio-part="noaa">'):]
        self.assertIn("Last test message heard: Required Weekly Test", page_part[:4000])
        self.assertNotIn("data-gb-live", self.render("map.php")[html.index('id="radio-content"'):html.index('id="settings-content"')])

    def test_mop_actions_panel_is_live(self):
        out = self._live("mop.php", "actions")
        self.assertEqual(self.last_status, 0)
        self.assertEqual(set(self._live_cards(out)), set(self._live_cards(self.render("mop.php"))))
        self.assertEqual(set(self._live_cards(out)), {"email-queue", "email-quarantine", "failed-dms", "dead-letters", "audit"})

    def test_live_cards_keep_working_after_replacement(self):
        """A replaced card loses handlers bound to its old elements: everything a live card
        holds must work through inline attributes or a listener on the document."""
        from map_source import mop_source
        items = REPO / "www" / "map-items"
        # The template source, so cards' conditional parts (e.g. buttons shown only when a
        # queue has rows) are checked too.
        pages = [("\n".join(f.read_text() for f in sorted((items / "map_tabs").glob("*.php"))), map_source(REPO)),
                 ((items / "mop_panels" / "actions.php").read_text(), mop_source(REPO))]
        for templates, source in pages:
            cards = self._live_cards(re.sub(r"<\?.*?\?>", "", templates, flags=re.S))
            self.assertGreaterEqual(len(cards), 5)
            for key, inner in cards.items():
                self.assertNotIn("<script", inner, key)
                for element_id in re.findall(r'\bid="([^"]+)"', inner):
                    if element_id.startswith("gb-readiness-details"):
                        continue  # looked up again on every dashboard update, never bound
                    self.assertNotRegex(source, r"getElementById\(\s*['\"]" + re.escape(element_id) + r"['\"]\s*\)",
                                        f"{key}: #{element_id} is bound once at page load")
                for cls in re.findall(r'class="([^"]+)"', inner):
                    for name in cls.split():
                        if name.startswith(("open-", "collapse-")) or name.endswith(("-btn", "-toggle")):
                            self.assertNotRegex(source, r"querySelectorAll\(\s*['\"]\." + re.escape(name) + r"['\"]\s*\)\.forEach",
                                                f"{key}: .{name} is bound once at page load")
        for source in (map_source(REPO), mop_source(REPO)):
            self.assertNotIn("querySelectorAll('form[method=\"POST\"]').forEach", source)


if __name__ == "__main__":
    unittest.main()
