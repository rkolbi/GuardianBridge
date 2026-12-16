#!/usr/bin/env python3
"""
GuardianBridge NOAA Weather Radio receiver.

Decodes NOAA Weather Radio SAME (Specific Area Message Encoding) alert headers with an
RTL-SDR dongle, so weather warnings still reach the mesh when the internet is down.

Pipeline:  rtl_fm (FM demod, 22050 Hz)  ->  multimon-ng -a EAS  ->  this script
           (with NOAA_AUDIO_ENABLED or NOAA_SIGNAL_CHECK, a relay thread also offers the audio to
           noaa_audio.AudioTap, for the MAP/MOP "Weather radio" button, and to
           noaa_audio.SignalMonitor, which tells a station from static; it never holds up alert
           decoding. With both off, rtl_fm feeds multimon-ng directly.)
Output:    data/same_alerts.json            active alerts (read by the dispatcher)
           data/same_receiver_status.json   receiver health (read by the dispatcher/admin notices)

Runs as a long-lived service. If no dongle is attached it waits quietly and starts
automatically when one is plugged in. Settings (in .env):
  NOAA_SDR_ENABLED, NOAA_FREQUENCY_MHZ (blank = scan), SAME_FIPS_CODES (blank = accept all),
  NOAA_SDR_GAIN (blank = auto), NOAA_SDR_PPM
"""
import json
import logging
import os
import re
import select
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import noaa_audio
import nwr_stations
import settings

# NOAA Weather Radio channels (MHz).
NWR_FREQUENCIES = (162.400, 162.425, 162.450, 162.475, 162.500, 162.525, 162.550)
NWR_CHANNEL_NAMES = {162.550: "WX1", 162.400: "WX2", 162.475: "WX3", 162.425: "WX4", 162.450: "WX5", 162.500: "WX6", 162.525: "WX7"}
# A manual frequency may be fine-tuned up to this far from its channel (MHz), in 0.001 steps,
# e.g. to make up for a dongle that is slightly off frequency.
MAX_FINE_TUNE_MHZ = 0.010
CONFIG_CHECK_SECONDS = 10
# RTL-SDR USB IDs (Realtek RTL2832U/RTL2838 based dongles).
RTL_SDR_USB_IDS = {("0bda", "2838"), ("0bda", "2832")}
SAMPLE_RATE = 22050  # what multimon-ng's EAS demodulator expects
DUPLICATE_WINDOW_SECONDS = 15 * 60  # SAME headers are transmitted 3 times
ABSENT_POLL_SECONDS = 30
RESTART_BACKOFF_SECONDS = (5, 15, 30, 60, 120)
RESCAN_INTERVAL_SECONDS = 6 * 3600

# Every NWR-SAME event code (https://www.weather.gov/nwr/eventcodes) plus the national EAS codes
# (47 CFR 11.31). Codes the NWS adds later are still decoded and named by their last letter.
TEST_EVENTS = {"RWT", "RMT", "DMO", "NPT", "NIC", "NMN", "ADR", "NAT", "NST"}
WEEKLY_TEST_HEADLINE = "NOAA Weather Radio Weekly Test Received. This is only a NOAA test."
EVENT_NAMES = {
    "TOR": "Tornado Warning", "TOA": "Tornado Watch", "SVR": "Severe Thunderstorm Warning",
    "SVA": "Severe Thunderstorm Watch", "SVS": "Severe Weather Statement", "SPS": "Special Weather Statement",
    "FFW": "Flash Flood Warning", "FFA": "Flash Flood Watch", "FFS": "Flash Flood Statement",
    "FLW": "Flood Warning", "FLA": "Flood Watch", "FLS": "Flood Statement",
    "WSW": "Winter Storm Warning", "WSA": "Winter Storm Watch", "BZW": "Blizzard Warning",
    "HWW": "High Wind Warning", "HWA": "High Wind Watch", "EWW": "Extreme Wind Warning",
    "HUW": "Hurricane Warning", "HUA": "Hurricane Watch", "HLS": "Hurricane Statement",
    "TRW": "Tropical Storm Warning", "TRA": "Tropical Storm Watch",
    "SSW": "Storm Surge Warning", "SSA": "Storm Surge Watch", "SMW": "Special Marine Warning",
    "CFW": "Coastal Flood Warning", "CFA": "Coastal Flood Watch", "DSW": "Dust Storm Warning",
    "FRW": "Fire Warning", "FZW": "Freeze Warning", "AVW": "Avalanche Warning", "AVA": "Avalanche Watch",
    "EQW": "Earthquake Warning", "TSW": "Tsunami Warning", "TSA": "Tsunami Watch", "VOW": "Volcano Warning",
    "EAN": "Emergency Action Notification", "EAT": "Emergency Action Termination",
    "CEM": "Civil Emergency Message", "CDW": "Civil Danger Warning", "EVI": "Evacuation Immediate",
    "SPW": "Shelter in Place Warning", "LAE": "Local Area Emergency", "LEW": "Law Enforcement Warning",
    "HMW": "Hazardous Materials Warning", "NUW": "Nuclear Power Plant Warning",
    "RHW": "Radiological Hazard Warning", "TOE": "911 Telephone Outage Emergency",
    "BLU": "Blue Alert", "CAE": "Child Abduction Emergency", "SQW": "Snow Squall Warning",
    "EWA": "Extreme Wind Watch", "ISW": "Ice Storm Warning",
    # administrative
    "ADR": "Administrative Message", "DMO": "Practice/Demo Warning", "RMT": "Required Monthly Test",
    "RWT": "Required Weekly Test",
    # national
    "NPT": "National Periodic Test", "NIC": "National Information Center", "NMN": "Network Message Notification",
    "NAT": "National Audible Test", "NST": "National Silent Test",
}
ORIGINATORS = {"WXR": "National Weather Service", "CIV": "Civil authorities", "EAS": "Broadcast station or cable system",
               "PEP": "Primary Entry Point System", "EAN": "Emergency Action Notification Network"}
_KIND_BY_LAST_LETTER = {"W": "Warning", "A": "Watch", "E": "Emergency", "S": "Statement"}


def event_name(code):
    """Name of a SAME event code; unknown (newer) codes by the FCC naming rule (last letter)."""
    if code in EVENT_NAMES:
        return EVENT_NAMES[code]
    kind = _KIND_BY_LAST_LETTER.get(code[-1:])
    return f"Unknown {kind} ({code})" if kind else f"Emergency Alert ({code})"


_place_names = {"loaded_at": 0.0, "index": {}, "states": {}}


def place_names(max_age=3600):
    """SAME code -> place names from the NWR station list (reloaded hourly). Never raises."""
    if time.time() - _place_names["loaded_at"] > max_age:
        _place_names["loaded_at"] = time.time()
        try:
            doc = nwr_stations.load() or {}
            stations = doc.get("stations", [])
            _place_names.update(index=nwr_stations.same_index(stations), states=nwr_stations.state_by_fips(stations))
        except Exception as e:
            logging.error(f"Could not read the NWR station list: {e}")
    return _place_names["index"], _place_names["states"]


def describe_locations(codes, limit=3):
    """'Howell County, MO, Oregon County, MO and 2 more areas' for an alert's location codes."""
    index, states = place_names()
    names = []
    for code in codes:
        name = nwr_stations.describe_location(code, index, states)
        if name not in names:
            names.append(name)
    if len(names) <= limit:
        return " and ".join([", ".join(names[:-1]), names[-1]]) if len(names) > 1 else (names[0] if names else "")
    return ", ".join(names[:limit]) + f" and {len(names) - limit} more area{'s' if len(names) - limit > 1 else ''}"
SEVERE_EVENTS = {"TOR", "SVR", "FFW", "EWW", "HUW", "TSW", "EAN", "CEM", "CDW", "EVI", "SPW", "NUW", "RHW", "HMW", "SSW", "SQW"}

# ZCZC-ORG-EEE-PSSCCC(-PSSCCC...)+TTTT-JJJHHMM-LLLLLLLL-
SAME_PATTERN = re.compile(
    r"ZCZC-(?P<org>[A-Z]{3})-(?P<event>[A-Z]{3})-(?P<locations>\d{6}(?:-\d{6})*)\+(?P<purge>\d{4})-(?P<issued>\d{7})-(?P<sender>[^-]{1,8})-?"
)

logging.basicConfig(
    level=getattr(logging, str(getattr(settings, "LOG_LEVEL", "INFO")).upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] noaa: %(message)s",
)

_stop = False


# --- SAME decoding -------------------------------------------------------------------

def parse_same_header(line, now=None):
    """Parse a SAME header from a multimon-ng line. Returns a dict or None."""
    match = SAME_PATTERN.search(line or "")
    if not match:
        return None
    now = now or datetime.now(timezone.utc)
    issued = _parse_issue_time(match.group("issued"), now)
    purge = match.group("purge")
    duration = timedelta(hours=int(purge[:2]), minutes=int(purge[2:]))
    event = match.group("event")
    return {
        "raw": match.group(0),
        "originator": match.group("org"),
        "originator_name": ORIGINATORS.get(match.group("org"), match.group("org")),
        "event_code": event,
        "event": event_name(event),
        "locations": match.group("locations").split("-"),
        "issued": issued.isoformat(),
        "expires": (issued + duration).isoformat(),
        "sender": match.group("sender").strip(),
        "is_test": event in TEST_EVENTS,
    }


def _parse_issue_time(jjjhhmm, now):
    """SAME issue time is day-of-year + HHMM in UTC; pick the year that puts it nearest to now."""
    day, hour, minute = int(jjjhhmm[:3]), int(jjjhhmm[3:5]), int(jjjhhmm[5:7])
    candidates = []
    for year in (now.year - 1, now.year, now.year + 1):
        try:
            candidates.append(datetime(year, 1, 1, tzinfo=timezone.utc) + timedelta(days=day - 1, hours=hour, minutes=minute))
        except (ValueError, OverflowError):
            continue
    return min(candidates, key=lambda dt: abs((dt - now).total_seconds())) if candidates else now


def location_matches(locations, fips_codes):
    """True if any SAME location matches the configured codes (blank config = accept all).

    Codes are PSSCCC (https://www.weather.gov/nwr/sameenz): P = part of the county (0 = all or
    unspecified, 1-9 = northwest ... southeast), SS = state FIPS, CCC = county (000 = whole state);
    000000 = the whole country. A configured code with P = 0 takes alerts for any part of that
    county; one with P = 1-9 takes alerts for that part and for the whole county.
    """
    wanted = [str(c).strip() for c in (fips_codes or []) if str(c).strip()]
    if not wanted:
        return True
    wanted = [w.zfill(6) if len(w) <= 6 else w[-6:] for w in wanted]
    for loc in locations:
        loc = str(loc).zfill(6)
        if loc == "000000":
            return True
        part, state, county = loc[0], loc[1:3], loc[3:]
        for w in wanted:
            if w[1:3] != state:
                continue
            if county == "000":
                return True  # statewide alert for our state
            if w[3:] == county and (w[0] == "0" or part == "0" or part == w[0]):
                return True
    return False


def make_alert(header):
    """Convert a parsed header into the alert format the dispatcher uses."""
    try:
        expires_local = datetime.fromisoformat(header["expires"]).astimezone()
        until = expires_local.strftime("%-I:%M %p %b %-d")
    except (TypeError, ValueError):
        until = "further notice"
    area = describe_locations(header["locations"])
    return {
        "id": f"same:{header['event_code']}:{header['issued']}:{','.join(sorted(header['locations']))}",
        "event": header["event"],
        "event_code": header["event_code"],
        "headline": (WEEKLY_TEST_HEADLINE if header["event_code"] == "RWT" else
                     f"{header['event']}{' for ' + area if area else ''} until {until} (NOAA Weather Radio)"),
        "areas": area,
        "originator": header.get("originator_name", header.get("originator", "")),
        "severity": "Severe" if header["event_code"] in SEVERE_EVENTS else "Moderate",
        "expires": header["expires"],
        "issued": header["issued"],
        "locations": header["locations"],
        "sender": header["sender"],
        "source": "NOAA Weather Radio",
    }


# --- files --------------------------------------------------------------------------

def _write_json(path, data):
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def _read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


class AlertStore:
    """Keeps the active SAME alerts file current (adds new alerts, drops expired ones)."""

    def __init__(self, path):
        self.path = path
        self.alerts = [a for a in _read_json(path, []) if isinstance(a, dict)]
        self.prune()

    def prune(self, now=None):
        now = now or datetime.now(timezone.utc)
        before = len(self.alerts)
        self.alerts = [a for a in self.alerts if _not_expired(a, now)]
        if len(self.alerts) != before or not os.path.exists(self.path):
            self.save()

    def add(self, alert):
        if any(a.get("id") == alert["id"] for a in self.alerts):
            return False
        updated = self.alerts + [alert]
        _write_json(self.path, updated)
        self.alerts = updated
        return True

    def save(self):
        _write_json(self.path, self.alerts)


def _not_expired(alert, now):
    try:
        return datetime.fromisoformat(alert["expires"]) > now
    except (KeyError, TypeError, ValueError):
        return False


class Status:
    def __init__(self, path):
        self.path = path
        self.data = _read_json(path, {}) if os.path.exists(path) else {}

    data_written_at = 0.0

    def update(self, **fields):
        self.data_written_at = time.time()
        self.data.update(fields)
        self.data["updated_at"] = datetime.now(timezone.utc).isoformat()
        try:
            _write_json(self.path, self.data)
        except OSError as e:
            logging.error(f"Could not write receiver status: {e}")


# --- hardware -------------------------------------------------------------------------

def sdr_present(sysfs_root="/sys/bus/usb/devices"):
    try:
        entries = os.listdir(sysfs_root)
    except OSError:
        return False
    for name in entries:
        base = os.path.join(sysfs_root, name)
        try:
            with open(os.path.join(base, "idVendor")) as f:
                vendor = f.read().strip().lower()
            with open(os.path.join(base, "idProduct")) as f:
                product = f.read().strip().lower()
        except OSError:
            continue
        if (vendor, product) in RTL_SDR_USB_IDS:
            return True
    return False


def scan_channels(config=None, timeout=90):
    """Measure the 7 NOAA channels with rtl_power. Returns {frequency_mhz: power_db} (empty on failure)."""
    config = config or live_config()
    cmd = ["rtl_power", "-f", "162.3875M:162.5625M:12.5k", "-i", "5", "-1"]
    if config["gain"]:
        cmd += ["-g", config["gain"]]
    if config["ppm"]:
        cmd += ["-p", str(config["ppm"])]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        logging.error(f"Station scan failed: {e}")
        return {}
    return channel_powers(result.stdout)


def scan_for_station(timeout=90):
    """Measure the 7 NOAA channels with rtl_power and return the strongest frequency (MHz)."""
    return best_channel(scan_channels(timeout=timeout))


def channel_powers(rtl_power_csv):
    """Highest power (dB) seen on each NOAA channel in rtl_power CSV output."""
    power_by_freq = {}
    for row in (rtl_power_csv or "").splitlines():
        parts = [p.strip() for p in row.split(",")]
        if len(parts) < 7:
            continue
        try:
            low, step = float(parts[2]), float(parts[4])
            powers = [float(p) for p in parts[6:]]
        except ValueError:
            continue
        for i, power in enumerate(powers):
            freq_mhz = (low + step * (i + 0.5)) / 1e6
            power_by_freq[freq_mhz] = max(power, power_by_freq.get(freq_mhz, float("-inf")))
    powers = {}
    for channel in NWR_FREQUENCIES:
        nearby = [p for f, p in power_by_freq.items() if abs(f - channel) <= 0.007]
        if nearby:
            powers[channel] = max(nearby)
    return powers


def best_channel(powers):
    if not powers:
        return None
    best = max(powers, key=powers.get)
    logging.info(f"Strongest NOAA Weather Radio station: {best:.3f} MHz ({powers[best]:.1f} dB).")
    return best


def strongest_station(rtl_power_csv):
    """Pick the NOAA channel with the highest power from rtl_power CSV output."""
    return best_channel(channel_powers(rtl_power_csv))


def scan_report(powers):
    """Scan result for the status file (shown in MAP), strongest first."""
    return [
        {"frequency_mhz": f, "channel": NWR_CHANNEL_NAMES.get(f, ""), "power_db": round(p, 1)}
        for f, p in sorted(powers.items(), key=lambda kv: kv[1], reverse=True)
    ]


def parse_frequency(raw):
    """A frequency (MHz, 0.001 steps) on or fine-tuned near a NOAA Weather Radio channel, else None.

    '162.475' -> 162.475, '162.477' -> 162.477 (fine-tuned, three decimals). Shorthand with fewer
    decimals means the channel, as it always has: '162.47' -> 162.475, '162.55' -> 162.550.
    More than MAX_FINE_TUNE_MHZ from every channel -> None.
    """
    text = str(raw).strip()
    try:
        freq = round(float(text), 3)
    except (TypeError, ValueError, OverflowError):
        return None
    channel = nearest_channel(freq)
    if channel is None or abs(freq - channel) > MAX_FINE_TUNE_MHZ + 1e-9:
        return None
    decimals = len(text.partition(".")[2])
    if decimals < 3:
        return channel if abs(freq - channel) < 0.0051 else None
    return freq


def nearest_channel(freq):
    """The NOAA channel nearest to a frequency (MHz), or None for nonsense."""
    try:
        freq = float(freq)
    except (TypeError, ValueError):
        return None
    if not (162.3 < freq < 162.65):
        return None
    return min(NWR_FREQUENCIES, key=lambda c: abs(c - freq))


def channel_label(freq):
    """'162.475 MHz (WX3)', or '162.477 MHz (WX3 +0.002)' when fine-tuned."""
    channel = nearest_channel(freq)
    if channel is None:
        return f"{freq} MHz"
    offset = round(float(freq) - channel, 3)
    return f"{float(freq):.3f} MHz ({NWR_CHANNEL_NAMES[channel]}{f' {offset:+.3f}' if offset else ''})"


def live_config(env_path=None):
    """NOAA settings, re-read from .env each time so changes in MAP apply without a restart."""
    values = {}
    path = env_path or os.path.join(getattr(settings, "BASE_DIR", os.path.dirname(os.path.abspath(__file__))), ".env")
    try:
        from dotenv import dotenv_values

        values = {k: (v or "") for k, v in dotenv_values(path).items()}
    except Exception:
        values = {}

    def get(key, default):
        return str(values[key]).strip() if key in values else default

    enabled_raw = get("NOAA_SDR_ENABLED", "True" if settings.NOAA_SDR_ENABLED else "False")
    raw_freq = get("NOAA_FREQUENCY_MHZ", str(settings.NOAA_FREQUENCY_MHZ or ""))
    mode = get("NOAA_FREQUENCY_MODE", "").lower() or ("manual" if raw_freq else "auto")
    try:
        ppm = int(get("NOAA_SDR_PPM", str(settings.NOAA_SDR_PPM or 0)) or 0)
    except ValueError:
        ppm = 0
    return {
        "enabled": enabled_raw.lower() in ("true", "1", "t", "yes"),
        "mode": "manual" if mode == "manual" else "auto",
        "frequency": parse_frequency(raw_freq) if raw_freq else None,
        "raw_frequency": raw_freq,
        "gain": get("NOAA_SDR_GAIN", str(settings.NOAA_SDR_GAIN or "")),
        "ppm": ppm,
        "fips_codes": [c.strip() for c in get("SAME_FIPS_CODES", ",".join(settings.SAME_FIPS_CODES or [])).split(",") if c.strip()],
    }


def tuning_key(config):
    """What decides where the receiver listens: a change means retune."""
    return (config["enabled"], config["mode"], config["frequency"], config["gain"], config["ppm"])


def configured_frequency(config=None):
    """The manual frequency, or None when the receiver should scan (auto mode, or invalid manual value)."""
    config = config or live_config()
    if config["mode"] != "manual":
        return None
    if config["frequency"] is None:
        logging.error(f"Manual NOAA frequency {config['raw_frequency']!r} is not within {MAX_FINE_TUNE_MHZ} MHz of a NOAA Weather Radio channel; scanning instead.")
    return config["frequency"]


def scan_requested():
    """True once when MAP's "Scan now" was pressed (the request file is removed)."""
    path = getattr(settings, "NOAA_SCAN_REQUEST_FILE", "")
    if path and os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass
        return True
    return False


def build_pipeline(freq_mhz, config=None):
    config = config or live_config()
    rtl = ["rtl_fm", "-f", f"{freq_mhz}M", "-M", "fm", "-s", str(SAMPLE_RATE), "-E", "dc", "-F", "9"]
    if config["gain"]:
        rtl += ["-g", config["gain"]]
    if config["ppm"]:
        rtl += ["-p", str(config["ppm"])]
    rtl.append("-")
    decoder = ["multimon-ng", "-t", "raw", "-a", "EAS", "-q", "-"]
    return rtl, decoder


# --- main loop ------------------------------------------------------------------------

def frequency_was_manual(receiver):
    """After switching from manual back to auto, scan instead of staying on the manual station."""
    return receiver.status.data.get("mode") == "manual"


class Receiver:
    def __init__(self):
        self.store = AlertStore(settings.SAME_ALERTS_FILE)
        self.status = Status(settings.SAME_RECEIVER_STATUS_FILE)
        self.recent = {}  # raw header -> time seen (duplicate suppression)
        # SAME location codes to accept; kept current from .env by the settings checks below
        self.fips_codes = list(settings.SAME_FIPS_CODES or [])
        self.audio = None  # noaa_audio.AudioTap while live listening is available
        # Is a station heard at all, or only static (antenna down)? None = not checked.
        self.signal = noaa_audio.SignalMonitor() if getattr(settings, "NOAA_SIGNAL_CHECK", True) else None

    def handle_line(self, line, now=None):
        header = parse_same_header(line, now)
        if not header:
            return None
        ts = time.time()
        self.recent = {k: v for k, v in self.recent.items() if ts - v < DUPLICATE_WINDOW_SECONDS}
        if header["raw"] in self.recent:
            return None
        self.status.update(last_message_at=datetime.now(timezone.utc).isoformat(), last_message=header["raw"])
        if header["is_test"]:
            logging.info(f"Heard {header['event']} ({header['event_code']}) from {header['sender']}.")
            self.status.update(last_test_at=datetime.now(timezone.utc).isoformat(), last_test=header["event"])
            if header["event_code"] != "RWT":
                self.recent[header["raw"]] = ts
                return None
        if not location_matches(header["locations"], self.fips_codes):
            logging.info(f"Ignoring {header['event']} for other areas: {describe_locations(header['locations'])}")
            return None
        alert = make_alert(header)
        if self.store.add(alert):
            logging.warning(f"NOAA alert received: {alert['headline']}")
        # Only suppress repeated transmissions after a successful durable write.
        self.recent[header["raw"]] = ts
        return alert

    def scan(self, config):
        """Measure every channel, record the result for MAP, and return the strongest (or None)."""
        self.status.update(state="scanning")
        powers = scan_channels(config)
        self.status.update(scan=scan_report(powers), scanned_at=datetime.now(timezone.utc).isoformat())
        return best_channel(powers)

    def start_audio(self):
        """Live audio for MAP/MOP listeners. Optional: alerts work the same without it."""
        if not getattr(settings, "NOAA_AUDIO_ENABLED", True):
            return
        tap = noaa_audio.AudioTap(getattr(settings, "NOAA_AUDIO_SOCKET", os.path.join(settings.DATA_DIR, "noaa_audio.sock")))
        if tap.start():
            self.audio = tap
            logging.info("Weather radio audio available to MAP/MOP listeners.")

    def run(self):
        self.start_audio()
        backoff_index = 0
        reported_absent = False
        frequency, scanned_at = None, 0.0
        while not _stop:
            self.store.prune()
            config = live_config()
            self.fips_codes = config.get("fips_codes", self.fips_codes)
            if not config["enabled"]:
                self.status.update(state="disabled", frequency_mhz=None, mode=config["mode"])
                time.sleep(ABSENT_POLL_SECONDS)
                continue
            if not sdr_present():
                if not reported_absent:
                    logging.info("No RTL-SDR attached; waiting for one to be plugged in.")
                    reported_absent = True
                self.status.update(state="absent", frequency_mhz=None, mode=config["mode"])
                time.sleep(ABSENT_POLL_SECONDS)
                continue
            reported_absent = False

            fixed = configured_frequency(config)
            want_scan = scan_requested()
            manual_error = None
            if config["mode"] == "manual" and fixed is None:
                manual_error = f"Manual frequency {config['raw_frequency'] or '(blank)'} is not within {MAX_FINE_TUNE_MHZ:.3f} MHz of a NOAA channel; scanning instead"
            if fixed:
                if want_scan:
                    self.scan(config)  # report only: manual mode keeps the chosen station
                frequency = fixed
            elif want_scan or frequency is None or frequency_was_manual(self) or time.time() - scanned_at > RESCAN_INTERVAL_SECONDS:
                frequency = self.scan(config) or (None if frequency_was_manual(self) else frequency)
                scanned_at = time.time()
                if frequency is None:
                    self.status.update(state="error", error="No NOAA Weather Radio station found")
                    time.sleep(RESTART_BACKOFF_SECONDS[-1])
                    continue
            self.status.update(mode="manual" if fixed else "auto", manual_error=manual_error)

            started = time.time()
            outcome = self.listen(frequency, until=None if fixed else scanned_at + RESCAN_INTERVAL_SECONDS, config=config)
            if _stop:
                break
            if outcome == "retune":
                backoff_index = 0
                continue  # settings changed or a scan was requested: no delay
            if time.time() - started > 300:
                backoff_index = 0
            delay = RESTART_BACKOFF_SECONDS[min(backoff_index, len(RESTART_BACKOFF_SECONDS) - 1)]
            backoff_index += 1
            time.sleep(delay)
        self.status.update(state="stopped")
        if self.audio is not None:
            self.audio.stop()

    def check_signal(self, frequency):
        """Judge the latest audio sample; record and log a change (never disturbs decoding)."""
        if self.signal is None:
            return
        try:
            changed = self.signal.poll()
        except Exception as e:
            logging.error(f"Signal check failed: {e}")
            return
        if changed is None:
            if self.signal.variation is not None:   # written with the next heartbeat
                self.status.data["signal_variation"] = round(self.signal.variation, 3)
            return
        self.status.update(signal=changed, signal_variation=round(self.signal.variation or 0.0, 3),
                           signal_since=datetime.now(timezone.utc).isoformat())
        if changed == "none":
            logging.warning(f"No station heard on {channel_label(frequency)}: only static for "
                            f"{noaa_audio.SIGNAL_NONE_AFTER // 60} minutes. Check the antenna and cable.")
        else:
            logging.info(f"Station heard on {channel_label(frequency)}.")

    @staticmethod
    def _stop_pipeline(*processes):
        for proc in processes:
            if proc is None:
                continue
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            except OSError:
                logging.exception("Could not stop receiver child")
            finally:
                for stream in (proc.stdin, proc.stdout):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            logging.exception("Could not close receiver pipe")

    def listen(self, frequency, until=None, config=None):
        """Decode one station until stopped. Returns "retune" when settings changed, a scan was
        requested or a periodic rescan is due; otherwise None (the pipeline stopped)."""
        config = config or live_config()
        key = tuning_key(config)
        next_config_check = time.time() + CONFIG_CHECK_SECONDS
        rtl_cmd, decoder_cmd = build_pipeline(frequency, config)
        logging.info(f"Listening on {channel_label(frequency)}.")
        self.status.update(state="listening", frequency_mhz=frequency, listening_since=datetime.now(timezone.utc).isoformat(), error=None)
        rtl = decoder = None
        try:
            rtl = subprocess.Popen(rtl_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if self.signal is not None:
                self.signal.reset()
            self.status.update(signal="checking" if self.signal is not None else None, signal_variation=None,
                               signal_since=datetime.now(timezone.utc).isoformat())
            if self.audio is None and self.signal is None:
                # Direct pipe, as before live audio existed.
                decoder = subprocess.Popen(decoder_cmd, stdin=rtl.stdout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                rtl.stdout.close()
            else:
                decoder = subprocess.Popen(decoder_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                threading.Thread(target=noaa_audio.relay, args=(rtl.stdout, decoder.stdin, self.audio),
                                 kwargs={"monitor": self.signal}, name="noaa-relay", daemon=True).start()
        except (OSError, RuntimeError) as e:
            self._stop_pipeline(decoder, rtl)
            logging.error(f"Could not start receiver pipeline: {e}")
            self.status.update(state="error", error=str(e))
            return
        rescan_due = False
        try:
            fd = decoder.stdout.fileno()
            buffer = b""
            while not _stop:
                if until and time.time() > until:
                    rescan_due = True
                    break
                if time.time() >= next_config_check:
                    next_config_check = time.time() + CONFIG_CHECK_SECONDS
                    path = getattr(settings, "NOAA_SCAN_REQUEST_FILE", "")
                    fresh = live_config()
                    self.fips_codes = fresh.get("fips_codes", self.fips_codes)  # area changes apply without retuning
                    new_key = tuning_key(fresh)
                    if new_key != key or (path and os.path.exists(path)):
                        logging.info("NOAA receiver settings changed or scan requested; retuning.")
                        rescan_due = True
                        break
                # Wait with a timeout so shutdown and rescans are never blocked by a quiet decoder.
                ready, _, _ = select.select([fd], [], [], 5)
                self.check_signal(frequency)
                if time.time() - self.status.data_written_at > 60:
                    self.status.update()  # heartbeat: shows the receiver is alive
                if not ready:
                    if rtl.poll() is not None or decoder.poll() is not None:
                        break
                    continue
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                buffer += chunk
                while b"\n" in buffer:
                    raw_line, buffer = buffer.split(b"\n", 1)
                    try:
                        self.handle_line(raw_line.decode("utf-8", "replace"))
                    except Exception as e:
                        logging.error(f"Error handling decoder output: {e}", exc_info=True)
        finally:
            self._stop_pipeline(decoder, rtl)
        if not _stop and not rescan_due:
            logging.warning("Receiver pipeline stopped (dongle unplugged or error); restarting.")
            self.status.update(state="error", error="receiver pipeline stopped")
            return None
        return "retune" if rescan_due else None


def _handle_signal(signum, frame):
    global _stop
    _stop = True


def main():
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    if len(sys.argv) > 1 and sys.argv[1] == "--parse":
        # Debug helper: decode SAME lines from stdin, e.g. multimon-ng output.
        for line in sys.stdin:
            header = parse_same_header(line)
            if header:
                print(json.dumps(make_alert(header) if not header["is_test"] else header, indent=2))
        return
    Receiver().run()


if __name__ == "__main__":
    main()
