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
from same_codes import location_matches  # noqa: F401 (shared with fema_alerts.py)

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
AUDIO_STALL_SECONDS = 30   # no audio reaching the decoder this long: restart the pipeline
AUDIO_STALLS_KEPT = 10     # recent stall times kept in the status file (the dispatcher warns admins)
AUDIO_REPORT_SECONDS = 3600   # the audio summary line (level, clipping, headers) in the log
AUDIO_CLIPPING_WARN = 1.0     # percent of samples clipped over an hour: warn (header tones distort)


class AudioHealth:
    """An hour of audio figures: level and clipping from the signal monitor's samples (one a minute),
    and how many header copies, decoded headers and damaged headers were heard."""

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self.reset()

    def reset(self):
        self.started = self._clock()
        self.levels, self.clipping = [], []
        self.copies = self.headers = self.damaged = 0

    def add_level(self, dbfs, clipped):
        if dbfs is not None:
            self.levels.append(dbfs)
            self.clipping.append(clipped or 0.0)

    def due(self):
        return self._clock() - self.started >= AUDIO_REPORT_SECONDS

    def summary(self):
        s = {"copies": self.copies, "headers": self.headers, "damaged": self.damaged, "samples": len(self.levels)}
        if self.levels:
            s.update(level_dbfs=round(sum(self.levels) / len(self.levels), 1), level_min=min(self.levels),
                     level_max=max(self.levels), clipped_percent=round(sum(self.clipping) / len(self.clipping), 3),
                     clipped_max=max(self.clipping))
        return s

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
    """'Kings County, NY, Queens County, NY and 2 more areas' for an alert's location codes."""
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


# --- damaged headers ---------------------------------------------------------------
# A header is sent 3 times, about a second apart. multimon-ng reports it ("EAS: ...") only when
# two copies match exactly, so one flipped bit in two copies, or a copy cut off by static, lost
# the alert without a trace (tested 2026-12-19 with synthesized headers). With -v 1 it also prints
# every copy it heard ("EAS (part): ..."); a set with no matching pair is worked out here.
PART_PREFIX = "EAS (part):"
HEADER_SET_GAP_SECONDS = 6      # copies come ~1 s apart; this long without one ends the set
SINGLE_COPY_MAX_AGE_HOURS = 6   # a lone copy's issue time must be this close to now
# A whole header, as sent: the sender (callsign) field is always 8 characters, padded with spaces
# when shorter ("WXL57   "); nothing else may contain a space.
_SAME_SHAPE = re.compile(r"^ZCZC-[A-Z]{3}-[A-Z]{3}-\d{6}(?:-\d{6})*\+\d{4}-\d{7}-[A-Z0-9/ ]{8}-$")
_STATE_FIPS = {f"{n:02d}" for n in list(range(1, 57)) + list(range(60, 79))}


def vote_header(copies):
    """Character-by-character vote across the copies (what EAS decoders are meant to do): each
    character needs at least 2 copies agreeing and no tie. None when any character has none."""
    usable = [c for c in copies if c.startswith("ZCZC")]
    if len(usable) < 2:
        return None
    out = []
    for i in range(max(len(c) for c in usable)):
        counts = {}
        for c in usable:
            if i < len(c):
                counts[c[i]] = counts.get(c[i], 0) + 1
        ranked = sorted(counts.values(), reverse=True)
        if not ranked or ranked[0] < 2 or (len(ranked) > 1 and ranked[1] == ranked[0]):
            return None
        out.append(max(counts, key=counts.get))
    return "".join(out)


def header_is_sane(header, now=None):
    """Strict checks for a header not confirmed by a matching copy: every field must be one a real
    header can have, so a damaged copy is not taken for something else."""
    now = now or datetime.now(timezone.utc)
    raw = header.get("raw", "")
    if not _SAME_SHAPE.match(raw) or not header.get("sender"):
        return False   # cut off (a short sender field) or a character no header has
    if header.get("originator") not in ORIGINATORS or header.get("event_code") not in EVENT_NAMES:
        return False
    for loc in header.get("locations", []):
        if not (len(loc) == 6 and loc.isdigit() and (loc == "000000" or loc[1:3] in _STATE_FIPS)):
            return False
    purge = raw.split("+", 1)[1][:4] if "+" in raw else ""
    if not (purge.isdigit() and purge[2:] in ("00", "15", "30", "45") and purge != "0000"):
        return False
    try:
        issued = datetime.fromisoformat(header["issued"])
    except (KeyError, TypeError, ValueError):
        return False
    return abs((issued - now).total_seconds()) <= SINGLE_COPY_MAX_AGE_HOURS * 3600


def recover_header(copies, fips_codes=None, now=None):
    """(header, how) from copies that did not match, or (None, None). The vote first; failing
    that, a single complete copy that passes header_is_sane (one for our area first)."""
    now = now or datetime.now(timezone.utc)
    voted = vote_header(copies)
    header = parse_same_header(voted, now) if voted else None
    if header and header_is_sane(header, now):
        return header, "comparing the copies character by character"
    candidates = [h for h in (parse_same_header(c, now) for c in dict.fromkeys(copies)) if h and header_is_sane(h, now)]
    candidates.sort(key=lambda h: not location_matches(h["locations"], fips_codes))
    if candidates:
        return candidates[0], "one complete copy"
    return None, None


# --- files --------------------------------------------------------------------------

def _write_json(path, data):
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)   # a failed write leaves no half-written file behind
        except OSError:
            pass
        raise


def _read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


class AlertStore:
    """Keeps the active SAME alerts file current (adds new alerts, drops expired ones).

    A heard alert is never dropped because the file could not be written (disk full, a read-only
    remount, permissions): it is kept in memory and the write is tried again every few seconds
    (flush(), from the listening loop) until it succeeds."""

    RETRY_SECONDS = 5

    def __init__(self, path):
        self.path = path
        self.alerts = [a for a in _read_json(path, []) if isinstance(a, dict)]
        self.unsaved = False
        self._next_try = 0.0
        self.prune()

    def prune(self, now=None):
        now = now or datetime.now(timezone.utc)
        before = len(self.alerts)
        self.alerts = [a for a in self.alerts if _not_expired(a, now)]
        if len(self.alerts) != before or not os.path.exists(self.path) or self.unsaved:
            self.save()

    def add(self, alert):
        if any(a.get("id") == alert["id"] for a in self.alerts):
            return False
        self.alerts = self.alerts + [alert]
        self.save()
        return True

    def save(self):
        try:
            _write_json(self.path, self.alerts)
        except (OSError, TypeError, ValueError) as e:
            if not self.unsaved:
                logging.error(f"Could not write the NOAA alerts file ({e}); keeping the alert(s) and "
                              f"trying again every {self.RETRY_SECONDS} s.")
            self.unsaved = True
            self._next_try = time.monotonic() + self.RETRY_SECONDS
            return False
        if self.unsaved:
            logging.warning("NOAA alerts file written after earlier failures; the alert(s) go out now.")
        self.unsaved = False
        return True

    def flush(self):
        """Try again to write alerts a failed write left only in memory."""
        if self.unsaved and time.monotonic() >= self._next_try:
            self.save()


EXPIRED_ON_ARRIVAL_KEEP_MINUTES = 30


def _keep_if_expired_on_arrival(alert, now=None):
    """An alert heard just now can only look expired when a clock is wrong (this computer's, e.g.
    after a power cut with no internet to set it, or the station's). It was really broadcast now,
    so it must still go out: keep it active for a while from now, and say why in the log."""
    now = now or datetime.now(timezone.utc)
    if _not_expired(alert, now):
        return False
    logging.warning(f"NOAA alert heard now but its own end time has passed ({alert.get('expires')}): "
                    "this computer's clock or the station's may be wrong. Sending it anyway; "
                    "check the clock (timedatectl).")
    alert["expires_as_sent"] = alert.get("expires")
    alert["expires"] = (now + timedelta(minutes=EXPIRED_ON_ARRIVAL_KEEP_MINUTES)).isoformat()
    return True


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
    # -v 1: also print every copy of a header ("EAS (part): ..."), for Receiver.finish_header_set.
    decoder = ["multimon-ng", "-t", "raw", "-a", "EAS", "-q", "-v", "1", "-"]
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
        self.copies = []          # copies of the header being sent now ("EAS (part)" lines)
        self.copies_started = self.copies_at = 0.0
        self.confirmed_at = 0.0   # when multimon-ng last reported a matching pair
        self.audio_health = AudioHealth()
        self._levels_seen = 0

    def handle_line(self, line, now=None, recovered=False):
        line = line or ""
        if PART_PREFIX in line:
            copy = line.split(PART_PREFIX, 1)[1].strip()
            if copy.startswith("ZCZC"):
                ts = time.time()
                if not self.copies:
                    self.copies_started = ts
                self.copies.append(copy[:300])
                if getattr(self, "audio_health", None) is not None:
                    self.audio_health.copies += 1
                self.copies_at = ts
            return None
        header = parse_same_header(line, now)
        if not header:
            return None
        self.confirmed_at = time.time()
        if getattr(self, "audio_health", None) is not None and not recovered:
            self.audio_health.headers += 1   # decoded by multimon-ng (a matching pair)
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
        _keep_if_expired_on_arrival(alert)
        if self.store.add(alert):
            logging.warning(f"NOAA alert received: {alert['headline']}")
        # Only suppress repeated transmissions after a successful durable write.
        self.recent[header["raw"]] = ts
        return alert

    def finish_header_set(self, force=False):
        """When a set of copies is over: nothing if multimon-ng matched a pair; else log it, record
        it in the status file (the dispatcher tells the admins when it cannot be read) and pass on
        whatever recover_header() can work out. Returns the alert, if any."""
        if not self.copies or (not force and time.time() - self.copies_at < HEADER_SET_GAP_SECONDS):
            return None
        copies, self.copies = self.copies, []
        if self.confirmed_at >= self.copies_started - 1:
            return None   # the normal case: a matching pair was reported
        header, how = recover_header(copies, self.fips_codes)
        record = {"at": datetime.now(timezone.utc).isoformat(), "copies": [c[:80] for c in copies[:5]],
                  "recovered": header["raw"] if header else None, "how": how}
        self.status.update(damaged_header=record,
                           damaged_headers=int(self.status.data.get("damaged_headers") or 0) + 1)
        if getattr(self, "audio_health", None) is not None:
            self.audio_health.damaged += 1
        if not header:
            logging.error(f"NOAA alert header heard but too damaged to read ({len(copies)} "
                          f"cop{'y' if len(copies) == 1 else 'ies'}): {' | '.join(record['copies'])}")
            return None
        logging.warning(f"NOAA alert header was damaged ({len(copies)} cop{'y' if len(copies) == 1 else 'ies'}, "
                        f"no matching pair); read by {how}: {header['raw']}")
        return self.handle_line("EAS: " + header["raw"], recovered=True)

    def note_audio_level(self):
        """Take the signal monitor's newest level reading into the hour's figures (and the status
        file, written with the next heartbeat); once an hour, log and record the summary.
        Figures only: a failure here never disturbs listening."""
        try:
            self._note_audio_level()
        except Exception as e:
            logging.error(f"Audio figures failed: {e}")

    def _note_audio_level(self):
        health = getattr(self, "audio_health", None)
        if health is None:
            return
        taken = getattr(self.signal, "levels_taken", None)
        if isinstance(taken, int) and taken != self._levels_seen:
            self._levels_seen = taken
            health.add_level(self.signal.level_dbfs, self.signal.clipped_percent)
            self.status.data["audio_dbfs"] = self.signal.level_dbfs
            self.status.data["audio_clipped_percent"] = self.signal.clipped_percent
        if health.due():
            self.report_audio_health()

    def report_audio_health(self):
        s = self.audio_health.summary()
        self.audio_health.reset()
        heard = (f"header copies {s['copies']}, decoded headers {s['headers']}, damaged {s['damaged']}")
        if s.get("level_dbfs") is None:
            logging.info(f"Audio last hour: no level readings; {heard}.")
        else:
            logging.info(f"Audio last hour: level {s['level_dbfs']} dBFS ({s['level_min']} to {s['level_max']}), "
                         f"clipping {s['clipped_percent']:.2f}% (max {s['clipped_max']:.2f}%); {heard}.")
        clipping = (s.get("clipped_percent") or 0) >= AUDIO_CLIPPING_WARN
        if clipping:
            logging.warning(f"Audio clipping {s['clipped_percent']:.1f}% over the last hour: distorted audio can damage "
                            "alert header tones. Listen with the Weather radio button; check the antenna, "
                            "the frequency correction (NOAA_SDR_PPM) or try another station.")
        self.status.update(audio_hour=dict(s, at=datetime.now(timezone.utc).isoformat()), audio_clipping=clipping)

    def record_stall(self, frequency):
        """No audio reached the decoder for AUDIO_STALL_SECONDS: log it and keep the time (the
        dispatcher tells the admins when it keeps happening). The caller restarts the pipeline."""
        logging.warning(f"No audio from the receiver on {channel_label(frequency)} for {AUDIO_STALL_SECONDS} s "
                        "(dongle or decoder stuck); restarting it.")
        stalls = [t for t in (self.status.data.get("audio_stalls") or []) if isinstance(t, str)]
        stalls = (stalls + [datetime.now(timezone.utc).isoformat()])[-AUDIO_STALLS_KEPT:]
        self.status.update(state="error", error="no audio from the receiver; restarting", audio_stalls=stalls)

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

    def station_heard_well(self):
        """The signal monitor hears the station now (not static, not checking)."""
        return self.signal is not None and self.status.data.get("signal") == "heard"

    def check_signal(self, frequency):
        """Judge the latest audio sample; record and log a change (never disturbs decoding)."""
        if self.signal is None:
            self.note_audio_level()   # still the hourly header figures
            return
        try:
            changed = self.signal.poll()
        except Exception as e:
            logging.error(f"Signal check failed: {e}")
            return
        self.note_audio_level()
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
        flow = None   # AudioFlow when the audio goes through the relay (the stall watchdog)
        try:
            rtl = subprocess.Popen(rtl_cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if self.signal is not None:
                self.signal.reset()
            self.status.update(signal="checking" if self.signal is not None else None, signal_variation=None,
                               signal_since=datetime.now(timezone.utc).isoformat())
            # Always through the relay (even with live audio and the signal check off): it feeds
            # the stall watchdog, which restarts a receiver whose audio stopped.
            decoder = subprocess.Popen(decoder_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            flow = noaa_audio.AudioFlow()
            threading.Thread(target=noaa_audio.relay, args=(rtl.stdout, decoder.stdin, self.audio),
                             kwargs={"monitor": self.signal, "flow": flow}, name="noaa-relay", daemon=True).start()
        except (OSError, RuntimeError) as e:
            self._stop_pipeline(decoder, rtl)
            logging.error(f"Could not start receiver pipeline: {e}")
            self.status.update(state="error", error=str(e))
            return
        rescan_due = stalled = False
        try:
            fd = decoder.stdout.fileno()
            buffer = b""
            while not _stop:
                if until and time.time() > until:
                    if self.station_heard_well():
                        # Rescanning takes the receiver off the air for several seconds, and an
                        # alert header lasts about as long: never leave a station heard well.
                        until = time.time() + RESCAN_INTERVAL_SECONDS
                        logging.info(f"Periodic rescan skipped: {channel_label(frequency)} is heard well.")
                    else:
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
                try:
                    store = getattr(self, "store", None)
                    if store is not None:
                        store.flush()   # alerts a failed write left only in memory
                except Exception as e:
                    logging.error(f"Error retrying the NOAA alerts file: {e}")
                self.check_signal(frequency)
                try:
                    self.finish_header_set()   # a set of copies that ended without a matching pair
                except Exception as e:
                    logging.error(f"Error handling damaged header copies: {e}", exc_info=True)
                if flow is not None and flow.silent_for() > AUDIO_STALL_SECONDS:
                    stalled = True
                    break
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
            try:
                self.finish_header_set(force=True)   # copies heard before the pipeline stopped
            except Exception as e:
                logging.error(f"Error handling damaged header copies: {e}", exc_info=True)
        if stalled and not _stop:
            self.record_stall(frequency)
            return None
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
