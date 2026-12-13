# GuardianBridge - A Meshtastic Gateway for Community Resilience
# License: GNU General Public License v3.0 or later (see LICENSE file for details)
"""NOAA Weather Radio transmitters, from the NWS station listing (https://www.weather.gov/nwr/station_listing).

The NWS listing pages (one per state, district and territory) are all built from one data file,
ccl-data.js: every transmitter with its call sign, site, frequency, power, status, forecast office,
coordinates and the counties it serves with their SAME codes. scripts/update_nwr_stations.py
downloads it weekly into data/nwr_stations.json; a copy shipped with GuardianBridge
(nwr_stations.json) is used until then, and whenever the internet is down.

Used by the NOAA receiver (names for SAME location codes) and by MAP (stations near the gateway,
the full listing).
"""
import json
import math
import os
import re
from datetime import datetime, timezone

SOURCE_URL = "https://www.weather.gov/source/nwr/JS/ccl-data.js"
LISTING_URL = "https://www.weather.gov/nwr/station_listing"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BUNDLED_FILE = os.path.join(BASE_DIR, "nwr_stations.json")

# The 7 NOAA Weather Radio channels (MHz) and their receiver channel numbers.
CHANNELS = {"162.550": "WX1", "162.400": "WX2", "162.475": "WX3", "162.425": "WX4",
            "162.450": "WX5", "162.500": "WX6", "162.525": "WX7"}

# The sections of the NWS station listing page.
US_STATES = {
    "AL": "Alabama", "AK": "Alaska", "AZ": "Arizona", "AR": "Arkansas", "CA": "California", "CO": "Colorado",
    "CT": "Connecticut", "DE": "Delaware", "FL": "Florida", "GA": "Georgia", "HI": "Hawaii", "ID": "Idaho",
    "IL": "Illinois", "IN": "Indiana", "IA": "Iowa", "KS": "Kansas", "KY": "Kentucky", "LA": "Louisiana",
    "ME": "Maine", "MD": "Maryland", "MA": "Massachusetts", "MI": "Michigan", "MN": "Minnesota",
    "MS": "Mississippi", "MO": "Missouri", "MT": "Montana", "NE": "Nebraska", "NV": "Nevada",
    "NH": "New Hampshire", "NJ": "New Jersey", "NM": "New Mexico", "NY": "New York", "NC": "North Carolina",
    "ND": "North Dakota", "OH": "Ohio", "OK": "Oklahoma", "OR": "Oregon", "PA": "Pennsylvania",
    "RI": "Rhode Island", "SC": "South Carolina", "SD": "South Dakota", "TN": "Tennessee", "TX": "Texas",
    "UT": "Utah", "VT": "Vermont", "VA": "Virginia", "WA": "Washington", "WV": "West Virginia",
    "WI": "Wisconsin", "WY": "Wyoming",
}
US_DISTRICTS_TERRITORIES = {
    "DC": "District of Columbia", "GU": "Guam", "MP": "Northern Mariana Islands", "PR": "Puerto Rico",
    "VI": "Virgin Islands", "AS": "American Samoa",
}
# SAME location code PSSCCC: P = part of the county (0 = all or unspecified), SS = state FIPS, CCC = county.
PARTITIONS = {"1": "northwest", "2": "north", "3": "northeast", "4": "west", "5": "central",
              "6": "east", "7": "southwest", "8": "south", "9": "southeast"}


def _float(value):
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def _freq(value):
    f = _float(value)
    return f"{f:.3f}" if f is not None and 162.3 < f < 162.6 else ""


def normalize(raw):
    """One transmitter from ccl-data.js in GuardianBridge's form (None if unusable)."""
    if not isinstance(raw, dict):
        return None
    callsign = str(raw.get("callsign") or "").strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{3,8}", callsign):
        return None
    wfo_name, _, wfo_state = str(raw.get("wfo") or "").partition("|")
    counties = []
    for c in raw.get("counties") or []:
        if not isinstance(c, dict):
            continue
        same = str(c.get("same") or "").strip()
        if not re.fullmatch(r"\d{6}", same):
            continue
        counties.append({
            "same": same,
            "county": str(c.get("county") or "").strip(),
            "st": str(c.get("st") or "").strip().upper(),
            "state": str(c.get("state") or "").strip(),
            "remarks": " ".join(str(c.get("remarks") or "").split()),
        })
    power = _float(raw.get("power"))
    return {
        "callsign": callsign,
        "site": " ".join(str(raw.get("sitename") or "").split()),
        "location": " ".join(str(raw.get("siteloc") or "").split()),
        "state": str(raw.get("sitestate") or "").strip().upper(),
        "freq": _freq(raw.get("freq")),
        "lat": _float(raw.get("lat")),
        "lon": _float(raw.get("lon")),
        "power_w": int(power) if power is not None else None,
        "status": str(raw.get("status") or "").strip().upper() or "UNKNOWN",
        "wfo": f"{wfo_name.strip()}, {wfo_state.strip()}".strip(", "),
        "counties": counties,
    }


def parse_ccl(text):
    """Parse ccl-data.js ("var cclData = [...];") into normalized stations, sorted by state and call sign."""
    start, end = text.find("["), text.rfind("]")
    if start < 0 or end < start:
        raise ValueError("no station list in the NWS data file")
    stations = [s for s in (normalize(r) for r in json.loads(text[start:end + 1])) if s]
    return sorted(stations, key=lambda s: (s["state"], s["callsign"]))


def build_document(stations, fetched_at=None, last_modified=""):
    return {
        "source": SOURCE_URL,
        "listing": LISTING_URL,
        "fetched_at": fetched_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "last_modified": last_modified,
        "count": len(stations),
        "stations": stations,
    }


def check_document(doc):
    """Problems that make a downloaded list unfit to replace the current one (empty = fine)."""
    problems = []
    stations = doc.get("stations") if isinstance(doc, dict) else None
    if not isinstance(stations, list) or len(stations) < 500:
        problems.append(f"only {len(stations) if isinstance(stations, list) else 0} stations (expected about 1000)")
        return problems
    states = {s.get("state") for s in stations}
    missing = sorted(set(US_STATES) - states)
    if len(missing) > 3:
        problems.append("no stations for " + ", ".join(missing[:10]))
    if sum(1 for s in stations if s.get("freq") in CHANNELS) < 0.9 * len(stations):
        problems.append("too many stations without a NOAA frequency")
    return problems


def live_file():
    try:
        import settings

        return os.path.join(settings.DATA_DIR, "nwr_stations.json")
    except Exception:
        return os.path.join(BASE_DIR, "data", "nwr_stations.json")


def load(paths=None):
    """The newest usable station list: data/nwr_stations.json, else the shipped copy. None if neither reads."""
    for path in paths or (live_file(), BUNDLED_FILE):
        try:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError):
            continue
        if not check_document(doc):
            return doc
    return None


def same_index(stations):
    """SAME location code -> place name ("Howell County, MO", "Howell County, MO (south)")."""
    index = {}
    for s in stations or []:
        for c in s.get("counties", []):
            code = c["same"]
            if code in index or not c["county"]:
                continue
            name = c["county"]
            if c["st"] in US_STATES and not re.search(r"(County|Parish|Borough|Census Area|Municipality|city|City)$", name):
                name += " Parish" if c["st"] == "LA" else (" Borough" if c["st"] == "AK" else " County")
            remark = c["remarks"].lower()
            part = remark if remark and remark != "all" else PARTITIONS.get(code[0], "")
            index[code] = f"{name}, {c['st']}" + (f" ({part})" if code[0] != "0" and part else "")
    return index


def state_by_fips(stations):
    """State FIPS (SS) -> state abbreviation, from the counties in the list."""
    out = {}
    for s in stations or []:
        for c in s.get("counties", []):
            out.setdefault(c["same"][1:3], c["st"])
    return out


def describe_location(code, index=None, states=None):
    """Plain words for one SAME location code."""
    code = str(code)
    if code == "000000":
        return "the whole United States"
    if index and code in index:
        return index[code]
    if index and code[0] != "0" and "0" + code[1:] in index:
        return f"{index['0' + code[1:]]} ({PARTITIONS.get(code[0], 'part')})"
    st = (states or {}).get(code[1:3], f"state {code[1:3]}")
    if code[3:] == "000":
        return f"all of {US_STATES.get(st, US_DISTRICTS_TERRITORIES.get(st, st))}"
    return f"county {code[3:]}, {st}" + (f" ({PARTITIONS[code[0]]})" if code[0] in PARTITIONS else "")


def distance_miles(lat1, lon1, lat2, lon2):
    r = 3958.8
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def nearest(stations, lat, lon, limit=10, freq=None):
    """Stations nearest to lat/lon (optionally only on one frequency): [(miles, station)]."""
    out = []
    for s in stations or []:
        if s.get("lat") is None or s.get("lon") is None or (freq and s.get("freq") != freq):
            continue
        out.append((distance_miles(lat, lon, s["lat"], s["lon"]), s))
    return sorted(out, key=lambda x: x[0])[:limit]
