"""Sunrise/sunset and moonrise/moonset from the U.S. Naval Observatory's yearly tables
(https://aa.usno.navy.mil/data/RS_OneYear).

A whole year is downloaded once (and next year's during December), kept in a small JSON
file and used offline after that, so the times keep working when the internet is down.
The tables are fetched in Universal Time and turned into local time here, so daylight
saving time is handled. Standard library only.
"""
import json
import logging
import os
import re
import tempfile
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone

USNO_YEAR_URL = "https://aa.usno.navy.mil/calculated/rstt/year"
USER_AGENT = "GuardianBridge sun-moon times"
RETRY_HOURS = 6          # after a failed download
LOCATION_TOLERANCE = 0.01  # degrees; a bigger move downloads the tables again
TASKS = {"sun": 0, "moon": 1}
TITLES = {"sun": "Rise and Set for the Sun", "moon": "Rise and Set for the Moon"}


def _http_get_text(url, timeout=30, limit=500_000):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("response too large")
    return data.decode("utf-8", errors="replace")


def _hhmm(text):
    text = text.strip()
    if len(text) == 4 and text.isdigit() and int(text[:2]) < 24 and int(text[2:]) < 60:
        return text
    return None


def parse_table(html, kind):
    """{"MM-DD": [rise "HHMM" or None, set "HHMM" or None]} from a USNO yearly table page."""
    text = re.sub(r"<[^>]+>", "", html)
    if TITLES[kind] not in text or "Universal Time" not in text:
        raise ValueError(f"not a USNO {kind} table in Universal Time")
    days = {}
    for line in text.splitlines():
        m = re.match(r"^(\d\d)  ", line)
        if not m:
            continue
        day = int(m.group(1))
        for month in range(12):
            start = 4 + 11 * month
            rise, set_ = _hhmm(line[start:start + 4]), _hhmm(line[start + 5:start + 9])
            if line[start:start + 9].strip() == "":
                continue   # day not in this month (e.g. Feb 30), or no event at all
            try:
                date(2000, month + 1, day)
            except ValueError:
                continue
            days[f"{month + 1:02d}-{day:02d}"] = [rise, set_]
    if len(days) < 300:
        raise ValueError(f"USNO {kind} table looks incomplete ({len(days)} days)")
    return days


def fetch_year(year, lat, lon, get=None):
    get = get or _http_get_text   # looked up at call time, so tests can replace it
    out = {}
    for kind, task in TASKS.items():
        q = urllib.parse.urlencode({"ID": "AA", "year": year, "task": task, "lat": f"{lat:.4f}",
                                    "lon": f"{lon:.4f}", "label": "", "tz": "0", "tz_sign": "1",
                                    "submit": "Get Data"})
        out[kind] = parse_table(get(f"{USNO_YEAR_URL}?{q}"), kind)
    return out


def load_cache(path):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(path, data):
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".sun_moon.")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.chmod(tmp, 0o664)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def update_cache(path, lat, lon, now=None, get=None):
    """Make sure this year's tables (and next year's in December) are in the file. Downloads
    only what is missing; after a failure waits RETRY_HOURS. Never raises. Returns True if
    the file now has this year's tables."""
    now = now or datetime.now(timezone.utc)
    cache = load_cache(path)
    try:
        moved = abs(float(cache.get("lat")) - lat) > LOCATION_TOLERANCE or \
            abs(float(cache.get("lon")) - lon) > LOCATION_TOLERANCE
    except (TypeError, ValueError):
        moved = True
    if moved:
        cache = {"lat": lat, "lon": lon, "years": {}}
    years = cache.setdefault("years", {})
    local = now.astimezone()
    wanted = [local.year] + ([local.year + 1] if local.month == 12 else [])
    missing = [y for y in wanted if str(y) not in years]
    if not missing:
        return True
    try:
        last = datetime.fromisoformat(cache.get("last_failure", ""))
        if now - last < timedelta(hours=RETRY_HOURS) and not moved:
            return str(local.year) in years
    except (TypeError, ValueError):
        pass
    for y in missing:
        try:
            years[str(y)] = fetch_year(y, lat, lon, get)
            cache.pop("last_failure", None)
            logging.info("Sun and moon times for %s downloaded from USNO.", y)
        except Exception as e:
            cache["last_failure"] = now.isoformat()
            logging.warning("Could not download sun and moon times for %s from USNO: %s", y, e)
            break
    for y in list(years):   # keep only last, this and next year
        if not y.isdigit() or int(y) < local.year - 1:
            years.pop(y)
    try:
        _save(path, cache)
    except OSError as e:
        logging.warning("Could not save sun and moon times: %s", e)
    return str(local.year) in years


def _events(cache, kind, which):
    """All UT datetimes of one event type around the cached years."""
    out = []
    for y, tables in (cache.get("years") or {}).items():
        for mmdd, pair in (tables.get(kind) or {}).items():
            t = pair[which] if isinstance(pair, list) and len(pair) == 2 else None
            if not t:
                continue
            try:
                out.append(datetime(int(y), int(mmdd[:2]), int(mmdd[3:]), int(t[:2]), int(t[2:]),
                                    tzinfo=timezone.utc))
            except ValueError:
                continue
    return out


def times_for(local_day, cache, tz=None):
    """{"sunrise", "sunset", "moonrise", "moonset"}: local datetimes on that local day, or None.
    tz: a tzinfo (default: this computer's time zone)."""
    result = {}
    for kind, which, name in (("sun", 0, "sunrise"), ("sun", 1, "sunset"),
                              ("moon", 0, "moonrise"), ("moon", 1, "moonset")):
        found = None
        for t in _events(cache, kind, which):
            lt = t.astimezone(tz) if tz else t.astimezone()
            if lt.date() == local_day and (found is None or lt < found):
                found = lt
        result[name] = found
    return result


def has_day(local_day, cache):
    """True if the cached tables cover the day (so a missing moonrise really means none)."""
    years = cache.get("years") or {}
    return all(str(y) in years for y in {(local_day - timedelta(days=1)).year, local_day.year,
                                         (local_day + timedelta(days=1)).year})


def clock(dt, short=False):
    """7:20 AM (short: 7:20a)."""
    h = dt.hour % 12 or 12
    ampm = "AM" if dt.hour < 12 else "PM"
    return f"{h}:{dt.minute:02d}{ampm[0].lower()}" if short else f"{h}:{dt.minute:02d} {ampm}"


def summary(local_day, cache, short=False, tz=None):
    """One line, e.g. "Sunrise 7:20a, sunset 4:35p. Moonrise 12:30p, moonset 1:50a." or "" when
    the tables don't cover the day."""
    if not has_day(local_day, cache):
        return ""
    t = times_for(local_day, cache, tz)
    def fmt(d):
        return clock(d, short)
    sun = []
    if t["sunrise"]:
        sun.append(f"Sunrise {fmt(t['sunrise'])}")
    if t["sunset"]:
        sun.append(f"{'sunset' if sun else 'Sunset'} {fmt(t['sunset'])}")
    moon = [(t["moonrise"], "moonrise"), (t["moonset"], "moonset")]   # always rise, then set
    moon_parts = [f"{n} {fmt(d)}" for d, n in moon if d]
    if moon_parts:
        moon_parts[0] = moon_parts[0][0].upper() + moon_parts[0][1:]
    if not moon_parts:
        moon_parts = ["No moonrise or moonset"]
    parts = []
    if sun:
        parts.append(", ".join(sun) + ".")
    parts.append(", ".join(moon_parts) + ".")
    return " ".join(parts)
