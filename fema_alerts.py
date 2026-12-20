"""Local and state emergency alerts from FEMA's public IPAWS feed (evacuations, shelter in place,
civil emergencies, boil-water notices, AMBER alerts...).

County and state emergency managers send these through FEMA's IPAWS, not through the National
Weather Service, so the NWS alerts GuardianBridge reads never include them; NOAA Weather Radio
carries only those NWS chooses to relay. Run by weather_fetcher.py every minute, after the NWS
alerts: an alert stays on the feed for about 30 minutes, and its details can be read only then.

Feed:    https://apps.fema.gov/IPAWSOPEN_EAS_SERVICE/rest/feed (Atom; per entry the state FIPS code,
         the SAME event code and a link to the full alert in CAP 1.2 XML).
Output:  data/fema_alerts.json, in the NWS alerts' format plus "source": "FEMA" (read by the
         dispatcher and the MAP/MOP panels). State: data/fema_feed_seen.json (entries already read).

Kept: real (status Actual), public alerts for SAME_FIPS_CODES from senders other than NWS (NWS
alerts come from api.weather.gov already), until they expire or are cancelled. Off when
FEMA_ALERTS_ENABLED is False or SAME_FIPS_CODES is blank.
"""
import json
import logging
import os
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

import settings
from same_codes import location_matches

FEED_URL = "https://apps.fema.gov/IPAWSOPEN_EAS_SERVICE/rest/feed"
SOURCE = "FEMA"
ATOM = "{http://www.w3.org/2005/Atom}"
CAP = "{urn:oasis:names:tc:emergency:cap:1.2}"
TIMEOUT = 10
MAX_DETAILS_PER_RUN = 6        # full alerts read per run (the one-minute check must end within 45 s)
TIME_BUDGET_SECONDS = 25       # no new request after this long in one run (the rest next minute)
SEEN_KEEP_SECONDS = 2 * 86400  # remember read entries this long (the feed lists expired ones for hours)
CODES_KEY = "_county_codes"   # in the seen file: the SAME_FIPS_CODES its entries were judged against
NO_EXPIRY_HOURS = 24           # an alert without an expiry time is kept this long
TEST_EVENTS = {"RWT", "RMT", "DMO", "NPT", "NMN", "NAT", "NST", "ADR"}   # tests and administrative
TEXT_MAX = 8000
HEADLINE_TEXT_MAX = 200

_last_error = None


def enabled():
    return bool(getattr(settings, "FEMA_ALERTS_ENABLED", True)) and bool(_codes())


def _codes():
    return [str(c).strip() for c in (getattr(settings, "SAME_FIPS_CODES", None) or []) if str(c).strip()]


def _states(codes):
    return {c.zfill(6)[1:3] for c in codes}


def _paths():
    return (getattr(settings, "FEMA_ALERTS_FILE", None) or os.path.join(settings.DATA_DIR, "fema_alerts.json"),
            os.path.join(settings.DATA_DIR, "fema_feed_seen.json"))


def _load(path, default):
    try:
        with open(path) as f:
            data = json.load(f)
        return data if isinstance(data, type(default)) else default
    except (OSError, ValueError):
        return default


def _save(path, data):
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def _text(node, tag, limit=TEXT_MAX):
    value = node.findtext(CAP + tag) if node is not None else None
    value = (value or "").replace("\r\n", "\n").strip()
    return value[:limit]


def _time(value):
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return t if t.tzinfo else None
    except (TypeError, ValueError):
        return None


def _local(t):
    return t.astimezone().strftime("%-I:%M %p %b %-d")


def feed_entries(xml_text):
    """[(id, url, state, event)] from the Atom feed, oldest first: the feed lists the newest first,
    and an alert must be read before the update or cancellation that refers to it."""
    out = []
    root = ET.fromstring(xml_text)
    for entry in root.findall(ATOM + "entry"):
        link = entry.find(ATOM + "link")
        url = link.get("href") if link is not None else None
        if not url or not url.startswith("https://apps.fema.gov/"):
            continue
        cats = {c.get("label"): (c.get("term") or "").strip() for c in entry.findall(ATOM + "category")}
        out.append((entry.findtext(ATOM + "updated") or "", entry.findtext(ATOM + "id") or url, url,
                    cats.get("statefips", ""), cats.get("event", "").upper()))
    out.sort(key=lambda e: _time(e[0]) or datetime.min.replace(tzinfo=timezone.utc))   # stable: ties keep feed order
    return [e[1:] for e in out]


def _references(text):
    """CAP references: "sender,identifier,sent" entries separated by spaces -> identifiers."""
    ids = set()
    for ref in (text or "").split():
        parts = ref.split(",")
        if len(parts) >= 2:
            ids.add(parts[1])
    return ids


def parse_cap(xml_text, codes, now=None):
    """One CAP alert -> (action, alert or None, referenced identifiers).

    action: "skip" (not for us, not real, from NWS...), "cancel" or "alert"."""
    now = now or datetime.now(timezone.utc)
    root = ET.fromstring(xml_text)
    if root.tag != CAP + "alert":
        return "skip", None, set()
    status, scope = _text(root, "status").lower(), _text(root, "scope").lower()
    msg_type, sender = _text(root, "msgType").lower(), _text(root, "sender", 200)
    refs = _references(_text(root, "references", 4000))
    if status != "actual" or scope not in ("", "public"):
        return "skip", None, set()
    if msg_type == "cancel":
        return "cancel", None, refs
    infos = root.findall(CAP + "info")
    info = next((i for i in infos if _text(i, "language").lower().startswith("en")), infos[0] if infos else None)
    # From here on a skipped message still passes on its references: an Update that moves an alert
    # elsewhere, or ends it, must still remove the earlier alert it replaces.
    if info is None:
        return "skip", None, refs
    params = {_text(p, "valueName"): _text(p, "value", 200) for p in info.findall(CAP + "parameter")}
    if sender.lower().endswith("noaa.gov") or params.get("EAS-ORG", "").upper() == "WXR":
        return "skip", None, refs   # an NWS alert: api.weather.gov has it already
    codes_here = [_text(g, "value", 12) for area in info.findall(CAP + "area") for g in area.findall(CAP + "geocode")
                  if _text(g, "valueName").upper() == "SAME"]
    codes_here = [c.zfill(6) for c in codes_here if c.isdigit() and len(c) <= 6]
    if not codes_here or not location_matches(codes_here, codes):
        return "skip", None, refs
    event_codes = [_text(e, "value", 10).upper() for e in info.findall(CAP + "eventCode") if _text(e, "valueName").upper() == "SAME"]
    if TEST_EVENTS & set(event_codes):
        return "skip", None, refs
    event = _text(info, "event", 120) or (event_codes[0] if event_codes else "Emergency alert")
    sent = _time(_text(root, "sent")) or now
    expires = _time(_text(info, "expires")) or sent + timedelta(hours=NO_EXPIRY_HOURS)
    if expires <= now:
        return "skip", None, refs
    who = _text(info, "senderName", 200) or sender or "local officials"
    cap_headline, description = _text(info, "headline", 400), _text(info, "description")
    detail = cap_headline if cap_headline and cap_headline.casefold() != event.casefold() else description
    detail = " ".join(detail.split())
    if len(detail) > HEADLINE_TEXT_MAX:
        detail = detail[:HEADLINE_TEXT_MAX - 1].rstrip() + "…"
    headline = f"{event} until {_local(expires)} ({who})" + (f": {detail}" if detail else "")
    alert = {
        "id": _text(root, "identifier", 300),
        "event": event,
        "event_code": event_codes[0] if event_codes else "",
        "headline": headline,
        "severity": _text(info, "severity", 40),
        "urgency": _text(info, "urgency", 40),
        "certainty": _text(info, "certainty", 40),
        "response": _text(info, "responseType", 40),
        "message_type": _text(root, "msgType", 40),
        "status": _text(root, "status", 40),
        "sent": sent.isoformat(),
        "issued": sent.astimezone(timezone.utc).isoformat(),
        "effective": _text(info, "effective", 40) or None,
        "onset": _text(info, "onset", 40) or None,
        "expires": expires.isoformat(),
        "ends": None,
        "locations": codes_here,
        "area": "; ".join(_text(a, "areaDesc", 1500) for a in info.findall(CAP + "area"))[:1500],
        "sender": who,
        "nws_headline": cap_headline,
        "description": description,
        "instruction": _text(info, "instruction"),
        "source": SOURCE,
    }
    return "alert", alert, refs


def update(session, quiet=False, now=None):
    """Read the feed and update data/fema_alerts.json. Returns True if the feed was read."""
    global _last_error
    alerts_path, seen_path = _paths()
    if not enabled():
        # Turned off (or no county codes): alerts kept from before must not stay active.
        if _load(alerts_path, []):
            _save(alerts_path, [])
            logging.info("FEMA alerts off: cleared the saved FEMA alerts.")
        return True
    now_ts = time.time() if now is None else now.timestamp()
    now_dt = now or datetime.now(timezone.utc)
    deadline = time.monotonic() + TIME_BUDGET_SECONDS
    codes = _codes()
    states = _states(codes)
    try:
        r = session.get(FEED_URL, timeout=TIMEOUT)
        r.raise_for_status()
        entries = feed_entries(r.text)
    except Exception as e:
        _last_error = str(e)[:300]
        if not quiet:
            logging.error(f"FEMA alerts feed could not be read: {_last_error}. Keeping the last FEMA alerts.")
        return False
    stored = _load(seen_path, {})
    if not isinstance(stored, dict):
        stored = {}
    codes_key = ",".join(sorted(str(c) for c in codes))
    if stored.get(CODES_KEY) == codes_key:
        seen = {k: v for k, v in stored.items() if isinstance(v, (int, float)) and now_ts - v < SEEN_KEEP_SECONDS}
    else:
        # First run, or the county codes changed: entries passed over as "not for us" may be for
        # us now, so look at every entry again (alerts already saved are not added twice).
        seen = {}
    seen[CODES_KEY] = codes_key
    saved = _load(alerts_path, [])
    # Still active, and still for our area (the county codes may have changed).
    alerts = [a for a in saved if isinstance(a, dict) and (_time(a.get("expires")) or now_dt) > now_dt
              and isinstance(a.get("locations"), list) and location_matches(a["locations"], codes)]
    changed = len(alerts) != len(saved)
    read = 0
    for entry_id, url, state, event in entries:
        if entry_id in seen:
            continue
        if state not in states or event in TEST_EVENTS:
            seen[entry_id] = now_ts   # not for our states (the feed is national): never read
            continue
        if read >= MAX_DETAILS_PER_RUN or time.monotonic() > deadline:
            break   # the rest next minute
        read += 1
        try:
            d = session.get(url, timeout=TIMEOUT)
            if d.status_code in (403, 404, 410):   # expired or withdrawn: nothing to read any more
                seen[entry_id] = now_ts
                continue
            d.raise_for_status()
            action, alert, refs = parse_cap(d.text, codes, now_dt)
        except ET.ParseError as e:
            logging.warning(f"FEMA alert {url} could not be parsed: {e}")
            seen[entry_id] = now_ts
            continue
        except Exception as e:   # try again next run
            if not quiet:
                logging.warning(f"FEMA alert {url} could not be read: {str(e)[:200]}")
            continue
        seen[entry_id] = now_ts
        if refs:
            kept = [a for a in alerts if a.get("id") not in refs]
            if len(kept) != len(alerts):
                how = "cancelled" if action == "cancel" else "updated" if action == "alert" else "updated (no longer for this area or ended)"
                logging.info(f"FEMA alert {how}: {len(alerts) - len(kept)} earlier alert(s) removed.")
                alerts, changed = kept, True
        if action == "alert" and alert["id"] not in {a.get("id") for a in alerts}:
            logging.warning(f"FEMA alert received: {alert['headline'][:200]}")
            alerts.append(alert)
            changed = True
    _last_error = None
    # The alerts first: entries are recorded as seen only once their alerts are safely saved, or a
    # failed save would lose them for good (the next run would skip them as seen).
    try:
        if changed or not os.path.exists(alerts_path):
            _save(alerts_path, alerts)
    except OSError as e:
        logging.error(f"Could not save FEMA alerts: {e}; they are read again next run.")
        return False
    try:
        if seen != stored:
            _save(seen_path, seen)
    except OSError as e:
        logging.error(f"Could not save the FEMA seen list: {e}")
    return True
